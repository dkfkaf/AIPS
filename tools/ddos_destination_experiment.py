"""Run a two-capture, offline comparison of destination counts and frozen Flow-v1."""
import argparse
from collections import Counter
from dataclasses import dataclass
from heapq import merge
from importlib import import_module
from ipaddress import IPv4Address
import json
from pathlib import Path
import re

from tools.b0_pcap_join import digest
from tools.b1_extract_features import read_pcap
from tools.b3_train_candidates import FEATURE_NAMES, SCHEMA_PATH, _sha256
from tools.b4_evaluate import _write_new
from tools.b5_infer import _scaler_parameters
from tools.ddos_destination_trial import (
    COOLDOWN_US, calibrate_limits, cooldown_alerts, emitted_features, summarize_alerts,
)
from tools.ddos_transfer_calibration import EVIDENCE, ROOT, score_model, verified_bytes
from tools.flow_feature_preflight import IDLE_TIMEOUT_US


ROLES = ("calibration", "test")
EXTRACTION_STAGE = "destination-count-extraction-v1"
LOCK_STAGE = "destination-count-calibration-v1"
LIMIT = 2_000_000


@dataclass(frozen=True)
class Recording:
    capture_id: str
    group: str
    role: str
    path: Path
    sha256: str
    target: IPv4Address
    normal: tuple
    attacks: dict
    attack_type: str | None

    @property
    def windows(self):
        return sorted([*self.normal, *self.attacks.values()])


def _window(values):
    start, end = values
    if type(start) is not int or type(end) is not int or not 0 <= start < end:
        raise ValueError("expected an increasing half-open interval in epoch microseconds")
    return start, end


def read_manifest(path):
    """Keep every recording group, capture digest and event ID in exactly one role."""
    source = path.read_bytes()
    seen_groups, seen_hashes, views, capture_ids, event_ids = {}, {}, set(), set(), set()
    records = []
    for item in json.loads(source)["recordings"]:
        role, name, group = (item[key] for key in ("role", "id", "group"))
        sha256 = item["sha256"]
        target = IPv4Address(item["target_ipv4"])
        view = (sha256, target)
        if (role not in ROLES or not name or not group or name in capture_ids
                or not re.fullmatch(r"[0-9a-f]{64}", sha256)
                or seen_groups.setdefault(group, role) != role
                or seen_hashes.setdefault(sha256, (role, group)) != (role, group)
                or view in views):
            raise ValueError("duplicate capture view or recording group assigned across roles")
        views.add(view)
        capture_ids.add(name)
        normal = tuple(_window(window) for window in item["normal_us"])
        attacks = {}
        for name_id, window in item["attacks_us"].items():
            if not name_id or name_id in event_ids:
                raise ValueError("duplicate attack execution")
            event_ids.add(name_id)
            attacks[name_id] = _window(window)
        attack_type = item.get("attack_type")
        if bool(attacks) != bool(attack_type):
            raise ValueError("every labeled attack needs a declared type")
        recording = Recording(name, group, role, (path.parent / item["pcap"]).absolute(),
                              sha256, target, normal, attacks, attack_type)
        windows = recording.windows
        if not windows or any(left[1] > right[0] for left, right in zip(windows, windows[1:])):
            raise ValueError("normal and attack intervals must be nonempty and disjoint")
        records.append(recording)
    for role in ROLES:
        role_records = [row for row in records if row.role == role]
        if not any(row.attacks for row in role_records) or not any(row.normal for row in role_records):
            raise ValueError("each role requires both independently annotated normal time and attacks")
    return _sha256(source), records


def extract_recording(record, tshark):
    from tools.ddos_destination_counts import destination_counts, read_destination_packets

    if record.path.is_symlink() or digest(record.path) != record.sha256:
        raise ValueError(f"capture hash differs from the manifest for {record.capture_id}")
    first, last = None, None
    packet_outcomes = Counter()

    def observed_packets():
        nonlocal first, last
        with_packets = read_destination_packets(tshark, record.path)
        try:
            for packet in with_packets:
                if first is None:
                    first = packet.ts_us
                last = packet.ts_us
                packet_outcomes[packet.rejection or "supported_ipv4"] += 1
                yield packet
        finally:
            with_packets.close()

    observed_from, observed_through = record.windows[0][0], record.windows[-1][1] - 1
    counts = []
    for sample in destination_counts(observed_packets(), earliest_us=observed_from,
                                     latest_us=observed_through, targets={str(record.target)}):
        counts.append((sample.ts_us, sample.count_1s, sample.count_5s))
        if len(counts) > LIMIT:
            raise ValueError("destination sample limit exceeded")
    if first is None or first > observed_from - IDLE_TIMEOUT_US or last < observed_through:
        raise ValueError(f"{record.capture_id}: incomplete 120s warmup or labeled interval")
    flow_input = read_pcap(tshark, record.path)
    try:
        flow_features = []
        for timestamp, features in emitted_features(flow_input, int(record.target), max_flows=200_000):
            if observed_from <= timestamp <= observed_through:
                flow_features.append((timestamp, features))
            if len(flow_features) > LIMIT:
                raise ValueError("Flow-v1 sample limit exceeded")
    finally:
        flow_input.close()
    return {"counts": counts, "flow_features": flow_features, "capture_sha256": record.sha256,
            "capture_observed_us": [first, last], "packet_outcomes": dict(packet_outcomes)}


def extract_role(manifest, role, tshark):
    checksum, records = read_manifest(manifest)
    return {"stage": EXTRACTION_STAGE, "role": role, "manifest_sha256": checksum,
            "recordings": {record.capture_id: extract_recording(record, tshark)
                           for record in records if record.role == role}}


def _role_data(manifest, selection, role):
    checksum, records = read_manifest(manifest)
    payload = selection.read_bytes()
    extracted = json.loads(payload)
    role_records = [record for record in records if record.role == role]
    if (extracted["stage"] != EXTRACTION_STAGE or extracted["manifest_sha256"] != checksum
            or extracted["role"] != role
            or set(extracted["recordings"]) != {record.capture_id for record in role_records}
            or any(extracted["recordings"][row.capture_id]["capture_sha256"] != row.sha256
                   for row in role_records)):
        raise ValueError("extraction does not match manifest and capture role")
    return checksum, role_records, _sha256(payload), extracted["recordings"]


def _model_evidence():
    return (ROOT / EVIDENCE["lightgbm"]).read_bytes()


def lock_calibration(manifest, extraction):
    checksum, records, extracted_sha, observed = _role_data(manifest, extraction, "calibration")
    maxima = [
        calibrate_limits(observed[record.capture_id]["counts"], record.normal)
        for record in records if record.normal
    ]
    return {
        "stage": LOCK_STAGE, "manifest_sha256": checksum, "calibration_extraction_sha256": extracted_sha,
        "count_limit_1s": max(limit[0] for limit in maxima),
        "count_limit_5s": max(limit[1] for limit in maxima),
        "policy": "max_labeled_normal_count_plus_one_either_window",
        "cooldown_us": COOLDOWN_US, "model_evidence_sha256": _sha256(_model_evidence()),
        "attack_types": sorted({record.attack_type for record in records if record.attacks}),
    }


def _fixed_model(lock):
    evidence = _model_evidence()
    if _sha256(evidence) != lock["model_evidence_sha256"]:
        raise ValueError("fixed model evidence changed after calibration")
    bundle = json.loads(evidence)["bundle"]
    files = bundle["files"]
    directory = ROOT / "build-b5-work" / bundle["model_version"]
    verified_bytes(SCHEMA_PATH, files["flow_features.schema.json"])
    scaler = json.loads(verified_bytes(directory / "scaler.json", files["scaler.json"]))
    mean, scale = _scaler_parameters(scaler, list(FEATURE_NAMES))
    for module, expected in bundle["dependencies"].items():
        if import_module(module).__version__ != expected:
            raise ValueError(f"{module} differs from the fixed B5 environment")
    model = verified_bytes(directory / "lightgbm.txt", files["lightgbm.txt"])
    return bundle["threshold"], model, mean, scale


def _evaluate_recording(recording, extracted, lock, model):
    threshold, payload, mean, scale = model
    features = [[(value - center) / step
                 for value, center, step in zip(row, mean, scale, strict=True)]
                for _, row in extracted["flow_features"]]
    scores = score_model("lightgbm", payload, features) if features else []
    if any(not 0 <= score <= 1 for score in scores):
        raise ValueError("model score is outside the finite probability range")
    flow_times = [time for (time, _), score in zip(extracted["flow_features"], scores, strict=True)
                  if score >= threshold]
    count_times = [time for time, first, second in extracted["counts"]
                   if first >= lock["count_limit_1s"] or second >= lock["count_limit_5s"]]
    signals = {"flow_only": flow_times, "destination_counts": count_times,
               "combined": merge(flow_times, count_times)}
    normal_counts = [(one, five) for time, one, five in extracted["counts"]
                     if any(start <= time < end for start, end in recording.normal)]
    return {"capture_sha256": recording.sha256, "attack_type": recording.attack_type,
            "capture_observed_us": extracted["capture_observed_us"],
            "packet_outcomes": extracted["packet_outcomes"],
            "flow_snapshots": len(scores), "destination_samples": len(extracted["counts"]),
            "normal_packets_to_destination": len(normal_counts),
            "normal_peak_1s": max((one for one, _ in normal_counts), default=0),
            "normal_peak_5s": max((five for _, five in normal_counts), default=0),
            "methods": {name: summarize_alerts(cooldown_alerts(times, lock["cooldown_us"]),
                                             recording.normal, recording.attacks)
                        for name, times in signals.items()}}


def evaluate_trial(manifest, extraction, lock_path, role):
    lock_bytes = lock_path.read_bytes()
    lock = json.loads(lock_bytes)
    checksum, records, extracted_sha, observed = _role_data(manifest, extraction, role)
    if (lock["stage"] != LOCK_STAGE or lock["manifest_sha256"] != checksum
            or lock["cooldown_us"] != COOLDOWN_US
            or any(type(lock[key]) is not int or lock[key] <= 0
                   for key in ("count_limit_1s", "count_limit_5s"))
            or (role == "calibration" and extracted_sha != lock["calibration_extraction_sha256"])):
        raise ValueError("evaluation does not use the fixed calibrated settings")
    model = _fixed_model(lock)
    test_types = sorted({record.attack_type for record in records if record.attacks})
    return {"stage": "destination-count-evaluation-v1", "role": role,
            "manifest_sha256": checksum, "lock_sha256": _sha256(lock_bytes),
            "flow_threshold": model[0], "extraction_sha256": extracted_sha,
            "subtypes_match_calibration": lock["attack_types"] == test_types,
            "recordings": {
                record.capture_id: _evaluate_recording(record, observed[record.capture_id], lock, model)
                for record in records
            }}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    extract = commands.add_parser("extract")
    extract.add_argument("--role", required=True, choices=ROLES)
    extract.add_argument("--tshark", required=True, type=Path)
    calibrate = commands.add_parser("calibrate")
    calibrate.add_argument("--extraction", required=True, type=Path)
    evaluate = commands.add_parser("evaluate")
    evaluate.add_argument("--role", required=True, choices=ROLES)
    evaluate.add_argument("--extraction", required=True, type=Path)
    evaluate.add_argument("--lock", required=True, type=Path)
    args = parser.parse_args()
    if args.command == "extract":
        report = extract_role(args.manifest, args.role, args.tshark)
    elif args.command == "calibrate":
        report = lock_calibration(args.manifest, args.extraction)
    else:
        report = evaluate_trial(args.manifest, args.extraction, args.lock, args.role)
    _write_new(args.output, report)


if __name__ == "__main__":
    main()

"""Compare frozen AI predictions with verified, offline AIPS rule detections."""

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from tools.b0_pcap_join import digest, key_and_side, parse_timestamp, read_labels
from tools.b1_extract_features import extract, read_pcap, sample_identity, write_results


RULES = Path(__file__).resolve().parents[1] / "rules" / "a8-baseline.json"
RULES_SHA256 = "09df84f8ff0e4781cfd3a5b8af4656bf323b78fe1ab72a9bda0a3b99c20064b8"


@dataclass(frozen=True)
class Sample:
    name: str
    capture: Path
    receipt: dict


def compare_rule_and_ai(targets, ai_flags, rule_flags):
    """Compare on identical joined flows; None denotes missing rule evidence."""
    matrices = [{field: 0 for field in ("tp", "fp", "fn", "tn")} for _ in range(3)]
    unknown = [0, 0]
    joined = 0
    for target, ai, rule in zip(targets, ai_flags, rule_flags, strict=True):
        if type(target) is not int or target not in (0, 1):
            raise ValueError("expected binary integer Flow targets")
        if type(ai) is not bool or (rule is not None and type(rule) is not bool):
            raise ValueError("expected Boolean flags or None for an unlinked rule result")
        if rule is None:
            unknown[target] += 1
            continue
        joined += 1
        keys = ("fn", "tp") if target else ("tn", "fp")
        for matrix, flag in zip(matrices, (rule, ai, rule or ai), strict=True):
            matrix[keys[flag]] += 1

    total = joined + sum(unknown)
    rule, ai, combined = matrices
    return {
        "coverage": {
            "total": total, "joined": joined, "unlinked": sum(unknown),
            "fraction": joined / total if total else None,
            "unlinked_benign": unknown[0], "unlinked_attack": unknown[1],
        },
        "rule_only": rule if joined else None,
        "ai_only": ai if joined else None,
        "combined": combined if joined else None,
        "additional_tp": combined["tp"] - rule["tp"] if joined else None,
        "additional_fp": combined["fp"] - rule["fp"] if joined else None,
    }


def _verified_samples(manifest, b2_report, capture_dir):
    report = json.loads(b2_report.read_bytes())
    if digest(manifest) != report["manifest_sha256"]:
        raise ValueError("B2 manifest hash mismatch")
    test = json.loads(manifest.read_bytes())["test"]
    expected = report["partitions"]["test"]
    samples = []
    for entry, source in zip(test["samples"], expected["sources"], strict=True):
        receipt_path = manifest.parent / entry["report"]
        if digest(receipt_path) != source["report_sha256"]:
            raise ValueError("B1 receipt hash mismatch")
        receipt = json.loads(receipt_path.read_bytes())
        for key in ("sample_id", "capture_sha256", "labels_sha256", "output_sha256"):
            if receipt[key] != source[key]:
                raise ValueError("B1 and B2 sample metadata differ")
        if receipt["capture_id"] != expected["capture_id"]:
            raise ValueError("unexpected capture")
        name = Path(entry["features"]).stem.removesuffix("-flow-v1")
        capture = capture_dir / (name + ".pcapng")
        if not name or digest(capture) != receipt["capture_sha256"]:
            raise ValueError("PCAP sample hash mismatch")
        samples.append(Sample(name, capture, receipt))
    if len({sample.name for sample in samples}) != len(samples):
        raise ValueError("duplicate sample name")
    return samples


def collect_rule_logs(samples, engine, output_dir, final_report):
    """Run the fixed rules on the saved capture files with the existing engine."""
    if digest(RULES) != RULES_SHA256:
        raise ValueError("the frozen A8 rules were modified")
    engine = engine.resolve(strict=True)
    output_dir.mkdir()
    result = {"rules_sha256": RULES_SHA256, "engine_sha256": digest(engine),
              "final_report_sha256": digest(final_report), "samples": {}}
    for sample in samples:
        log = output_dir / (sample.name + ".jsonl")
        diagnostics = output_dir / (sample.name + ".stderr")
        with log.open("xb") as stdout, diagnostics.open("xb") as stderr:
            subprocess.run([str(engine), "--mode", "pcap", "--input", str(sample.capture.resolve()),
                            "--rules", str(RULES), "--log", "-"],
                           stdout=stdout, stderr=stderr, check=True)
        if digest(sample.capture) != sample.receipt["capture_sha256"]:
            raise ValueError("PCAP changed during the rule run")
        result["samples"][sample.receipt["sample_id"]] = {
            "capture_sha256": sample.receipt["capture_sha256"], "log_sha256": digest(log),
            "diagnostics_sha256": digest(diagnostics),
        }
    if digest(RULES) != RULES_SHA256 or digest(engine) != result["engine_sha256"]:
        raise ValueError("rule run dependencies changed")
    with (output_dir / "receipt.json").open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")


def _signature(key, start, end, side, forward, backward):
    return key, start, end, *((forward, backward) if side == 0 else (backward, forward))


def _engine_signature(row):
    source = int(ipaddress.IPv4Address(row["src_ip"])), row["src_port"]
    destination = int(ipaddress.IPv4Address(row["dst_ip"])), row["dst_port"]
    key, side = key_and_side({"tcp": 6, "udp": 17}[row["protocol"]], source, destination)
    counts = [(row[direction]["packets"], row[direction]["bytes"]) for direction in ("fwd", "bwd")]
    return _signature(key, row["first_seen_us"], row["last_seen_us"], side, *counts)


def _rule_observations(stream, expected_packets):
    expired = defaultdict(list)
    detected = set()
    stats = None
    line_count = 0
    for line_count, line in enumerate(stream, 1):
        row = json.loads(line)
        if (stats is not None or row["schema_version"] != 1 or row["event_id"] != line_count
                or row["mode"] != "pcap" or row["enforced"] is not False):
            raise ValueError("invalid offline rule log provenance or sequence")
        event = row["event_type"]
        if event == "stats":
            stats = row
        elif event == "flow" and row["reason"] == "expired":
            expired[_engine_signature(row)].append(row["flow_id"])
        elif ((event == "alert" and row["action"] in ("alert", "drop"))
              or (event == "verdict" and row["action"] == "drop")):
            if row["flow_id"] is not None:
                detected.add(row["flow_id"])
    if (not stats or stats["capture_complete"] is not True or stats["rules_enabled"] is not True
            or stats["packets_total"] != expected_packets or stats["processing_errors"] != 0
            or stats["log_events_failed"] != 0 or stats["log_events_dropped"] != 0
            or stats["log_io_errors"] != 0 or stats["log_events_written"] != line_count):
        raise ValueError("incomplete rule run or different packet count")
    return expired, detected


def _regenerate_identities(sample, labels, tshark):
    receipt = sample.receipt
    capture_id, sample_id = receipt["capture_id"], receipt["sample_id"]
    core, captured = (tuple(map(parse_timestamp, receipt[key])) for key in ("core_utc", "captured_utc"))
    if digest(labels) != receipt["labels_sha256"]:
        raise ValueError("label subset hash mismatch")
    if sample_identity(capture_id, receipt["capture_sha256"], core) != sample_id:
        raise ValueError("sample ID mismatch")
    intervals, _ = read_labels(labels, capture_id, core)
    identities = {}

    def record(interval, snapshot, side):
        _, fwd, bwd, fwd_bytes, bwd_bytes, *_ = snapshot["features"]
        key = capture_id, sample_id, snapshot["flow_id"]
        signature = _signature(interval.key, interval.start, interval.end, side,
                               (fwd, fwd_bytes), (bwd, bwd_bytes))
        if key in identities:
            raise ValueError("duplicate B1 flow identity")
        identities[key] = (signature, interval.label)

    capture_name = str(sample.capture.resolve())
    if os.name != "nt" and tshark.suffix.lower() == ".exe":
        capture_name = subprocess.check_output(["wslpath", "-w", capture_name], text=True).strip()
    packets = read_pcap(tshark, capture_name)
    try:
        snapshots, report = extract(packets, intervals, core, captured, on_match=record)
    finally:
        packets.close()
    records = ({"capture_id": capture_id, "sample_id": sample_id, **row} for row in snapshots)
    with TemporaryDirectory() as directory:
        path = Path(directory)
        write_results(path / "features", path / "report", records, report)
    if report["output_sha256"] != receipt["output_sha256"]:
        raise ValueError("regenerated B1 features differ from the frozen sample")
    return identities, sum(report["capture_packets"].values())


def _rule_flags(identities, expired, detected):
    multiplicities = Counter(signature for signature, _ in identities.values())
    flags = {}
    for key, (signature, label) in identities.items():
        matches = expired.get(signature, ())
        unique = multiplicities[signature] == 1 and len(matches) == 1
        flags[key] = label, matches[0] in detected if unique else None
    return flags


def compare_frozen_predictions(samples, labels, tshark, logs_dir, final_dir,
                               output_report, output_flags):
    receipt = json.loads((logs_dir / "receipt.json").read_bytes())
    final_report_bytes = (final_dir / "report.json").read_bytes()
    if (receipt["rules_sha256"] != RULES_SHA256
            or receipt["final_report_sha256"] != hashlib.sha256(final_report_bytes).hexdigest()):
        raise ValueError("rule runs do not reference the frozen baseline and final report")
    final_report = json.loads(final_report_bytes)
    predictions = (final_dir / "flow-predictions.jsonl").read_bytes()
    predictions_sha = hashlib.sha256(predictions).hexdigest()
    if final_report["stage"] != "B4-final" or predictions_sha != final_report["flow_predictions_sha256"]:
        raise ValueError("Flow predictions differ from the frozen final report")
    flags = {}
    source_summaries = []
    for sample in samples:
        sample_id = sample.receipt["sample_id"]
        source = receipt["samples"][sample_id]
        log = logs_dir / (sample.name + ".jsonl")
        diagnostics = logs_dir / (sample.name + ".stderr")
        if (source["capture_sha256"] != sample.receipt["capture_sha256"]
                or source["log_sha256"] != digest(log)
                or source["diagnostics_sha256"] != digest(diagnostics)):
            raise ValueError("rule run digest mismatch")
        identities, packets = _regenerate_identities(sample, labels, tshark)
        with log.open("rb") as stream:
            expired, detected = _rule_observations(stream, packets)
        sample_flags = _rule_flags(identities, expired, detected)
        flags.update(sample_flags)
        source_summaries.append({"sample_id": sample_id, "packets": packets,
                                 "joined_flows": sum(flag is not None for _, flag in sample_flags.values()),
                                 **source})
    targets, ai, rules, records = [], [], [], []
    for line in predictions.splitlines():
        row = json.loads(line)
        key = row["capture_id"], row["sample_id"], row["flow_id"]
        if key not in flags:
            raise ValueError("extra, duplicate or unverified test Flow")
        label, rule_flag = flags.pop(key)
        if row["label"] != label or row["target"] != int(label != "BENIGN"):
            raise ValueError("test Flow target mismatch")
        targets.append(row["target"])
        ai.append(row["ai_detected"])
        rules.append(rule_flag)
        records.append({"capture_id": key[0], "sample_id": key[1], "flow_id": key[2],
                        "rule_detected": rule_flag})
    if flags:
        raise ValueError("missing frozen test predictions")
    result = compare_rule_and_ai(targets, ai, rules)
    result.update({"rules_sha256": RULES_SHA256, "engine_sha256": receipt["engine_sha256"],
                   "predictions_sha256": predictions_sha, "samples": source_summaries,
                   "final_report_sha256": receipt["final_report_sha256"]})
    write_results(output_flags, output_report, records, result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    common = argparse.ArgumentParser(add_help=False)
    for name in ("manifest", "b2-report", "capture-dir", "final-dir", "logs-dir"):
        common.add_argument("--" + name, type=Path, required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    collect = commands.add_parser("collect", parents=[common])
    collect.add_argument("--engine", type=Path, required=True)
    compare = commands.add_parser("compare", parents=[common])
    for name in ("labels", "tshark", "output-report", "output-flags"):
        compare.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    final_report = args.final_dir / "report.json"
    if not final_report.is_file() or not (args.final_dir / "flow-predictions.jsonl").is_file():
        parser.error("the frozen B4 test evaluation must be complete")
    samples = _verified_samples(args.manifest, args.b2_report, args.capture_dir)
    if args.command == "collect":
        collect_rule_logs(samples, args.engine, args.logs_dir, final_report)
    else:
        result = compare_frozen_predictions(samples, args.labels, args.tshark, args.logs_dir,
                                            args.final_dir, args.output_report, args.output_flags)
        print(json.dumps(result, allow_nan=False))


if __name__ == "__main__":
    main()

"""Retrain three Flow-v1 schedules with verified IoT-23 training additions only."""
import argparse
from collections import Counter
from dataclasses import asdict
import json
from pathlib import Path

from tools import ddos_transfer_iot23 as iot
from tools.b0_pcap_join import digest
from tools.b4_metrics import evaluate
from tools.evaluate_snapshot_timing import (
    BUDGET, BUNDLE, group_flows, load_rows, measure, refit, select_threshold,
)
from tools.snapshot_timing import SCHEDULES, check_baseline, final_states, read_packets

IOT = Path("build-ddos-transfer-work/iot23-34-1")
PRIOR = Path("docs/snapshot-timing-2026-12-12.json")
JOIN = Path("docs/ddos-transfer-validation-2026-12-02.json")
POLICIES = ("baseline", "B", "C")
ADDITIONS = {
    "control": (),
    "attack_only": ("DDoS",),
    "normal_only": ("BENIGN",),
    "both": ("BENIGN", "DDoS"),
}


def check_sources(partitions, extra):
    """Reject a repeated capture or sample, even if a different filename was used."""
    for field in ("capture_sha256", "sample_id"):
        seen = {extra[field]}
        for role in ("train", "validation", "test"):
            for sample in partitions[role]:
                if sample[field] in seen:
                    raise ValueError(f"duplicate {field} in {role}")
                seen.add(sample[field])


def additions(receipt, decoded, tshark):
    capture, labels, reference = IOT / "capture.pcap", IOT / "conn.log.labeled", IOT / "features.jsonl"
    if digest(capture) != iot.CAPTURE_SHA256 or digest(labels) != iot.LABELS_SHA256:
        raise ValueError("IoT-23 capture or labels changed")
    if digest(reference) != receipt["output_sha256"]:
        raise ValueError("IoT-23 reference features changed")
    packets = read_packets(capture, "iot", decoded, tshark, iot.CAPTURE_SHA256)
    if len(packets) != iot.EXPECTED_PACKETS:
        raise ValueError("unexpected IoT-23 packet count")
    truth = iot.read_labels(labels)
    result = {}
    for key in POLICIES:
        rows, stats = iot.classify_snapshots(packets, *truth, schedule=SCHEDULES[key])
        if stats["matched_by_label"] != receipt["matched_by_label"]:
            raise ValueError("IoT-23 label coverage changed")
        if key == "baseline":
            check_baseline(rows, reference, receipt["capture_id"], receipt["sample_id"])
            baseline = final_states(rows)
        elif final_states(rows) != baseline:
            raise ValueError("schedule changed IoT-23 cohort")
        result[key] = rows
    return result


def training_set(original, extra, arm):
    selected = [row for row in extra if row["label"] in ADDITIONS[arm]]
    return original + selected


def early_evidence(flows, threshold):
    triggers = Counter()
    tied = 0
    for flow in flows:
        last = flow[-1][0]
        if last["label"] == "BENIGN":
            continue
        hits = [(row, score) for row, score in flow if score >= threshold
                and row["emitted_at_us"] < last["observed_at_us"]]
        if hits:
            triggers[hits[0][0]["trigger"]] += 1
            tied += max(score for _, score in hits) == threshold
    return {"first_trigger": dict(triggers), "peak_equals_threshold": tied}


def trial(rows, train, path, config):
    scores = refit(dict(rows, train=train), path, config)
    validation = group_flows(rows["validation"], scores["validation"])
    threshold = select_threshold(validation)
    test = group_flows(rows["test"], scores["test"])
    ranking = evaluate([int(flow[0][0]["label"] != "BENIGN") for flow in test],
                       [max(score for _, score in flow) for flow in test], threshold)
    return {
        "model_sha256": digest(path),
        "training_snapshots": dict(Counter(r["label"] for r in train)),
        "enabled": threshold <= 1,
        "validation": measure(validation, threshold),
        "test": measure(test, threshold),
        "test_early_evidence": early_evidence(test, threshold),
        "test_average_precision": ranking["average_precision"],
    }


def run(replay, output, decoded, tshark):
    prior = json.loads(PRIOR.read_bytes())
    receipt = json.loads(JOIN.read_bytes())["external_label_join"]
    partitions = prior["replay"]["partitions"]
    check_sources(partitions, receipt)
    if digest(BUNDLE / "manifest.json") != prior["bundle_sha256"] or BUDGET != prior["validation_fp_budget"]:
        raise ValueError("B5 settings changed")
    config = json.loads((BUNDLE / "manifest.json").read_bytes())["model_config"]
    schedules = {key: asdict(SCHEDULES[key]) for key in POLICIES}
    if any(prior["replay"]["schedules"][key] != value for key, value in schedules.items()):
        raise ValueError("unexpected snapshot schedules")
    output.mkdir(parents=True, exist_ok=False)
    extra = additions(receipt, decoded, tshark)
    report = {
        "experiment": "Flow-v1-IoT23-training", "prior_sha256": digest(PRIOR),
        "iot_capture_sha256": iot.CAPTURE_SHA256, "iot_labels_sha256": iot.LABELS_SHA256,
        "iot_flows": receipt["matched_by_label"], "iot_single_packet_ddos": sum(
            r["final"] and r["label"] == "DDoS" and sum(r["features"][1:3]) == 1
            for r in extra["baseline"]),
        "validation_fp_budget": BUDGET, "schedules": schedules, "policies": {},
    }
    for key in POLICIES:
        rows = {role: load_rows(replay, samples, key) for role, samples in partitions.items()}
        policy = report["policies"][key] = {}
        for arm in ADDITIONS:
            train = training_set(rows["train"], extra[key], arm)
            result = trial(rows, train, output / f"{key}-{arm}.txt", config)
            if arm == "control":
                previous = prior["policies"][key]
                if (result["model_sha256"] != previous["refit_model_sha256"]
                        or any(result[part] != expected for part, expected in previous["retrained"].items())):
                    raise ValueError(f"{key} failed to reproduce prior results")
            policy[arm] = result
            print(key, arm, result["validation"]["tp"], result["test"]["tp"], flush=True)
    (output / "report.json").write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--decoded", type=Path)
    source.add_argument("--tshark", type=Path)
    args = parser.parse_args()
    run(args.replay, args.output, args.decoded, args.tshark)


if __name__ == "__main__":
    main()

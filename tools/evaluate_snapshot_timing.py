"""Measure early Flow alerts with the frozen B5 bundle, then refit on Wednesday only."""
import argparse
from collections import defaultdict
from dataclasses import asdict
import json
from pathlib import Path
from statistics import median
from time import process_time

from tools.b0_pcap_join import digest
from tools.b4_metrics import operating_point
from tools.b5_infer import SnapshotScorer
from tools.boosting_candidates import _fit_lightgbm
from tools.snapshot_timing import SCHEDULES

BUNDLE = Path("build-b5-work/lightgbm-flow-v1-b5-1")
BUDGET = 31


def load_rows(directory, samples, key):
    rows = []
    for sample in samples:
        path = directory / (sample["source"] + "-" + key + ".jsonl")
        if digest(path) != sample["sha256"][key]:
            raise ValueError(f"replay file changed: {path}")
        with path.open(encoding="utf-8") as stream:
            rows.extend(dict(json.loads(line), sample=sample["sample_id"]) for line in stream)
    return rows


def group_flows(rows, scores):
    flows = defaultdict(list)
    for row, score in zip(rows, scores, strict=True):
        flows[row["sample"], row["flow_id"]].append((row, float(score)))
    for flow in flows.values():
        last = flow[-1][0]
        if not last["final"] or any(r["final"] or r["label"] != last["label"] for r, _ in flow[:-1]):
            raise ValueError("incomplete or mixed-label Flow")
    return list(flows.values())


def select_threshold(validation):
    targets = [int(flow[0][0]["label"] != "BENIGN") for flow in validation]
    scores = [max(score for _, score in flow) for flow in validation]
    return operating_point(targets, scores, BUDGET)["threshold"]


def measure(flows, threshold):
    """Early means emitted strictly before the last observed packet time, not before idle expiry."""
    result = {"threshold": threshold, "attacks": 0, "normal": 0, "early_inputs": 0, "tp": 0,
              "early_tp": 0, "fp": 0, "normal_alert_snapshots": 0}
    lead, first_input, early_scores = [], [], []
    for flow in flows:
        last = flow[-1][0]
        end = last["observed_at_us"]
        alerts = [r["emitted_at_us"] for r, score in flow if score >= threshold]
        if last["label"] == "BENIGN":
            result["normal"] += 1
            result["fp"] += bool(alerts)
            result["normal_alert_snapshots"] += len(alerts)
            continue
        result["attacks"] += 1
        first = flow[0][0]["emitted_at_us"]
        if first < end:
            result["early_inputs"] += 1
            first_input.append(end - first)
            early_scores.append(max(score for r, score in flow if r["emitted_at_us"] < end))
        if alerts:
            result["tp"] += 1
            if min(alerts) < end:
                result["early_tp"] += 1
                lead.append(end - min(alerts))
    result["median_early_alert_lead_us"] = median(lead) if lead else None
    result["median_early_input_lead_us"] = median(first_input) if first_input else None
    result["median_early_attack_score"] = median(early_scores) if early_scores else None
    result["max_early_attack_score"] = max(early_scores, default=None)
    return result


def refit(rows, path, config):
    import numpy as np
    import lightgbm as lgb

    # Same population moments and input order as B2, without using validation/test data.
    train = np.asarray([r["features"] for r in rows["train"]], dtype=np.float64)
    mean = np.zeros(train.shape[1])
    m2 = np.zeros_like(mean)
    for n, values in enumerate(train, 1):
        delta = values - mean
        mean += delta / n
        m2 += delta * (values - mean)
    scale = np.sqrt(m2 / len(train))
    scale[scale == 0] = 1

    def matrix(role):
        values = train if role == "train" else np.asarray([r["features"] for r in rows[role]], dtype=np.float64)
        return ((values - mean) / scale).astype(np.float32)

    y = np.asarray([r["label"] != "BENIGN" for r in rows["train"]], dtype=np.int8)
    fitted = _fit_lightgbm(lgb, matrix("train"), y, matrix("validation"), path, config["seed"])
    if fitted["config"] != config:
        raise ValueError("training configuration differs from B5")
    return {"validation": fitted["scores"], "test": fitted["predict"](matrix("test"))}


def compare(directory, output):
    replay = json.loads((directory / "replay.json").read_bytes())
    manifest = json.loads((BUNDLE / "manifest.json").read_bytes())
    if replay["schedules"] != {key: asdict(schedule) for key, schedule in SCHEDULES.items()}:
        raise ValueError("replay schedules differ from experiment")
    if manifest["validation"]["maximum_normal_false_positives"] != BUDGET:
        raise ValueError("different validation budget from B5")
    predict = SnapshotScorer(BUNDLE).predict
    output.mkdir(parents=True, exist_ok=False)
    report = {"experiment": "Flow-v1-timing-1", "bundle_sha256": digest(BUNDLE / "manifest.json"),
              "validation_fp_budget": BUDGET, "replay": replay, "policies": {}}
    requests = {}
    for key in SCHEDULES:
        rows = {part: load_rows(directory, samples, key) for part, samples in replay["partitions"].items()}
        model_path = output / (key + ".txt")
        retrained = refit(rows, model_path, manifest["model_config"])
        fixed_flows, refit_flows = {}, {}
        for part in ("validation", "test"):
            batch = [{"feature_schema": "Flow-v1", "features": r["features"]} for r in rows[part]]
            requests[key, part] = batch
            scores = [predict(request)["score"] for request in batch]
            if key == "baseline" and scores != retrained[part].tolist():
                raise ValueError(f"refitted baseline does not reproduce {part}")
            fixed_flows[part] = group_flows(rows[part], scores)
            refit_flows[part] = group_flows(rows[part], retrained[part])

        policy = {"snapshots": {k: len(v) for k, v in rows.items()}, "refit_model_sha256": digest(model_path)}
        for name, flows, threshold in [
            ("fixed", fixed_flows, manifest["threshold"]),
            ("recalibrated", fixed_flows, select_threshold(fixed_flows["validation"])),
            ("retrained", refit_flows, select_threshold(refit_flows["validation"])),
        ]:
            policy[name] = {part: measure(groups, threshold) for part, groups in flows.items()}
        if key == "baseline" and policy["fixed"] != policy["retrained"]:
            raise ValueError("baseline threshold mismatch")
        report["policies"][key] = policy
        print(key, json.dumps(policy), flush=True)

    # Single-request B5 API on matched snapshots only. Model is already warm.
    order = list(SCHEDULES)
    for repeat in range(3):
        for key in order:
            seconds = {}
            for role in ("validation", "test"):
                start = process_time()
                for request in requests[key, role]:
                    predict(request)
                seconds[role] = process_time() - start
            report["policies"][key].setdefault("inference_cpu_s", []).append(seconds)
        order = order[1:] + order[:1]
    for key, policy in report["policies"].items():
        extraction = [sum(sample["extraction_cpu_s"][key][i] for role in ("validation", "test")
                          for sample in replay["partitions"][role]) for i in range(3)]
        inference = [sum(times.values()) for times in policy["inference_cpu_s"]]
        policy["median_extraction_cpu_s"] = median(extraction)
        policy["median_inference_cpu_s"] = median(inference)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = compare(args.replay, args.output)
    (args.output / "report.json").write_text(json.dumps(result, allow_nan=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

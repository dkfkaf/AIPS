"""Evaluate the fixed Friday DDoS thresholds on the separate IoT-23 capture."""
import argparse
from collections import Counter
from importlib import import_module
import json
from pathlib import Path

from tools.b3_train_candidates import (
    FEATURE_NAMES, IDENTITY_FIELDS, SCHEMA_PATH, VERSION, _metadata, _sha256,
)
from tools.b4_evaluate import _write_new, flow_scores, maximum_false_positives
from tools.b4_metrics import evaluate
from tools.b5_infer import _scaler_parameters
from tools.ddos_transfer_calibration import ARTIFACTS, EVIDENCE, ROOT, score_model, verified_bytes
from tools.ddos_transfer_iot23 import CAPTURE_ID, CAPTURE_SHA256, LABELS_SHA256


def load_external_rows(features_path, receipt):
    if (receipt["capture_id"] != CAPTURE_ID or receipt["capture_sha256"] != CAPTURE_SHA256
            or receipt["labels_sha256"] != LABELS_SHA256
            or receipt["schema_version"] != VERSION or receipt["feature_names"] != list(FEATURE_NAMES)):
        raise ValueError("unexpected external capture, labels or feature schema")
    payload = verified_bytes(features_path, receipt["output_sha256"])
    rows, next_snapshot = [], {}
    finals, counts = set(), Counter()
    for line in payload.splitlines():
        row = json.loads(line)
        label = row["label"]
        if label not in {"BENIGN", "DDoS"}:
            raise ValueError("expected exact normal or DDoS label")
        row["target"] = int(label == "DDoS")
        _metadata(row, CAPTURE_ID, {receipt["sample_id"]})
        key = tuple(row[field] for field in IDENTITY_FIELDS[:-1])
        snapshot_id = next_snapshot.get(key, 1)
        if key in finals or row["snapshot_id"] != snapshot_id:
            raise ValueError("incomplete or duplicate external Flow snapshots")
        next_snapshot[key] = snapshot_id + 1
        if row["final"]:
            finals.add(key)
            counts[label] += 1
        rows.append(row)
    if (len(rows) != receipt["snapshot_count"] or len(finals) != len(next_snapshot)
            or dict(counts) != receipt["matched_by_label"] or set(counts) != {"BENIGN", "DDoS"}):
        raise ValueError("external class counts or snapshot counts differ from extraction evidence")
    return rows, counts


def evaluate_external(calibration_path, features_path, features_receipt, scaler_path):
    calibration_bytes = calibration_path.read_bytes()
    calibration = json.loads(calibration_bytes)
    if (calibration["stage"] != "ddos-transfer-calibration" or calibration["schema_version"] != VERSION
            or calibration["source_role"] != "calibration_only"
            or calibration["source"]["capture_id"] == CAPTURE_ID
            or calibration["aggregation"] != "max_snapshot_score_per_flow"
            or calibration["alert_comparison"] != "score_gte_threshold"
            or calibration["models"].keys() != ARTIFACTS.keys()):
        raise ValueError("expected a separate frozen DDoS calibration")
    verified_bytes(SCHEMA_PATH, calibration["feature_schema_sha256"])
    scaler = json.loads(verified_bytes(scaler_path, calibration["scaler_sha256"]))
    mean, scale = _scaler_parameters(scaler, list(FEATURE_NAMES))
    receipt_bytes = features_receipt.read_bytes()
    receipt = json.loads(receipt_bytes)
    rows, counts = load_external_rows(features_path, receipt)
    features = [[(value - center) / denominator for value, center, denominator in
                 zip(row["features"], mean, scale, strict=True)] for row in rows]
    budget = calibration["fpr_budget"]
    fp_limit = maximum_false_positives(f"{budget['numerator']}/{budget['denominator']}", counts["BENIGN"])
    models = {}
    for name, frozen in calibration["models"].items():
        bundle = json.loads(verified_bytes(ROOT / EVIDENCE[name], frozen["bundle_evidence_sha256"]))["bundle"]
        filename = ARTIFACTS[name]
        if (bundle["model_version"] != frozen["model_version"]
                or bundle["files"][filename] != frozen["model_sha256"]
                or bundle["files"]["scaler.json"] != calibration["scaler_sha256"]
                or bundle["threshold"] != frozen["original_threshold"]
                or frozen["threshold"] != frozen["calibration_metrics"]["threshold"]
                or frozen["calibration_metrics"]["fp"] > budget["max_false_positives"]
                or any(import_module(package).__version__ != version
                       for package, version in bundle["dependencies"].items())):
            raise ValueError(f"{name} provenance or frozen threshold mismatch")
        path = ROOT / "build-b5-work" / bundle["model_version"] / filename
        payload = verified_bytes(path, frozen["model_sha256"])
        flows = flow_scores(rows, score_model(name, payload, features))
        targets = [flow["target"] for flow in flows]
        scores = [flow["score"] for flow in flows]
        fixed = evaluate(targets, scores, frozen["threshold"])
        models[name] = {
            "model_sha256": frozen["model_sha256"],
            "original_threshold": evaluate(targets, scores, frozen["original_threshold"]),
            "friday_calibrated_threshold": fixed,
            "friday_calibrated_within_false_positive_budget": fixed["fp"] <= fp_limit,
        }
    return {
        "stage": "ddos-transfer-external-test",
        "schema_version": VERSION,
        "source_role": "external_test_only",
        "calibration_sha256": _sha256(calibration_bytes),
        "features_receipt_sha256": _sha256(receipt_bytes),
        "features_sha256": receipt["output_sha256"],
        "capture_id": CAPTURE_ID,
        "capture_sha256": CAPTURE_SHA256,
        "labels_sha256": LABELS_SHA256,
        "tested_flow_counts": dict(counts),
        "tested_snapshot_count": len(rows),
        "max_false_positives_at_same_rate": fp_limit,
        "models": models,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("calibration", "features", "features-receipt", "scaler", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    report = evaluate_external(args.calibration, args.features, args.features_receipt, args.scaler)
    _write_new(args.output, report)


if __name__ == "__main__":
    main()

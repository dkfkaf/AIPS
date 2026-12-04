"""Freeze experimental DDoS thresholds using the previously inspected Friday split."""
import argparse
from importlib import import_module
import json
from pathlib import Path

from tools.b3_train_candidates import (
    FEATURE_NAMES, VERSION, _load_dataset, _sha256, load_inputs,
)
from tools.b4_evaluate import _write_new, flow_scores, maximum_false_positives
from tools.b4_inference import _features, _load_classifier, inference_threads
from tools.b4_metrics import evaluate, operating_point


ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = {"xgboost": "xgboost.json", "lightgbm": "lightgbm.txt"}
EVIDENCE = {
    "xgboost": "docs/b5-validation-2026-11-30.json",
    "lightgbm": "docs/lightgbm-b5-validation-2026-12-02.json",
}
COUNTS = ("tp", "fp", "tn", "fn")
SOURCE_KEYS = ("capture_id", "original_capture_md5", "attack_executions")


def verified_bytes(path, expected_sha256):
    if path.is_symlink():
        raise ValueError(f"unexpected symlink: {path}")
    payload = path.read_bytes()
    if _sha256(payload) != expected_sha256:
        raise ValueError(f"SHA-256 differs from recorded evidence: {path}")
    return payload


def score_model(name, payload, features):
    """Batch-score features already transformed by the verified B2 scaler."""
    import numpy as np

    matrix = _features(np, features)
    if name == "xgboost":
        predict = _load_classifier(name, payload)
        with inference_threads():
            return predict(matrix)

    if name != "lightgbm":
        raise ValueError(f"unsupported DDoS calibration model: {name}")
    import lightgbm

    model = lightgbm.Booster(model_str=payload.decode("utf-8"))
    if model.num_feature() != len(FEATURE_NAMES):
        raise ValueError("unexpected LightGBM feature count")
    return model.predict(matrix, num_threads=1)


def calibrate_model(name, evidence_bytes, evidence, inputs, dataset, budget):
    bundle = evidence["bundle"]
    bundle_dir = ROOT / "build-b5-work" / bundle["model_version"]
    files = bundle["files"]
    if (json.loads((bundle_dir / "manifest.json").read_bytes()) != bundle
            or bundle["feature_schema"] != VERSION
            or bundle["feature_names"] != list(FEATURE_NAMES)
            or bundle["provenance"]["b2_report_sha256"] != inputs.b2_report_sha256
            or any(import_module(package).__version__ != value
                   for package, value in bundle["dependencies"].items())):
        raise ValueError(f"{name} bundle metadata disagrees with calibration inputs")
    for filename, expected in (("scaler.json", inputs.scaler),
                               ("flow_features.schema.json", inputs.schema)):
        if verified_bytes(bundle_dir / filename, files[filename]) != expected:
            raise ValueError(f"{name} bundle uses a different {filename}")

    artifact_name = ARTIFACTS[name]
    model_sha256 = files[artifact_name]
    payload = verified_bytes(bundle_dir / artifact_name, model_sha256)
    if name == "xgboost":
        original = json.loads(verified_bytes(
            ROOT / "build-b4-work/final-2026-11-30/report.json",
            bundle["provenance"]["b4_final_report_sha256"],
        ))
    else:
        original = evidence["friday_fixed_threshold"]
    if (original["test_sha256"] != dataset.sha256
            or original["model_sha256"] != model_sha256
            or original["overall"]["threshold"] != bundle["threshold"]):
        raise ValueError(f"{name} prior Friday evaluation does not match these inputs")

    flows = flow_scores(dataset.rows, score_model(name, payload, dataset.features))
    targets = [flow["target"] for flow in flows]
    scores = [flow["score"] for flow in flows]
    original_metrics = evaluate(targets, scores, bundle["threshold"])
    if any(original_metrics[key] != original["overall"][key] for key in COUNTS):
        raise ValueError(f"{name} Friday results do not reproduce the frozen baseline")
    calibration = operating_point(targets, scores, budget)
    return {
        "model_version": bundle["model_version"],
        "model_sha256": model_sha256,
        "bundle_evidence_sha256": _sha256(evidence_bytes),
        "dependencies": bundle["dependencies"],
        "original_threshold": bundle["threshold"],
        "original_metrics": original_metrics,
        "threshold": calibration["threshold"],
        "calibration_metrics": calibration,
    }


def freeze_thresholds(splits_dir, source_manifest):
    inputs = load_inputs(splits_dir)
    report = json.loads(verified_bytes(splits_dir / "report.json", inputs.b2_report_sha256))
    record = json.loads(verified_bytes(source_manifest, report["manifest_sha256"]))
    partition = report["partitions"]["test"]
    source = {key: partition[key] for key in SOURCE_KEYS}
    if (any(record["test"][key] != value for key, value in source.items())
            or set(source["attack_executions"]) != {"DDoS"}
            or set(partition["flows_by_label"]) != {"BENIGN", "DDoS"}):
        raise ValueError("expected the correctly labeled CIC-IDS2017 Friday DDoS sample")
    dataset = _load_dataset(splits_dir, "test", partition)
    execution = source["attack_executions"]["DDoS"]
    if any(row["attack_execution"] != (execution if row["target"] else None)
           for row in dataset.rows):
        raise ValueError("snapshot attack execution does not match source provenance")

    normal = partition["flows_by_class"]["normal"]
    evidence = {name: (ROOT / path).read_bytes() for name, path in EVIDENCE.items()}
    manifests = {name: json.loads(payload) for name, payload in evidence.items()}
    validation = manifests["xgboost"]["bundle"]["validation"]
    numerator, denominator = validation["maximum_normal_false_positives"], validation["normal_flows"]
    if (numerator, denominator) != (31, 7697):
        raise ValueError("expected the recorded threshold-selection tolerance of 31/7697")
    budget = maximum_false_positives(f"{numerator}/{denominator}", normal)
    return {
        "stage": "ddos-transfer-calibration",
        "schema_version": VERSION,
        "source_role": "calibration_only",
        "scaler_sha256": _sha256(inputs.scaler),
        "feature_schema_sha256": _sha256(inputs.schema),
        "aggregation": "max_snapshot_score_per_flow",
        "alert_comparison": "score_gte_threshold",
        "source": {
            "dataset": "CIC-IDS2017",
            **source,
            "snapshots": len(dataset.rows),
            "normal_flows": normal,
            "attack_flows": partition["flows_by_class"]["attack"],
            "normalized_sha256": dataset.sha256,
            "b2_report_sha256": inputs.b2_report_sha256,
            "source_manifest_sha256": report["manifest_sha256"],
        },
        "fpr_budget": {
            "numerator": numerator,
            "denominator": denominator,
            "max_false_positives": budget,
        },
        "models": {
            name: calibrate_model(name, evidence[name], manifests[name], inputs, dataset, budget)
            for name in ARTIFACTS
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--splits-dir", type=Path, default=ROOT / "build-b2-work/splits-2026-11-27")
    parser.add_argument("--source-manifest", type=Path,
                        default=ROOT / "build-b2-work/manifest-2026-11-27.json")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = freeze_thresholds(args.splits_dir, args.source_manifest)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    _write_new(args.output, report)


if __name__ == "__main__":
    main()

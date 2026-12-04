"""Train additional boosting candidates and compare with the frozen B3 XGBoost."""

import argparse
from collections import Counter
from pathlib import Path
import platform
from statistics import median
from tempfile import TemporaryDirectory

from tools.b3_train_candidates import (
    VERSION, _json_bytes, _publish, _sha256, load_inputs, write_validation_scores,
)
from tools.b4_evaluate import _artifact, _trusted_manifest, flow_scores, read_validation_scores
from tools.b4_inference import _features, _load_classifier, inference_threads, measure_inference
from tools.b4_metrics import evaluate, operating_point


FALSE_POSITIVE_LIMIT = 31
TIMING_ROUNDS = 3


def _checked_predictor(np, predict):
    def checked(features):
        matrix = _features(np, features)
        scores = np.asarray(predict(matrix))
        if (scores.shape != (len(matrix),) or not np.isfinite(scores).all()
                or not ((0 <= scores) & (scores <= 1)).all()):
            raise ValueError("expected one finite probability per snapshot")
        return scores

    return checked


def _dataset_counts(dataset):
    snapshots = Counter(dataset.targets)
    grouped = set(zip(dataset.flow_indices, dataset.targets, strict=True))
    flows = Counter(label for _, label in grouped)
    return {"normal_flows": flows[0], "attack_flows": flows[1],
            "normal_snapshots": snapshots[0], "attack_snapshots": snapshots[1]}


def _measure_all(predictors, validation):
    timings = {name: [] for name in predictors}
    order = list(predictors)
    for start in range(TIMING_ROUNDS):
        for name in order[start:] + order[:start]:
            timings[name].append(measure_inference(predictors[name], validation))
    return {name: {
        "single_snapshot_p50_us": median(row["single_snapshot_p50_us"] for row in rounds),
        "single_snapshot_p95_us": median(row["single_snapshot_p95_us"] for row in rounds),
        "batch_median_us": median(row["batch_median_us"] for row in rounds),
        "rounds": rounds,
    } for name, rounds in timings.items()}


def compare_boosting(splits_dir, b3_dir, b3_evidence, output_dir):
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(f"output directory already exists: {output_dir}")

    import numpy as np
    import xgboost

    from tools.boosting_candidates import train_boosting_candidates

    inputs = load_inputs(splits_dir)
    trained, b3_sha256 = _trusted_manifest(b3_dir, b3_evidence, inputs)
    dataset = inputs.validation
    train_x = np.asarray(inputs.train.features, dtype=np.float32)
    validation = np.asarray(dataset.features, dtype=np.float32)
    labels = np.asarray(inputs.train.targets, dtype=np.int8)
    reference = trained["candidates"]["xgboost"]
    reference_scores = np.asarray(read_validation_scores(b3_dir, reference, dataset))
    reference_path = _artifact(b3_dir, reference["model_file"])
    reference_bytes = reference_path.read_bytes()
    if _sha256(reference_bytes) != reference["model_sha256"]:
        raise ValueError("frozen XGBoost model SHA-256 differs from B3")
    reference_predict = _load_classifier("xgboost", reference_bytes)
    with inference_threads():
        if not np.array_equal(reference_scores, reference_predict(validation)):
            raise ValueError("frozen XGBoost does not reproduce the B3 validation scores")

    with TemporaryDirectory(prefix=".boosting-", dir=output_dir.parent) as temporary:
        stage = Path(temporary)
        candidates = train_boosting_candidates(train_x, labels, validation, stage, trained["seed"])
        (stage / reference_path.name).write_bytes(reference_bytes)
        (stage / "scaler.json").write_bytes(inputs.scaler)
        (stage / "flow_features.schema.json").write_bytes(inputs.schema)
        candidates = {"xgboost": {
            "scores": reference_scores, "predict": reference_predict, "model_file": reference_path.name,
            "package": "xgboost", "package_version": xgboost.__version__,
            "config": reference["config"], "fit_seconds": None,
            "training": {**reference["training"], "trees": reference["config"]["n_estimators"]},
        }, **candidates}
        predictors = {name: _checked_predictor(np, row["predict"]) for name, row in candidates.items()}
        timings = _measure_all(predictors, validation)
        results = {}
        for name, candidate in candidates.items():
            model_path = stage / candidate["model_file"]
            score_file = f"{name}-validation.jsonl"
            score_sha = write_validation_scores(stage / score_file, dataset, candidate["scores"])
            if name == "xgboost" and score_sha != reference["validation_scores_sha256"]:
                raise ValueError("frozen XGBoost score file differs from B3")
            flows = flow_scores(dataset.rows, candidate["scores"])
            targets = [row["target"] for row in flows]
            scores = [row["score"] for row in flows]
            point = operating_point(targets, scores, FALSE_POSITIVE_LIMIT)
            metrics = evaluate(targets, scores, point["threshold"])
            results[name] = {
                "source": "frozen_b3" if name == "xgboost" else "fitted_this_run",
                "package": candidate["package"], "package_version": candidate["package_version"],
                "config": candidate["config"], "fit_seconds": candidate["fit_seconds"],
                "model_file": model_path.name, "model_sha256": _sha256(model_path.read_bytes()),
                "model_bytes": model_path.stat().st_size, "reload_verified": True,
                "trees": candidate["training"]["trees"],
                "validation_scores_file": score_file, "validation_scores_sha256": score_sha,
                "validation": metrics, "inference": timings[name],
            }
        report = {
            "stage": "supplemental_boosting_validation", "schema_version": VERSION,
            "environment": {"system": platform.system(), "python": platform.python_version(),
                            "numpy": np.__version__, "cpu_threads": 1},
            "seed": trained["seed"], "maximum_normal_false_positives": FALSE_POSITIVE_LIMIT,
            "b2_report_sha256": inputs.b2_report_sha256, "b3_report_sha256": b3_sha256,
            "schema_sha256": _sha256(inputs.schema), "scaler_sha256": _sha256(inputs.scaler),
            "training_sha256": inputs.train.sha256, "validation_sha256": dataset.sha256,
            "training": _dataset_counts(inputs.train), "validation": _dataset_counts(dataset),
            "models": results,
        }
        (stage / "report.json").write_bytes(_json_bytes(report))
        _publish(stage, output_dir)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("splits-dir", "b3-dir", "b3-evidence", "output-dir"):
        parser.add_argument(f"--{argument}", required=True, type=Path)
    args = parser.parse_args()
    try:
        report = compare_boosting(**vars(args))
    except (ImportError, KeyError, OSError, RuntimeError, TypeError, ValueError) as error:
        parser.exit(2, f"Boosting comparison: {error}\n")
    print(_json_bytes(report).decode(), end="")


if __name__ == "__main__":
    main()

"""Compare B3 candidates on validation, then evaluate a frozen selection."""
import argparse
from fractions import Fraction
import json
from pathlib import Path
import tempfile

from tools.b3_train_candidates import (
    CANDIDATES, FEATURE_NAMES, IDENTITY_FIELDS, VERSION, _json_bytes, _load_dataset, _publish,
    _sha256, load_inputs,
)
from tools.b4_metrics import evaluate, operating_point


DEFAULT_FPR_RATES = ("0.001", "0.005", "0.01")


def maximum_false_positives(rate, normal_count):
    try:
        limit = Fraction(str(rate))
    except (ValueError, ZeroDivisionError) as error:
        raise ValueError("expected a decimal false-positive rate between 0 and 1") from error
    if not 0 <= limit <= 1 or type(normal_count) is not int or normal_count < 0:
        raise ValueError("invalid false-positive rate or normal Flow count")
    return int(limit * normal_count)


def flow_scores(rows, scores):
    """Aggregate each connection by its largest emitted snapshot score."""
    flows = {}
    for row, value in zip(rows, scores, strict=True):
        key = tuple(row[field] for field in IDENTITY_FIELDS[:-1])
        score = float(value)
        if not 0 <= score <= 1:
            raise ValueError("expected a finite probability for every snapshot")
        flow = flows.get(key)
        if flow is None:
            flows[key] = {**dict(zip(IDENTITY_FIELDS[:-1], key, strict=True)), "target": row["target"],
                          "label": row["label"], "score": score, "snapshot_count": 1}
        else:
            if (row["target"], row["label"]) != (flow["target"], flow["label"]):
                raise ValueError("inconsistent Flow label")
            flow["score"] = max(flow["score"], score)
            flow["snapshot_count"] += 1
    return list(flows.values())


def _trusted_manifest(b3_dir, evidence, inputs):
    report_bytes = (b3_dir / "report.json").read_bytes()
    digest = _sha256(report_bytes)
    if digest != json.loads(evidence.read_bytes())["report_sha256"]:
        raise ValueError("B3 report differs from the trusted local training evidence")
    report = json.loads(report_bytes)
    if (report["stage"] != "B3" or report["schema_version"] != VERSION
            or report["feature_names"] != list(FEATURE_NAMES)
            or report["b2_report_sha256"] != inputs.b2_report_sha256
            or report["validation_sha256"] != inputs.validation.sha256
            or report["training_sha256"] != inputs.train.sha256
            or report["scaler_sha256"] != _sha256(inputs.scaler)
            or report["schema_sha256"] != _sha256(inputs.schema)
            or set(report["candidates"]) != set(CANDIDATES)):
        raise ValueError("B2 and B3 provenance disagree")
    return report, digest


def _artifact(directory, filename):
    if Path(filename).name != filename or filename in ("", "..", "."):
        raise ValueError("expected a local B3 artifact filename")
    path = directory / filename
    if path.is_symlink():
        raise ValueError(f"unexpected B3 artifact symlink: {filename}")
    return path


def read_validation_scores(b3_dir, candidate, dataset):
    path = _artifact(b3_dir, candidate["validation_scores_file"])
    payload = path.read_bytes()
    if _sha256(payload) != candidate["validation_scores_sha256"]:
        raise ValueError(f"{path.name} SHA-256 differs from the B3 report")
    scores = []
    for line, expected in zip(payload.splitlines(), dataset.rows, strict=True):
        record = json.loads(line)
        value = record.pop("score")
        if (type(value) not in (float, int) or not 0 <= value <= 1
                or _json_bytes(record) != _json_bytes(expected)):
            raise ValueError(f"{path.name} score or B2 row identity mismatch")
        scores.append(value)
    return scores


def _metrics(flows, threshold):
    return evaluate([row["target"] for row in flows], [row["score"] for row in flows], threshold)


def compare_candidates(splits_dir, b3_dir, evidence, fpr_rates):
    """Compare only Thursday validation snapshots and time the trusted saved models."""
    import numpy as np

    from tools.b4_inference import inference_threads, load_candidate, measure_inference

    inputs = load_inputs(splits_dir)
    b3, b3_digest = _trusted_manifest(b3_dir, evidence, inputs)
    dataset = inputs.validation
    features = np.asarray(dataset.features, dtype=np.float32)
    normal_count = len({flow for flow, label in zip(dataset.flow_indices, dataset.targets, strict=True)
                        if label == 0})
    budgets = {rate: maximum_false_positives(rate, normal_count) for rate in fpr_rates}
    candidates = {}
    for name in CANDIDATES:
        artifact = b3["candidates"][name]
        model = _artifact(b3_dir, artifact["model_file"])
        scores = read_validation_scores(b3_dir, artifact, dataset)
        predict = load_candidate(name, model, artifact)
        with inference_threads():
            if not np.array_equal(predict(features), np.asarray(scores)):
                raise ValueError(f"{name} does not reproduce the B3 validation scores")
        flows = flow_scores(dataset.rows, scores)
        targets = [row["target"] for row in flows]
        values = [row["score"] for row in flows]
        rank_metrics = evaluate(targets, values, 1.0)
        candidates[name] = {
            "model_file": model.name, "model_sha256": artifact["model_sha256"],
            "model_bytes": model.stat().st_size, "score_sha256": artifact["validation_scores_sha256"],
            "validation_average_precision": rank_metrics["average_precision"],
            "validation_pr_auc": rank_metrics["pr_auc"],
            "validation_roc_auc": rank_metrics["roc_auc"],
            "operating_points": {rate: operating_point(targets, values, budget)
                                 for rate, budget in budgets.items()},
            "inference": measure_inference(predict, features),
        }
        del predict
    return {"stage": "B4-validation", "schema_version": VERSION,
            "b2_report_sha256": inputs.b2_report_sha256, "b3_report_sha256": b3_digest,
            "validation_sha256": dataset.sha256, "normal_flows": normal_count,
            "attack_flows": len(set(dataset.flow_indices)) - normal_count,
            "validation_snapshots": len(dataset.rows), "max_false_positives": budgets,
            "candidates": candidates}


def select_model(candidates, rate):
    def sort_key(name):
        candidate = candidates[name]
        point = candidate["operating_points"][rate]
        return (-point["tp"], point["fp"], candidate["inference"]["single_snapshot_p95_us"],
                candidate["model_bytes"], CANDIDATES.index(name))

    return min(candidates, key=sort_key)


def freeze_selection(comparison_bytes, rate):
    comparison = json.loads(comparison_bytes)
    if comparison["stage"] != "B4-validation" or comparison["schema_version"] != VERSION:
        raise ValueError("expected a B4 validation comparison")
    if rate not in comparison["max_false_positives"]:
        raise ValueError("requested false-positive rate was not evaluated on validation")
    candidates = comparison["candidates"]
    if set(candidates) != set(CANDIDATES):
        raise ValueError("expected all four B3 candidates")
    selected = select_model(candidates, rate)
    candidate = candidates[selected]
    point = candidate["operating_points"][rate]
    return {"stage": "B4-selection", "schema_version": VERSION,
            "comparison_sha256": _sha256(comparison_bytes),
            "b2_report_sha256": comparison["b2_report_sha256"],
            "b3_report_sha256": comparison["b3_report_sha256"],
            "validation_sha256": comparison["validation_sha256"],
            "model": selected, "model_file": candidate["model_file"],
            "model_sha256": candidate["model_sha256"], "maximum_normal_fpr": rate,
            "maximum_normal_false_positives": comparison["max_false_positives"][rate],
            "threshold": point["threshold"], "validation": point,
            "validation_has_alert_threshold": point["tp"] > 0, "deployment_mode": "shadow"}


def run_final(splits_dir, b3_dir, evidence, comparison, selection, output_dir):
    """Score the Friday holdout with one model and a previously saved threshold."""
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError("final output directory already exists")
    locked_bytes = selection.read_bytes()
    locked = json.loads(locked_bytes)
    if locked != freeze_selection(comparison.read_bytes(), locked["maximum_normal_fpr"]):
        raise ValueError("B4 selection differs from the frozen validation decision")
    inputs = load_inputs(splits_dir)
    b3, b3_digest = _trusted_manifest(b3_dir, evidence, inputs)
    candidate = b3["candidates"][locked["model"]]
    if (locked["b2_report_sha256"] != inputs.b2_report_sha256
            or locked["b3_report_sha256"] != b3_digest
            or locked["validation_sha256"] != inputs.validation.sha256
            or locked["model_sha256"] != candidate["model_sha256"]
            or locked["model_file"] != candidate["model_file"]):
        raise ValueError("B4 selection does not match the trusted B2/B3 inputs")

    b2_payload = (splits_dir / "report.json").read_bytes()
    if _sha256(b2_payload) != locked["b2_report_sha256"]:
        raise ValueError("B2 report changed during final input validation")

    import resource

    import numpy as np

    from tools.b4_inference import inference_threads, load_candidate, measure_inference

    model = _artifact(b3_dir, candidate["model_file"])
    predict = load_candidate(locked["model"], model, candidate)
    test = _load_dataset(splits_dir, "test", json.loads(b2_payload)["partitions"]["test"])
    features = np.asarray(test.features, dtype=np.float32)
    with inference_threads():
        scores = predict(features)
    flows = flow_scores(test.rows, scores)
    threshold = locked["threshold"]
    normal = [row for row in flows if row["target"] == 0]
    attacks = sorted({row["label"] for row in flows if row["target"] == 1})
    report = {
        "stage": "B4-final", "schema_version": VERSION, "selection_sha256": _sha256(locked_bytes),
        "test_sha256": test.sha256, "test_snapshots": len(test.rows), "test_flows": len(flows),
        "model": locked["model"], "model_sha256": locked["model_sha256"],
        "model_bytes": model.stat().st_size, "threshold": threshold,
        "deployment_mode": locked["deployment_mode"], "overall": _metrics(flows, threshold),
        "by_attack": {label: _metrics(normal + [row for row in flows if row["label"] == label],
                                     threshold) for label in attacks},
        "inference": measure_inference(predict, features),
        "peak_process_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
    }
    with tempfile.TemporaryDirectory(prefix=".b4-", dir=output_dir.parent) as folder:
        stage = Path(folder)
        predictions = b"".join(_json_bytes({**row, "ai_detected": row["score"] >= threshold})
                               for row in flows)
        (stage / "flow-predictions.jsonl").write_bytes(predictions)
        report["flow_predictions_sha256"] = _sha256(predictions)
        (stage / "report.json").write_bytes(_json_bytes(report))
        _publish(stage, output_dir)
    return report


def _write_new(path, report):
    with path.open("xb") as file:
        file.write(_json_bytes(report))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    compare = modes.add_parser("compare", help="Compare candidates using Thursday only")
    select = modes.add_parser("select", help="Persist one approved budget and model")
    final = modes.add_parser("final", help="Evaluate the frozen model on Friday")
    for command in (compare, final):
        command.add_argument("--splits-dir", type=Path, required=True)
        command.add_argument("--b3-dir", type=Path, required=True)
        command.add_argument("--b3-evidence", type=Path, required=True)
    for command in (select, final):
        command.add_argument("--comparison", type=Path, required=True)
    for command in (compare, select):
        command.add_argument("--output", type=Path, required=True)
    compare.add_argument("--fpr-rate", action="append", help="Normal Flow false-positive rate")
    select.add_argument("--fpr-rate", required=True)
    final.add_argument("--selection", type=Path, required=True)
    final.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    if args.mode == "compare":
        report = compare_candidates(args.splits_dir, args.b3_dir, args.b3_evidence,
                                    args.fpr_rate or DEFAULT_FPR_RATES)
        _write_new(args.output, report)
    elif args.mode == "select":
        report = freeze_selection(args.comparison.read_bytes(), args.fpr_rate)
        _write_new(args.output, report)
    else:
        report = run_final(args.splits_dir, args.b3_dir, args.b3_evidence, args.comparison,
                           args.selection, args.output_dir)
    print(_json_bytes(report).decode(), end="")


if __name__ == "__main__":
    main()

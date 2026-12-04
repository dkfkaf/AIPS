"""Verify an exported LightGBM B5 bundle against its stored Thursday evaluation."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from tools.b2_prepare_splits import CAPTURES, VERSION, _read_sample, _sample
from tools.b3_train_candidates import IDENTITY_FIELDS, _sha256
from tools.b4_evaluate import flow_scores
from tools.b5_export import load_selected_lightgbm
from tools.b5_infer import MODEL_FILE, _verified_files

STANDALONE_CHECK = """
import importlib.util
import json
from pathlib import Path
import sys

bundle = Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("bundle_predict", bundle / "predict.py")
runtime = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = runtime
spec.loader.exec_module(runtime)
scorer = runtime.SnapshotScorer(bundle)
results = [scorer.predict(request) for request in json.load(sys.stdin)]
print(json.dumps(results, allow_nan=False))
"""


def _validation_requests(manifest_path, splits_dir, inputs):
    report_bytes = (splits_dir / "report.json").read_bytes()
    manifest_bytes = manifest_path.read_bytes()
    report = json.loads(report_bytes)
    if (_sha256(report_bytes) != inputs.b2_report_sha256
            or _sha256(manifest_bytes) != report["manifest_sha256"]):
        raise ValueError("the B2 report and source manifest differ from the trusted inputs")
    declaration = json.loads(manifest_bytes)["validation"]
    validation = report["partitions"]["validation"]
    capture, date = CAPTURES["validation"]
    if declaration["capture_id"] != capture:
        raise ValueError("unexpected B1 validation capture")
    fields = json.loads(inputs.schema)["prefixItems"]
    executions = declaration["attack_executions"]
    raw = {}

    def remember(row):
        key = tuple(row[field] for field in IDENTITY_FIELDS)
        if key in raw:
            raise ValueError("duplicate raw B1 snapshot identity")
        raw[key] = row

    for entry, source in zip(declaration["samples"], validation["sources"], strict=True):
        sample = _sample(manifest_path.parent, entry, capture, date)
        if sample.receipt_sha256 != source["report_sha256"]:
            raise ValueError("B1 receipt differs from the B2 source")
        if _read_sample(sample, fields, executions, remember) != source:
            raise ValueError("B1 features differ from the B2 source")

    scaler = json.loads(inputs.scaler)
    requests = []
    for row, scaled in zip(inputs.validation.rows, inputs.validation.features, strict=True):
        key = tuple(row[field] for field in IDENTITY_FIELDS)
        snapshot = raw.pop(key, None)
        if snapshot is None or any(snapshot[field] != row[field] for field in (
            "label", "trigger", "final", "observed_at_us", "emitted_at_us",
        )):
            raise ValueError("B1 raw snapshot identity or metadata differs from B2")
        features = snapshot["features"]
        transformed = [(value - mean) / scale for value, mean, scale in
                       zip(features, scaler["mean"], scaler["scale"], strict=True)]
        if transformed != scaled:
            raise ValueError("B1 raw snapshot does not reproduce the B2 scaled values")
        requests.append({"feature_schema": VERSION, "features": features})
    if raw:
        raise ValueError("unexpected raw B1 snapshots without B2 scores")
    return requests


def _standalone_env():
    # Keep dependency paths usable after moving the child process out of the repo.
    repository = Path(__file__).resolve().parents[1]
    entries = os.environ.get("PYTHONPATH", "").split(os.pathsep)
    paths = [Path(entry).resolve() for entry in entries if entry]
    return {**os.environ,
            "PYTHONPATH": os.pathsep.join(str(path) for path in paths if path != repository),
            "PYTHONDONTWRITEBYTECODE": "1"}


def _check_result(result, expected_score, threshold, model_version):
    expected = {"model_version": model_version, "feature_schema": VERSION,
                "score": expected_score, "threshold": threshold,
                "suspicious": expected_score >= threshold}
    if (result != expected or type(result["suspicious"]) is not bool
            or type(result["score"]) not in (float, int)):
        raise ValueError("standalone score, threshold or warning differs from trusted validation")


def _check_cli(bundle_dir, requests, expected_scores, threshold, model_version, process):
    command = [sys.executable, str(bundle_dir / "predict.py")]
    below = next(index for index, score in enumerate(expected_scores) if score < threshold)
    boundary = expected_scores.index(threshold)
    responses = []
    for index in (below, boundary, boundary):
        run = subprocess.run(command, input=json.dumps(requests[index]), timeout=30, **process)
        if run.returncode != 0 or not run.stdout.strip():
            raise ValueError("standalone CLI did not return a prediction for a valid request")
        response = json.loads(run.stdout)
        _check_result(response, expected_scores[index], threshold, model_version)
        responses.append(response)
    if responses[1] != responses[2]:
        raise ValueError("the CLI changed its result on a fresh run with the same input")

    valid = requests[below]
    bad_cases = {
        "wrong_schema": json.dumps({**valid, "feature_schema": "Flow-v2"}),
        "wrong_width": json.dumps({**valid, "features": valid["features"][:-1]}),
        "nan": json.dumps({**valid, "features": [float("nan"), *valid["features"][1:]]}),
        "infinity": json.dumps({**valid, "features": [float("inf"), *valid["features"][1:]]}),
        "malformed_json": "{",
    }
    for label, payload in bad_cases.items():
        run = subprocess.run(command, input=payload, timeout=30, **process)
        if run.returncode != 2 or run.stdout.strip() or not run.stderr.strip():
            raise ValueError(f"standalone CLI did not return an input error for {label}")
    return {"fresh_valid_processes": len(responses), "inclusive_threshold_warning": True,
            "repeated_request_identical": True, "input_errors_checked": list(bad_cases)}


def verify_bundle(bundle_dir, manifest_path, splits_dir, model_dir, selection):
    """Reproduce saved snapshot scores and Flow decisions with the standalone bundle."""
    bundle_dir = bundle_dir.resolve()
    manifest_bytes = (bundle_dir / "manifest.json").read_bytes()
    manifest = json.loads(manifest_bytes)
    model_version = manifest["model_version"]
    files = _verified_files(bundle_dir, manifest["files"])
    if files["predict.py"] != Path(__file__).with_name("b5_infer.py").read_bytes():
        raise ValueError("bundle does not contain the trusted B5 predictor")
    inputs, evidence, model_bytes, expected_scores, selection_hash = load_selected_lightgbm(
        model_dir, selection, splits_dir,
    )
    candidate = evidence["model"]
    point = candidate["validation"]
    if (files[MODEL_FILE] != model_bytes or files["scaler.json"] != inputs.scaler
            or files["flow_features.schema.json"] != inputs.schema
            or manifest["threshold"] != point["threshold"]
            or manifest["provenance"]["selection_sha256"] != selection_hash):
        raise ValueError("bundle does not match the selected LightGBM evaluation")
    requests = _validation_requests(manifest_path, splits_dir, inputs)
    expected_flows = flow_scores(inputs.validation.rows, expected_scores)
    threshold = point["threshold"]

    with TemporaryDirectory() as directory:
        copy = Path(directory) / "model"
        copy.mkdir()
        for name, payload in files.items():
            (copy / name).write_bytes(payload)
        (copy / "manifest.json").write_bytes(manifest_bytes)
        process = {"cwd": directory, "env": _standalone_env(), "capture_output": True, "text": True}
        run = subprocess.run([sys.executable, "-c", STANDALONE_CHECK, str(copy)],
                             input=json.dumps(requests, allow_nan=False), timeout=120, **process)
        if run.returncode != 0:
            diagnostics = run.stderr.strip().splitlines()
            detail = diagnostics[-1] if diagnostics else f"exit {run.returncode}"
            raise ValueError(f"standalone bundle scorer failed: {detail}")
        results = json.loads(run.stdout)
        for result, score in zip(results, expected_scores, strict=True):
            _check_result(result, score, threshold, model_version)
        actual_flows = flow_scores(inputs.validation.rows, [row["score"] for row in results])
        if actual_flows != expected_flows:
            raise ValueError("standalone bundle changed aggregated Flow scores")
        cli = _check_cli(copy, requests, expected_scores, threshold, model_version, process)

    return {
        "stage": "B5-verification", "model_version": model_version, "error_count": 0,
        "copied_bundle": True,
        "bundle_manifest_sha256": _sha256(manifest_bytes), "selection_sha256": selection_hash,
        "validation_scores_sha256": candidate["validation_scores_sha256"],
        "validation_snapshots": len(results), "validation_flows": len(actual_flows),
        "validation": point, "cli": cli,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle-dir", type=Path, required=True)
    parser.add_argument("--b2-manifest", type=Path, required=True)
    parser.add_argument("--splits-dir", type=Path, required=True)
    parser.add_argument("--model-dir", type=Path, required=True)
    parser.add_argument("--selection", type=Path, required=True)
    args = parser.parse_args()
    try:
        summary = verify_bundle(args.bundle_dir, args.b2_manifest, args.splits_dir,
                                args.model_dir, args.selection)
    except (OSError, TypeError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        parser.exit(2, f"B5 verification failed: {error}\n")
    print(json.dumps(summary, allow_nan=False, sort_keys=True))


if __name__ == "__main__":
    main()

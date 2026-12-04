"""Export the selected AIPS shadow model as a standalone versioned bundle."""

import argparse
from pathlib import Path
import re
import tempfile

from tools.b3_train_candidates import FEATURE_NAMES, VERSION, _json_bytes, _sha256, load_inputs
from tools.b4_evaluate import _artifact, flow_scores, read_validation_scores
from tools.b4_metrics import evaluate, operating_point
from tools.b5_infer import BUNDLE_FORMAT, MODEL_FILE, MODEL_VERSION, _read_object


FALSE_POSITIVE_LIMIT = 31
RUNTIME_SOURCE = Path(__file__).with_name("b5_infer.py")


def load_selected_lightgbm(model_dir, selection, splits_dir):
    evidence_bytes = selection.read_bytes()
    evidence = _read_object(evidence_bytes)
    if (evidence["stage"] != "lightgbm-selection" or evidence["schema_version"] != VERSION
            or evidence["maximum_normal_false_positives"] != FALSE_POSITIVE_LIMIT):
        raise ValueError("invalid LightGBM selection record")
    inputs = load_inputs(splits_dir)
    provenance = {"b2_report_sha256": inputs.b2_report_sha256, "training_sha256": inputs.train.sha256,
                  "validation_sha256": inputs.validation.sha256, "schema_sha256": _sha256(inputs.schema),
                  "scaler_sha256": _sha256(inputs.scaler)}
    if any(evidence[key] != value for key, value in provenance.items()):
        raise ValueError("LightGBM selection does not match the trusted B2 inputs")
    candidate = evidence["model"]
    if (candidate["package"] != "lightgbm" or candidate["model_file"] != MODEL_FILE
            or candidate["reload_verified"] is not True):
        raise ValueError("unexpected LightGBM model record")
    model_bytes = _artifact(model_dir, MODEL_FILE).read_bytes()
    if _sha256(model_bytes) != candidate["model_sha256"] or len(model_bytes) != candidate["model_bytes"]:
        raise ValueError("LightGBM model SHA-256 or size differs from the selection")
    scores = read_validation_scores(model_dir, candidate, inputs.validation)
    flows = flow_scores(inputs.validation.rows, scores)
    targets = [row["target"] for row in flows]
    values = [row["score"] for row in flows]
    point = operating_point(targets, values, FALSE_POSITIVE_LIMIT)
    if point["tp"] == 0 or evaluate(targets, values, point["threshold"]) != candidate["validation"]:
        raise ValueError("the validation scores differ from the evaluated LightGBM operating point")
    return inputs, evidence, model_bytes, scores, _sha256(evidence_bytes)


def _publish_bundle(output, files, manifest):
    # Reserve the destination exclusively. The manifest commits the bundle only
    # after the other files have been installed from the same filesystem.
    with tempfile.TemporaryDirectory(prefix=".b5-export-", dir=output.parent) as folder:
        stage = Path(folder)
        for name, payload in files.items():
            (stage / name).write_bytes(payload)
        (stage / "manifest.json").write_bytes(_json_bytes(manifest))
        output.mkdir()
        published = []
        try:
            for name in (*files, "manifest.json"):
                target = output / name
                (stage / name).rename(target)
                published.append(target)
        except BaseException:
            for target in published:
                target.unlink()
            output.rmdir()
            raise


def export_bundle(model_dir, selection, splits_dir, output_dir):
    """Recheck the locked Thursday operating point and publish the native model."""
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(f"output directory already exists: {output_dir}")
    inputs, evidence, model_bytes, _, evidence_hash = load_selected_lightgbm(model_dir, selection, splits_dir)
    candidate = evidence["model"]
    point = candidate["validation"]
    files = {
        MODEL_FILE: model_bytes, "scaler.json": inputs.scaler,
        "flow_features.schema.json": inputs.schema, "predict.py": RUNTIME_SOURCE.read_bytes(),
    }
    dependencies = {"numpy": evidence["environment"]["numpy"], "lightgbm": candidate["package_version"]}
    if any(not isinstance(version, str) or not re.fullmatch(r"[0-9][A-Za-z0-9.!+_-]*", version)
           for version in dependencies.values()):
        raise ValueError("invalid inference dependency versions")
    manifest = {
        "format": BUNDLE_FORMAT, "model_version": MODEL_VERSION, "feature_schema": VERSION,
        "feature_names": list(FEATURE_NAMES), "threshold": point["threshold"], "deployment_mode": "shadow",
        "model_config": candidate["config"], "dependencies": dependencies,
        "files": {name: _sha256(payload) for name, payload in files.items()},
        "validation": {
            "maximum_normal_false_positives": FALSE_POSITIVE_LIMIT,
            "normal_flows": point["fp"] + point["tn"], "attack_flows": point["tp"] + point["fn"],
            "operating_points": {"lightgbm": point},
        },
        "provenance": {
            "b2_report_sha256": inputs.b2_report_sha256, "selection_sha256": evidence_hash,
            "comparison_report_sha256": evidence["source_report_sha256"],
            "validation_sha256": inputs.validation.sha256,
        },
    }
    files["requirements.txt"] = (
        f"numpy=={dependencies['numpy']}\nlightgbm=={dependencies['lightgbm']}\n"
    ).encode()
    _publish_bundle(output_dir, files, manifest)
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("model-dir", "selection", "splits-dir", "output-dir"):
        parser.add_argument("--" + flag, type=Path, required=True)
    try:
        manifest = export_bundle(**vars(parser.parse_args()))
    except (KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(2, f"B5 export: {error}\n")
    print(_json_bytes(manifest).decode(), end="")


if __name__ == "__main__":
    main()

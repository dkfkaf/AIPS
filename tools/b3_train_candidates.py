"""Train four B3 classifiers using the B2 training and validation partitions."""
import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
from importlib.metadata import version
import json
from pathlib import Path
import platform
import tempfile

from tools.b0_dataset_audit import ATTACK_LABELS
from tools.b2_prepare_splits import CAPTURES, FEATURE_NAMES, SCALER_VERSION, SCHEMA_PATH, VERSION


DEFAULT_SEED = 42
CANDIDATES = ("mlp", "logistic_regression", "random_forest", "xgboost")
FLOAT32_MAX = float.fromhex("0x1.fffffep127")
IDENTITY_FIELDS = ("capture_id", "sample_id", "flow_id", "snapshot_id")
SCORE_FIELDS = (*IDENTITY_FIELDS, "target", "label", "final", "observed_at_us", "emitted_at_us",
                "trigger", "attack_execution")


@dataclass(frozen=True)
class Dataset:
    features: list[list[float]]
    targets: list[int]
    flow_indices: list[int]
    rows: list[dict]
    sha256: str


@dataclass(frozen=True)
class TrainingInputs:
    train: Dataset
    validation: Dataset
    scaler: bytes
    schema: bytes
    b2_report_sha256: str


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _vector(values):
    return (isinstance(values, list) and len(values) == len(FEATURE_NAMES)
            and all(type(value) in (int, float) and -FLOAT32_MAX <= value <= FLOAT32_MAX
                    for value in values))


def _metadata(row, capture, sample_ids):
    if row["schema_version"] != VERSION or row["capture_id"] != capture:
        raise ValueError("unexpected schema or capture_id")
    if row["sample_id"] not in sample_ids:
        raise ValueError("unexpected sample_id")
    if any(type(row[field]) is not int or row[field] <= 0 for field in ("flow_id", "snapshot_id")):
        raise ValueError("invalid snapshot identity")
    label, target = row["label"], row["target"]
    if (label not in ATTACK_LABELS | {"BENIGN"} or type(target) is not int
            or target != int(label != "BENIGN")):
        raise ValueError("invalid target or label")
    observed, emitted = row["observed_at_us"], row["emitted_at_us"]
    if (type(row["final"]) is not bool or type(observed) is not int or type(emitted) is not int
            or not 0 <= observed <= emitted):
        raise ValueError("invalid snapshot metadata")
    if not _vector(row["features"]):
        raise ValueError("features must contain sixteen finite numbers")


def _load_dataset(directory, role, partition):
    capture = CAPTURES[role][0]
    filename = role + ".jsonl"
    if partition["capture_id"] != capture or partition["output_file"] != filename:
        raise ValueError(f"unexpected B2 {role} partition")
    path = directory / filename
    if path.is_symlink():
        raise ValueError(f"unexpected B2 {role} symlink")
    payload = path.read_bytes()
    digest = _sha256(payload)
    if digest != partition["output_sha256"]:
        raise ValueError(f"{filename} SHA-256 differs from the B2 report")
    sample_ids = {source["sample_id"] for source in partition["sources"]}
    features, targets, flow_indices, rows = [], [], [], []
    identities, flow_labels, finals = set(), {}, set()
    snapshots, flows = Counter(), Counter()
    for number, line in enumerate(payload.splitlines(), 1):
        try:
            row = json.loads(line)
            _metadata(row, capture, sample_ids)
            key = tuple(row[field] for field in IDENTITY_FIELDS)
            flow = key[:-1]
            label = row["label"]
            flow_index, previous_label = flow_labels.setdefault(flow, (len(flow_labels), label))
            if key in identities or flow in finals or label != previous_label:
                raise ValueError("duplicate snapshot, unexpected final snapshot or inconsistent label")
            identities.add(key)
            snapshots[label] += 1
            if row["final"]:
                finals.add(flow)
                flows[label] += 1
            features.append(row["features"])
            targets.append(row["target"])
            flow_indices.append(flow_index)
            rows.append({field: row[field] for field in SCORE_FIELDS})
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError(f"{filename}:{number}: {error}") from error

    if (len(finals) != len(flow_labels) or set(targets) != {0, 1}
            or dict(flows) != partition["flows_by_label"]
            or dict(snapshots) != partition["snapshots_by_label"]):
        raise ValueError(f"unexpected B2 {role} flow or snapshot counts")
    return Dataset(features, targets, flow_indices, rows, digest)


def load_inputs(directory):
    """Load only the two B2 datasets used in B3 and validate their provenance."""
    directory = Path(directory)
    report_bytes = (directory / "report.json").read_bytes()
    report = json.loads(report_bytes)
    if (report["schema_version"] != VERSION or report["feature_names"] != list(FEATURE_NAMES)
            or report["partition_group_overlap"] != 0):
        raise ValueError("unexpected B2 report schema or partition overlap")
    scaler_bytes = (directory / "scaler.json").read_bytes()
    if _sha256(scaler_bytes) != report["scaler_sha256"]:
        raise ValueError("scaler.json SHA-256 differs from the B2 report")
    scaler = json.loads(scaler_bytes)
    if (scaler["schema_version"] != VERSION or scaler["scaler_version"] != SCALER_VERSION
            or scaler["feature_names"] != list(FEATURE_NAMES)
            or scaler["fitted_partition"] != "train" or scaler["fitted_capture_id"] != CAPTURES["train"][0]
            or not all(_vector(scaler[key]) for key in ("mean", "variance", "scale"))
            or any(value < 0 for value in scaler["variance"])
            or any(value <= 0 for value in scaler["scale"])):
        raise ValueError("invalid B2 scaler")

    schema_bytes = SCHEMA_PATH.read_bytes()
    schema = json.loads(schema_bytes)
    if (schema["$id"] != "urn:miniips:flow-features:" + VERSION
            or tuple(field["title"] for field in schema["prefixItems"]) != FEATURE_NAMES):
        raise ValueError("unexpected Flow-v1 schema")
    train = _load_dataset(directory, "train", report["partitions"]["train"])
    if len(train.rows) != scaler["fitted_snapshot_count"]:
        raise ValueError("B2 scaler fit count differs from the training snapshots")
    validation = _load_dataset(directory, "validation", report["partitions"]["validation"])
    return TrainingInputs(train, validation, scaler_bytes, schema_bytes, _sha256(report_bytes))


def _json_bytes(value):
    return (json.dumps(value, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")


def write_validation_scores(path, dataset, scores):
    values = [float(score) for score in scores]
    if len(values) != len(dataset.rows) or any(not 0 <= score <= 1 for score in values):
        raise ValueError("validation scores must be finite and match the snapshot rows")
    digest = hashlib.sha256()
    with path.open("xb") as stream:
        for row, score in zip(dataset.rows, values, strict=True):
            data = _json_bytes({**row, "score": score})
            stream.write(data)
            digest.update(data)
    return digest.hexdigest()


def _publish(temporary, output):
    output.mkdir()
    published = []
    try:
        files = sorted(path for path in temporary.iterdir() if path.name != "report.json")
        for path in [*files, temporary / "report.json"]:
            destination = output / path.name
            path.rename(destination)
            published.append(destination)
    except OSError:
        for path in published:
            path.unlink(missing_ok=True)
        output.rmdir()
        raise


def run_training(splits_dir, output_dir, seed=DEFAULT_SEED):
    """Fit, verify and publish a complete run with all approved candidates."""
    import numpy as np
    import xgboost

    from tools.b3_models import train_candidates

    output_dir = Path(output_dir)
    if output_dir.exists():
        raise FileExistsError(f"output directory already exists: {output_dir}")
    if type(seed) is not int or not 0 <= seed < 2**31:
        raise ValueError("seed must be an integer from 0 through 2147483647")
    inputs = load_inputs(splits_dir)
    train, validation = inputs.train, inputs.validation
    report = {
        "stage": "B3",
        "schema_version": VERSION,
        "feature_names": list(FEATURE_NAMES),
        "seed": seed,
        "environment": {
            "python": platform.python_version(),
            "system": platform.system(),
            "device": "cpu",
            "packages": {
                **{name: version(name) for name in
                   ("numpy", "scipy", "torch", "scikit-learn", "joblib", "threadpoolctl")},
                "xgboost": xgboost.__version__,
            },
        },
        "b2_report_sha256": inputs.b2_report_sha256,
        "training_sha256": train.sha256,
        "validation_sha256": validation.sha256,
        "training_snapshots": len(train.rows),
        "validation_snapshots": len(validation.rows),
        "training_flows": len(set(train.flow_indices)),
        "validation_flows": len(set(validation.flow_indices)),
        "scaler_sha256": _sha256(inputs.scaler),
        "schema_sha256": _sha256(inputs.schema),
        "candidates": {},
    }
    with tempfile.TemporaryDirectory(prefix=".b3-", dir=output_dir.parent) as folder:
        stage = Path(folder)
        models = train_candidates(np.asarray(train.features, dtype=np.float32), np.asarray(train.targets),
                                  np.asarray(validation.features, dtype=np.float32),
                                  np.asarray(validation.targets), np.asarray(validation.flow_indices),
                                  stage, seed)
        if set(models) != set(CANDIDATES):
            raise ValueError("four candidate artifacts are required")
        for name in CANDIDATES:
            candidate = models[name]
            model_name = candidate["model_file"]
            if Path(model_name).name != model_name:
                raise ValueError(f"invalid model filename for {name}")
            model = stage / model_name
            scores = stage / (name + "-validation.jsonl")
            report["candidates"][name] = {
                "model_file": model_name,
                "model_sha256": _sha256(model.read_bytes()),
                "validation_scores_file": scores.name,
                "validation_scores_sha256": write_validation_scores(scores, validation, candidate["scores"]),
                "config": candidate["config"],
                "training": candidate["training"],
            }
        (stage / "scaler.json").write_bytes(inputs.scaler)
        (stage / SCHEMA_PATH.name).write_bytes(inputs.schema)
        (stage / "report.json").write_bytes(_json_bytes(report))
        _publish(stage, output_dir)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--splits-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    args = parser.parse_args()
    try:
        result = run_training(args.splits_dir, args.output_dir, args.seed)
    except (ImportError, KeyError, OSError, RuntimeError, ValueError) as error:
        parser.exit(1, f"B3 training failed: {error}\n")
    print(json.dumps({"output_dir": str(args.output_dir), "models": list(result["candidates"]),
                      "training_snapshots": result["training_snapshots"],
                      "validation_snapshots": result["validation_snapshots"]}))


if __name__ == "__main__":
    main()

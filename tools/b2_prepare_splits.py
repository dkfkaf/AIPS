"""Prepare capture-isolated Flow-v1 partitions and fit a training-only scaler."""
import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
import re
import tempfile

from tools.b0_dataset_audit import ATTACK_LABELS, parse_timestamp, validate_group_partition
from tools.b1_extract_features import VERSION, sample_identity
from tools.flow_feature_preflight import FEATURE_NAMES, IDLE_TIMEOUT_US

CAPTURES = {
    "train": ("CICIDS2017-Wednesday", "2017-07-05"),
    "validation": ("CICIDS2017-Thursday", "2017-07-06"),
    "test": ("CICIDS2017-Friday", "2017-07-07"),
}
TRIGGERS = {"final", "time", "packets", "time_and_packets"}
SCALER_VERSION = "Flow-v1-standardization-1"
SCHEMA_PATH = Path(__file__).resolve().parents[1] / "protocol" / "flow_features.schema.json"


@dataclass(frozen=True)
class Sample:
    path: Path
    receipt: dict
    receipt_sha256: str
    core: tuple[int, int]
    captured_end_us: int


@dataclass(frozen=True)
class Partition:
    capture_id: str
    original_capture_md5: str
    attack_executions: dict[str, str]
    samples: tuple[Sample, ...]


def _object(data, description):
    result = json.loads(data)
    if not isinstance(result, dict):
        raise ValueError(f"{description} must be a JSON object")
    return result


def _require_digest(value, length, description):
    if not isinstance(value, str) or len(value) != length or not re.fullmatch(r"[0-9a-f]+", value):
        raise ValueError(f"invalid {description}")
    return value


def _window(receipt, name, date):
    values = receipt.get(name)
    if (not isinstance(values, list) or len(values) != 2
            or any(not isinstance(value, str) or not value.startswith(date + " ") for value in values)):
        raise ValueError(f"invalid {name} for capture date {date}")
    return tuple(map(parse_timestamp, values))


def _sample(base, entry, capture_id, date):
    if (not isinstance(entry, dict) or entry.keys() != {"features", "report"}
            or any(not isinstance(value, str) or not value.strip() for value in entry.values())):
        raise ValueError("each sample must name a B1 features file and report")
    receipt_bytes = (base / entry["report"]).read_bytes()
    receipt = _object(receipt_bytes, "B1 report")
    if receipt.get("capture_id") != capture_id:
        raise ValueError(f"B1 report capture_id must be {capture_id}")
    if receipt.get("schema_version") != VERSION or receipt.get("feature_names") != list(FEATURE_NAMES):
        raise ValueError("B1 report schema_version or feature_names mismatch")
    for key in ("capture_sha256", "labels_sha256", "output_sha256", "sample_id"):
        _require_digest(receipt.get(key), 64, key)
    core = _window(receipt, "core_utc", date)
    captured = _window(receipt, "captured_utc", date)
    if not captured[0] + IDLE_TIMEOUT_US <= core[0] < core[1] <= captured[1]:
        raise ValueError("invalid B1 core and captured windows")
    if receipt["sample_id"] != sample_identity(capture_id, receipt["capture_sha256"], core):
        raise ValueError("B1 report sample_id mismatch")
    return Sample(base / entry["features"], receipt, hashlib.sha256(receipt_bytes).hexdigest(),
                  core, captured[1])


def _partitions(manifest_path, manifest_bytes):
    manifest = _object(manifest_bytes, "manifest")
    if manifest.keys() != CAPTURES.keys():
        raise ValueError("manifest must contain train, validation and test")
    partitions, groups = {}, {}
    for name, (capture_id, date) in CAPTURES.items():
        entry = manifest[name]
        fields = {"capture_id", "original_capture_md5", "attack_executions", "samples"}
        if not isinstance(entry, dict) or entry.keys() != fields:
            raise ValueError(f"{name} has missing or unexpected manifest fields")
        if entry["capture_id"] != capture_id:
            raise ValueError(f"{name} capture_id must be {capture_id}")
        original_md5 = _require_digest(entry["original_capture_md5"], 32, "original_capture_md5")
        executions = entry["attack_executions"]
        if (not isinstance(executions, dict) or not executions.keys() <= ATTACK_LABELS
                or any(not isinstance(group, str) or not group or group != group.strip()
                       for group in executions.values())):
            raise ValueError(f"invalid {name} attack_executions")
        if not isinstance(entry["samples"], list) or not entry["samples"]:
            raise ValueError(f"{name} must declare B1 samples")
        samples = tuple(_sample(manifest_path.parent, item, capture_id, date)
                        for item in entry["samples"])
        cores = sorted(sample.core for sample in samples)
        if any(left[1] > right[0] for left, right in zip(cores, cores[1:])):
            raise ValueError(f"{name} has overlapping sample cores")
        groups[name] = [
            "capture:" + capture_id, "original:" + original_md5,
            *("execution:" + execution for execution in executions.values()),
            *("slice:" + sample.receipt["capture_sha256"] for sample in samples),
            *("sample:" + sample.receipt["sample_id"] for sample in samples),
            *("features:" + sample.receipt["output_sha256"] for sample in samples),
        ]
        partitions[name] = Partition(capture_id, original_md5, executions, samples)
    validate_group_partition(groups)
    return partitions


def _feature_schema():
    schema = _object(SCHEMA_PATH.read_bytes(), "Flow-v1 schema")
    fields = schema["prefixItems"]
    if (schema["$id"] != "urn:miniips:flow-features:" + VERSION
            or tuple(field["title"] for field in fields) != FEATURE_NAMES):
        raise ValueError("Flow-v1 schema_version or feature_names mismatch")
    return fields


def _features(values, fields):
    if not isinstance(values, list) or len(values) != len(fields):
        raise ValueError("invalid_feature: expected sixteen features")
    for value, field in zip(values, fields, strict=True):
        allowed_types = (int,) if field["type"] == "integer" else (int, float)
        if type(value) not in allowed_types or value < field["minimum"]:
            raise ValueError(f"invalid_feature:{field['title']}")
        try:
            valid = math.isfinite(value)
        except OverflowError:
            valid = False
        if not valid:
            raise ValueError(f"invalid_feature:{field['title']}")


def _count(value):
    return type(value) is int and value >= 0


def _source_summary(sample, snapshot_counts, flow_counts):
    receipt = sample.receipt
    reported_flow_counts = receipt.get("matched_by_label")
    if (not isinstance(reported_flow_counts, dict)
            or any(not _count(count) for count in reported_flow_counts.values())
            or dict(flow_counts) != reported_flow_counts):
        raise ValueError("B1 report matched_by_label mismatch")
    snapshots, flows = sum(snapshot_counts.values()), sum(flow_counts.values())
    for field, actual in (("snapshot_count", snapshots), ("final_snapshots", flows),
                          ("matched_label_rows", flows)):
        reported = receipt.get(field)
        if not _count(reported) or reported != actual:
            raise ValueError(f"B1 report {field} mismatch")
    outcomes = receipt.get("row_outcomes")
    early = receipt.get("exclusions_before_supported_denominator")
    if (not isinstance(outcomes, dict) or not isinstance(early, dict)
            or any(not _count(count) for count in (*outcomes.values(), *early.values()))
            or outcomes.get("matched", 0) != flows
            or sum(outcomes.values()) != receipt.get("supported_label_rows")
            or sum(outcomes.values()) + sum(early.values()) != receipt.get("all_label_rows")):
        raise ValueError("B1 report row outcome mismatch")
    details = {field: receipt[field] for field in (
        "sample_id", "capture_sha256", "labels_sha256", "captured_utc", "core_utc",
        "output_sha256", "snapshot_count", "matched_by_label", "all_label_rows",
        "exclusions_before_supported_denominator",
    )}
    return {
        **details,
        "report_sha256": sample.receipt_sha256,
        "row_outcomes": outcomes,
        "snapshots_by_label": dict(snapshot_counts),
    }


def _read_sample(sample, fields, executions, on_row):
    checksum = hashlib.sha256()
    snapshots, flows = Counter(), Counter()
    flow_id, snapshot_id, previous_label, previous_final = 0, 0, None, True
    with sample.path.open("rb") as stream:
        for line_number, line in enumerate(stream, 1):
            checksum.update(line)
            try:
                row = _object(line, "B1 row")
                for field in ("schema_version", "capture_id", "sample_id"):
                    if row.get(field) != sample.receipt[field]:
                        raise ValueError(f"B1 row {field} mismatch")
                label = row.get("label")
                if not isinstance(label, str) or label not in ATTACK_LABELS | {"BENIGN"}:
                    raise ValueError("invalid B1 label")
                new_flow_id, new_snapshot_id = row.get("flow_id"), row.get("snapshot_id")
                if type(new_flow_id) is not int or not new_flow_id > 0 or new_flow_id < flow_id:
                    raise ValueError("invalid or out-of-order flow_id")
                same_flow = new_flow_id == flow_id
                expected_snapshot = snapshot_id + 1 if same_flow else 1
                if type(new_snapshot_id) is not int or new_snapshot_id != expected_snapshot:
                    raise ValueError("invalid, duplicate or out-of-order snapshot_id")
                if same_flow == previous_final:
                    raise ValueError("flow must have exactly one final snapshot at the end")
                if same_flow and label != previous_label:
                    raise ValueError("label changed between snapshots of one flow")
                final, trigger = row.get("final"), row.get("trigger")
                if (type(final) is not bool or not isinstance(trigger, str) or trigger not in TRIGGERS
                        or (trigger == "final" and not final)):
                    raise ValueError("invalid snapshot trigger or final flag")
                observed, emitted = row.get("observed_at_us"), row.get("emitted_at_us")
                if (type(observed) is not int or type(emitted) is not int
                        or not sample.core[0] <= observed <= emitted < sample.captured_end_us):
                    raise ValueError("invalid snapshot timestamps")
                _features(row.get("features"), fields)
                if label != "BENIGN" and label not in executions:
                    raise ValueError(f"missing attack_execution for {label}")
                on_row(row)
                snapshots[label] += 1
                if final:
                    flows[label] += 1
                flow_id, snapshot_id = new_flow_id, new_snapshot_id
                previous_label, previous_final = label, final
            except ValueError as error:
                raise ValueError(f"{sample.path.name}:{line_number}: {error}") from error
    if not previous_final:
        raise ValueError(f"{sample.path.name}: flow is missing a final snapshot")
    if checksum.hexdigest() != sample.receipt["output_sha256"]:
        raise ValueError(f"{sample.path.name}: B1 report output_sha256 mismatch")
    return _source_summary(sample, snapshots, flows)


def _fit_training(partition, fields):
    count = 0
    mean, m2 = [0.0] * len(fields), [0.0] * len(fields)

    def observe(row):
        nonlocal count
        count += 1
        # Welford's online population moments keep the fit independent of holdouts.
        for index, value in enumerate(row["features"]):
            delta = value - mean[index]
            mean[index] += delta / count
            m2[index] += delta * (value - mean[index])

    for sample in partition.samples:
        _read_sample(sample, fields, partition.attack_executions, observe)
    if count == 0:
        raise ValueError("train must contain both normal and attack classes")
    variance = [total / count for total in m2]
    if any(not math.isfinite(value) or value < 0 for value in variance):
        raise ValueError("training population variance is not finite and nonnegative")
    return {
        "scaler_version": SCALER_VERSION,
        "schema_version": VERSION,
        "feature_names": list(FEATURE_NAMES),
        "fitted_partition": "train",
        "fitted_capture_id": partition.capture_id,
        "fitted_snapshot_count": count,
        "mean": mean,
        "variance": variance,
        "scale": [math.sqrt(value) if value else 1.0 for value in variance],
        "zero_variance_features": [name for name, value in zip(FEATURE_NAMES, variance, strict=True)
                                   if value == 0],
    }


def _json_line(record):
    return (json.dumps(record, allow_nan=False, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _write_split(path, name, partition, fields, scaler):
    checksum = hashlib.sha256()
    executions = partition.attack_executions
    flows, snapshots = Counter(), Counter()
    sources = []
    metadata_fields = (
        "capture_id", "sample_id", "schema_version", "flow_id", "snapshot_id", "label",
        "trigger", "final", "observed_at_us", "emitted_at_us",
    )
    with path.open("xb") as output:
        def write(row):
            label = row["label"]
            vector = [(value - mean) / scale for value, mean, scale in
                      zip(row["features"], scaler["mean"], scaler["scale"], strict=True)]
            if not all(map(math.isfinite, vector)):
                raise ValueError("nonfinite scaled feature")
            data = _json_line({
                **{field: row[field] for field in metadata_fields},
                "target": int(label != "BENIGN"), "attack_execution": executions.get(label),
                "features": vector,
            })
            output.write(data)
            checksum.update(data)

        for sample in partition.samples:
            source = _read_sample(sample, fields, executions, write)
            sources.append(source)
            flows.update(source["matched_by_label"])
            snapshots.update(source["snapshots_by_label"])

    if not flows["BENIGN"] or sum(flows.values()) == flows["BENIGN"]:
        raise ValueError(f"{name} must contain both normal and attack classes")
    if executions.keys() != flows.keys() - {"BENIGN"}:
        raise ValueError(f"{name} attack_execution declarations must match observed labels")
    return {
        "capture_id": partition.capture_id,
        "original_capture_md5": partition.original_capture_md5,
        "attack_executions": executions,
        "flows_by_label": dict(sorted(flows.items())),
        "snapshots_by_label": dict(sorted(snapshots.items())),
        "flows_by_class": {"normal": flows["BENIGN"], "attack": sum(flows.values()) - flows["BENIGN"]},
        "snapshots_by_class": {
            "normal": snapshots["BENIGN"], "attack": sum(snapshots.values()) - snapshots["BENIGN"],
        },
        "sources": sources,
        "output_file": path.name,
        "output_sha256": checksum.hexdigest(),
    }


def _write_json(path, record):
    data = (json.dumps(record, allow_nan=False, indent=2, sort_keys=True) + "\n").encode()
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def prepare_splits(manifest_path, output_dir):
    """Produce a new dataset directory; report.json marks a complete publication."""
    manifest_path, output_dir = Path(manifest_path), Path(output_dir)
    if output_dir.exists():
        raise FileExistsError(f"output directory already exists: {output_dir}")
    manifest_bytes = manifest_path.read_bytes()
    partitions = _partitions(manifest_path, manifest_bytes)
    fields = _feature_schema()
    scaler = _fit_training(partitions["train"], fields)
    report = {
        "schema_version": VERSION,
        "feature_names": list(FEATURE_NAMES),
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "scaler_file": "scaler.json",
        "row_policy": "abort_on_invalid_b1_row; no imputation, clipping or resampling",
        "partition_group_overlap": 0,
    }
    with tempfile.TemporaryDirectory(prefix=".b2-", dir=output_dir.parent) as scratch:
        build = Path(scratch)
        report["partitions"] = {name: _write_split(build / (name + ".jsonl"), name, part, fields, scaler)
                                for name, part in partitions.items()}
        report["scaler_sha256"] = _write_json(build / "scaler.json", scaler)
        _write_json(build / "report.json", report)

        # Reserve a new destination exclusively. Publish the completion marker last.
        output_dir.mkdir()
        published = []
        try:
            for name in ("train.jsonl", "validation.jsonl", "test.jsonl", "scaler.json", "report.json"):
                path = output_dir / name
                (build / name).rename(path)
                published.append(path)
        except OSError:
            for path in published:
                path.unlink(missing_ok=True)
            output_dir.rmdir()
            raise
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = prepare_splits(args.manifest, args.output_dir)
    except (OSError, ValueError) as error:
        parser.exit(1, f"B2 preparation failed: {error}\n")
    print(json.dumps(report, allow_nan=False))


if __name__ == "__main__":
    main()

"""Score one raw Flow-v1 snapshot using a trusted local B5 bundle."""

import argparse
import hashlib
import json
import math
from pathlib import Path
import sys


BUNDLE_FORMAT = "AIPS-B5-v1"
MODEL_VERSION = "lightgbm-flow-v1-b5-1"
MODEL_FILE = "lightgbm.txt"
FEATURE_SCHEMA = "Flow-v1"
FEATURE_COUNT = 16
FLOAT32_MAX = float.fromhex("0x1.fffffep127")
MAX_REQUEST_BYTES = 16 * 1024
BUNDLE_FILES = frozenset({MODEL_FILE, "scaler.json", "flow_features.schema.json", "predict.py"})


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def _reject_nonfinite(token):
    raise ValueError(f"nonfinite JSON number: {token}")


def _read_object(payload):
    value = json.loads(payload, object_pairs_hook=_unique_object, parse_constant=_reject_nonfinite)
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    return value


def _finite(value):
    if type(value) not in (int, float):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _verified_files(directory, expected):
    if not isinstance(expected, dict) or expected.keys() != BUNDLE_FILES:
        raise ValueError("invalid bundle file manifest")
    files = {}
    for name, checksum in expected.items():
        path = directory / name
        if path.is_symlink():
            raise ValueError(f"unexpected bundle symlink: {name}")
        payload = path.read_bytes()
        if hashlib.sha256(payload).hexdigest() != checksum:
            raise ValueError(f"{name} SHA-256 differs from the bundle manifest")
        files[name] = payload
    return files


def _feature_rules(schema, names):
    fields = schema.get("prefixItems")
    if (schema.get("$id") != "urn:miniips:flow-features:" + FEATURE_SCHEMA
            or not isinstance(fields, list) or len(fields) != FEATURE_COUNT
            or any(not isinstance(field, dict) or not isinstance(field.get("title"), str)
                   or field.get("type") not in ("number", "integer") or field.get("minimum") != 0
                   for field in fields)
            or names != [field["title"] for field in fields] or len(set(names)) != FEATURE_COUNT):
        raise ValueError("incompatible Flow-v1 feature schema or order")
    return fields


def _scaler_parameters(scaler, names):
    if (scaler.get("schema_version") != FEATURE_SCHEMA
            or scaler.get("scaler_version") != "Flow-v1-standardization-1"
            or scaler.get("fitted_partition") != "train" or scaler.get("feature_names") != names):
        raise ValueError("incompatible scaler version or feature order")
    mean, scale = scaler.get("mean"), scaler.get("scale")
    if (any(not isinstance(vector, list) or len(vector) != FEATURE_COUNT for vector in (mean, scale))
            or not all(map(_finite, mean))
            or any(not _finite(value) or value <= 0 for value in scale)):
        raise ValueError("invalid scaler parameters")
    return mean, scale


class SnapshotScorer:
    """Load one verified local bundle, then reuse it to score raw snapshots."""

    def __init__(self, bundle_dir):
        directory = Path(bundle_dir)
        manifest_path = directory / "manifest.json"
        if manifest_path.is_symlink():
            raise ValueError("unexpected bundle manifest symlink")
        manifest = _read_object(manifest_path.read_bytes())
        if (manifest.get("format") != BUNDLE_FORMAT or manifest.get("model_version") != MODEL_VERSION
                or manifest.get("feature_schema") != FEATURE_SCHEMA):
            raise ValueError("incompatible bundle, model or feature schema version")
        threshold = manifest.get("threshold")
        if not _finite(threshold) or not 0 <= threshold <= 1:
            raise ValueError("invalid bundle threshold")
        files = _verified_files(directory, manifest.get("files"))
        names = manifest.get("feature_names")
        self._fields = _feature_rules(_read_object(files["flow_features.schema.json"]), names)
        self._mean, self._scale = _scaler_parameters(_read_object(files["scaler.json"]), names)
        dependencies = manifest.get("dependencies")
        if not isinstance(dependencies, dict) or dependencies.keys() != {"numpy", "lightgbm"}:
            raise ValueError("invalid bundle dependencies")
        import lightgbm as lgb
        import numpy as np

        for package, installed in (("numpy", np.__version__), ("lightgbm", lgb.__version__)):
            if installed != dependencies[package]:
                raise ValueError(f"{package} version must match the bundle dependency {dependencies[package]}")

        try:
            model = lgb.Booster(model_str=files[MODEL_FILE].decode("utf-8"))
            objective = model.dump_model(num_iteration=1).get("objective", "").split()[:1]
        except lgb.basic.LightGBMError as error:
            raise ValueError("invalid native LightGBM model") from error
        if model.num_feature() != FEATURE_COUNT or objective != ["binary"]:
            raise ValueError("incompatible LightGBM feature count or objective")
        self._np = np
        self._model = model
        self._threshold = float(threshold)

    def predict(self, request):
        if not isinstance(request, dict) or request.keys() != {"feature_schema", "features"}:
            raise ValueError("expected feature_schema and features in the request")
        if request["feature_schema"] != FEATURE_SCHEMA:
            raise ValueError("unsupported feature_schema, expected Flow-v1")
        features = request["features"]
        if not isinstance(features, list) or len(features) != FEATURE_COUNT:
            raise ValueError("expected sixteen raw features in Flow-v1 order")
        vector = []
        for value, field, mean, scale in zip(
            features, self._fields, self._mean, self._scale, strict=True,
        ):
            if (not _finite(value) or value < 0
                    or (field["type"] == "integer" and type(value) is not int)):
                raise ValueError(f"invalid raw feature: {field['title']}")
            scaled = (value - mean) / scale
            if not -FLOAT32_MAX <= scaled <= FLOAT32_MAX:
                raise ValueError(f"scaled feature is outside finite float32: {field['title']}")
            vector.append(scaled)
        matrix = self._np.asarray([vector], dtype=self._np.float32)
        predictions = self._model.predict(matrix, num_threads=1)
        if predictions.shape != (1,) or not 0 <= predictions[0] <= 1:
            raise ValueError("model did not return one finite probability")
        score = float(predictions[0])
        return {"model_version": MODEL_VERSION, "feature_schema": FEATURE_SCHEMA, "score": score,
                "threshold": self._threshold, "suspicious": score >= self._threshold}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, default=Path(__file__).resolve().parent)
    args = parser.parse_args()
    try:
        payload = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
        if len(payload) > MAX_REQUEST_BYTES:
            raise ValueError("request exceeds 16 KiB")
        request = _read_object(payload)
        response = SnapshotScorer(args.bundle).predict(request)
    except (ImportError, OSError, RecursionError, ValueError) as error:
        print(f"B5 inference error: {error}", file=sys.stderr)
        return 2
    print(json.dumps(response, sort_keys=True, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

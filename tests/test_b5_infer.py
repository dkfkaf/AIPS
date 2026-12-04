"""Check the standalone B5 predictor with a small native LightGBM artifact."""

import hashlib
from importlib.util import find_spec
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from tools.b5_infer import SnapshotScorer


@unittest.skipUnless(find_spec("numpy") and find_spec("lightgbm"), "the B5 CPU stack is needed")
class SnapshotScorerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import numpy as np
        import lightgbm as lgb

        negative = np.full((12, 16), -1.0, dtype=np.float32)
        positive = np.full((12, 16), -0.25, dtype=np.float32)
        cls.training_x = np.vstack((negative, positive))
        cls.training_y = [0] * 12 + [1] * 12
        cls.model_config = {"objective": "binary", "num_threads": 1,
                            "min_data_in_leaf": 1, "verbosity": -1}
        train = lgb.Dataset(cls.training_x, label=cls.training_y)
        model = lgb.train(cls.model_config, train, num_boost_round=3)
        cls.model = model.model_to_string().encode("utf-8")
        cls.dependencies = {"numpy": np.__version__, "lightgbm": lgb.__version__}
        cls.threshold = float(model.predict(negative[:1], num_threads=1)[0])
        cls.repo = Path(__file__).resolve().parents[1]
        cls.request = {"feature_schema": "Flow-v1", "features": [0] * 16}

    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.bundle = Path(directory) / "bundle"
        self.bundle.mkdir()
        schema = (self.repo / "protocol/flow_features.schema.json").read_bytes()
        names = [field["title"] for field in json.loads(schema)["prefixItems"]]
        scaler = {"schema_version": "Flow-v1", "scaler_version": "Flow-v1-standardization-1",
                  "feature_names": names, "fitted_partition": "train", "mean": [2] * 16,
                  "scale": [2] * 16}
        files = {"flow_features.schema.json": schema, "lightgbm.txt": self.model,
                 "scaler.json": json.dumps(scaler).encode(),
                 "predict.py": (self.repo / "tools/b5_infer.py").read_bytes()}
        for name, payload in files.items():
            (self.bundle / name).write_bytes(payload)
        self.manifest = {
            "format": "AIPS-B5-v1", "model_version": "lightgbm-flow-v1-b5-1",
            "feature_schema": "Flow-v1", "feature_names": names, "threshold": self.threshold,
            "model_config": self.model_config,
            "dependencies": self.dependencies,
            "files": {name: hashlib.sha256(payload).hexdigest() for name, payload in files.items()},
        }
        self.write_manifest()

    def write_manifest(self):
        (self.bundle / "manifest.json").write_text(json.dumps(self.manifest), encoding="utf-8")

    def test_raw_value_transform_and_inclusive_threshold(self):
        scorer = SnapshotScorer(self.bundle)
        prediction = scorer.predict(self.request)
        self.assertEqual(prediction, {
            "model_version": "lightgbm-flow-v1-b5-1", "feature_schema": "Flow-v1",
            "score": self.threshold, "threshold": self.threshold, "suspicious": True,
        })
        self.assertEqual(scorer.predict(self.request), prediction)

    def test_bundle_rejects_incompatible_native_model(self):
        import lightgbm as lgb

        for count, objective in ((15, "binary"), (16, "regression")):
            with self.subTest(feature_count=count, objective=objective):
                train = lgb.Dataset(self.training_x[:, :count], label=self.training_y)
                config = {**self.model_config, "objective": objective}
                model = lgb.train(config, train, num_boost_round=3)
                payload = model.model_to_string().encode("utf-8")
                (self.bundle / "lightgbm.txt").write_bytes(payload)
                self.manifest["files"]["lightgbm.txt"] = hashlib.sha256(payload).hexdigest()
                self.write_manifest()
                with self.assertRaisesRegex(ValueError, "LightGBM feature count or objective"):
                    SnapshotScorer(self.bundle)

    def test_invalid_inputs_fail_before_scoring(self):
        scorer = SnapshotScorer(self.bundle)
        malformed = [
            {"feature_schema": "Flow-v2"}, {"features": [0] * 15},
            {"features": [float("nan")] + [0] * 15},
            {"features": [float("inf")] + [0] * 15},
            {"features": [1e308] + [0] * 15},
            {"features": [0, 10 ** 400] + [0] * 14},
            {"features": [0, True] + [0] * 14}, {"features": [0, 0.5] + [0] * 14},
            {"features": [-1] + [0] * 15}, {"extra": 0},
        ]
        for changes in malformed:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                scorer.predict({**self.request, **changes})

    def test_bundle_rejects_swapped_scaler_and_mismatched_feature_order(self):
        scaler_path = self.bundle / "scaler.json"
        scaler = json.loads(scaler_path.read_bytes())
        scaler["feature_names"].reverse()
        payload = json.dumps(scaler).encode()
        scaler_path.write_bytes(payload)
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            SnapshotScorer(self.bundle)
        self.manifest["files"]["scaler.json"] = hashlib.sha256(payload).hexdigest()
        self.write_manifest()
        with self.assertRaisesRegex(ValueError, "scaler"):
            SnapshotScorer(self.bundle)

    def test_bundle_rejects_missing_manifest_and_nonfinite_threshold(self):
        self.manifest["threshold"] = float("nan")
        self.write_manifest()
        with self.assertRaises(ValueError):
            SnapshotScorer(self.bundle)
        (self.bundle / "manifest.json").unlink()
        with self.assertRaises(OSError):
            SnapshotScorer(self.bundle)

    def test_verifier_rejects_replaced_predictor_even_with_matching_digest(self):
        from tools.b5_verify import verify_bundle

        payload = b"# changed runtime\n"
        (self.bundle / "predict.py").write_bytes(payload)
        self.manifest["files"]["predict.py"] = hashlib.sha256(payload).hexdigest()
        self.write_manifest()
        missing = self.bundle.parent / "missing"
        with self.assertRaisesRegex(ValueError, "trusted B5 predictor"):
            verify_bundle(self.bundle, missing, missing, missing, missing)

    def test_subprocess_predicts_from_copy_and_reports_input_error(self):
        command = [sys.executable, str(self.bundle / "predict.py")]
        for _ in range(2):
            result = subprocess.run(command, cwd=self.bundle.parent, input=json.dumps(self.request),
                                    text=True, capture_output=True, check=True)
            self.assertEqual(result.stderr, "")
            self.assertEqual(json.loads(result.stdout)["score"], self.threshold)
        duplicate = '{"feature_schema":"Flow-v1","feature_schema":"Flow-v1","features":[]}'
        result = subprocess.run(command, cwd=self.bundle.parent, input=duplicate, text=True,
                                capture_output=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertIn("duplicate", result.stderr)

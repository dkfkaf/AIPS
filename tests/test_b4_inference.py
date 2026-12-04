"""Regression checks for B4 model loading and benchmark measurement."""

import hashlib
import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tools.b3_models import train_candidates


HAS_NUMPY = importlib.util.find_spec("numpy") is not None
HAS_TRAINING_STACK = all(
    importlib.util.find_spec(package) is not None
    for package in ("numpy", "torch", "sklearn", "xgboost", "joblib", "threadpoolctl")
)


@unittest.skipUnless(HAS_TRAINING_STACK, "the B3 CPU stack is needed to load candidates")
class LoadCandidateTest(unittest.TestCase):
    def test_all_four_local_artifacts_match_b3_scores(self):
        import numpy as np

        from tools.b4_inference import inference_threads, load_candidate

        rng = np.random.default_rng(3571)
        train = rng.normal(size=(48, 16)).astype(np.float32)
        validation = rng.normal(size=(16, 16)).astype(np.float32)
        train_targets = np.repeat([0, 1], repeats=24)
        validation_targets = np.repeat([0, 1], repeats=8)
        with TemporaryDirectory() as folder:
            directory = Path(folder)
            candidates = train_candidates(
                train, train_targets, validation, validation_targets, np.arange(len(validation)),
                directory, seed=42,
            )
            for name, candidate in candidates.items():
                with self.subTest(name=name):
                    path = directory / candidate["model_file"]
                    report = {
                        "model_file": path.name,
                        "model_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                        "config": candidate["config"],
                    }
                    predict = load_candidate(name, path, report)
                    with inference_threads():
                        np.testing.assert_array_equal(predict(validation), candidate["scores"])
                    with self.assertRaisesRegex(ValueError, "sixteen"):
                        predict(validation[:, :15])
                    validation_copy = validation.copy()
                    validation_copy[0, 0] = np.nan
                    with self.assertRaisesRegex(ValueError, "finite"):
                        predict(validation_copy)

    def test_hash_mismatch_is_rejected_before_deserialization(self):
        from tools.b4_inference import load_candidate

        with TemporaryDirectory() as folder:
            path = Path(folder) / "logistic_regression.joblib"
            path.write_bytes(b"unexpected contents")
            report = {"model_file": path.name, "model_sha256": "0" * 64}
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                load_candidate("logistic_regression", path, report)


@unittest.skipUnless(
    HAS_NUMPY and importlib.util.find_spec("threadpoolctl"), "the CPU timer needs NumPy"
)
class MeasureInferenceTest(unittest.TestCase):
    def test_benchmark_labels_single_snapshot_and_batch_separately(self):
        import numpy as np

        from tools.b4_inference import measure_inference

        def predict(features):
            return np.full(len(features), 0.5)

        result = measure_inference(predict, np.zeros((12, 16), dtype=np.float32))
        self.assertEqual(result["cpu_threads"], 1)
        self.assertEqual(result["single_snapshot_calls"], 12)
        self.assertEqual(result["batch_rows"], 12)
        self.assertGreater(result["batch_calls"], 0)
        self.assertGreaterEqual(result["single_snapshot_p50_us"], 0)
        self.assertGreaterEqual(result["single_snapshot_p95_us"], result["single_snapshot_p50_us"])

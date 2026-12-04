"""Verify the supplemental boosting artifacts and their reloaded scores."""

from importlib.util import find_spec
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tools.boosting_candidates import train_boosting_candidates


HAS_BOOSTING_STACK = all(find_spec(package) is not None for package in (
    "numpy", "lightgbm", "catboost", "sklearn", "joblib", "threadpoolctl",
))


@unittest.skipUnless(HAS_BOOSTING_STACK, "the supplemental boosting libraries are needed")
class BoostingCandidatesTest(unittest.TestCase):
    def test_preserves_validation_scores_in_all_local_artifacts(self):
        import numpy as np
        from threadpoolctl import threadpool_limits

        rng = np.random.default_rng(42)
        train = rng.normal(size=(96, 16)).astype(np.float32)
        validation = rng.normal(size=(17, 16)).astype(np.float32)
        labels = (train[:, 0] + train[:, 1] > 0).astype(np.int64)
        expected_files = {
            "lightgbm": "lightgbm.txt", "catboost": "catboost.cbm",
            "hist_gradient_boosting": "hist_gradient_boosting.joblib", "adaboost": "adaboost.joblib",
        }
        with TemporaryDirectory() as folder:
            candidates = train_boosting_candidates(train, labels, validation, folder, seed=42)
            self.assertEqual(candidates.keys(), expected_files.keys())
            self.assertEqual({path.name for path in Path(folder).iterdir()}, set(expected_files.values()))
            for name, result in candidates.items():
                with self.subTest(candidate=name), threadpool_limits(limits=1):
                    self.assertEqual(expected_files[name], result["model_file"])
                    self.assertGreater((Path(folder) / result["model_file"]).stat().st_size, 0)
                    self.assertEqual(result["scores"].shape, (len(validation),))
                    self.assertTrue(((0 <= result["scores"]) & (result["scores"] <= 1)).all())
                    np.testing.assert_array_equal(result["scores"], result["predict"](validation))
                    self.assertTrue(result["training"]["reload_verified"])
                    self.assertGreater(result["fit_seconds"], 0)
                    self.assertTrue(result["package_version"])
                    json.dumps(result["config"], allow_nan=False)

    def test_refuses_to_replace_candidate_artifacts(self):
        import numpy as np

        features = np.zeros((2, 16), dtype=np.float32)
        labels = np.array([0, 1])
        with TemporaryDirectory() as folder:
            artifact = Path(folder) / "lightgbm.txt"
            artifact.write_text("existing file", encoding="utf-8")
            with self.assertRaises(FileExistsError):
                train_boosting_candidates(features, labels, features, folder, seed=42)
            self.assertEqual(artifact.read_text(encoding="utf-8"), "existing file")


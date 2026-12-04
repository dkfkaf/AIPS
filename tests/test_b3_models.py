"""Checks for the B3 candidate estimators and validation Flow aggregation."""

import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tools.b3_models import _flow_max_scores, train_candidates


HAS_NUMPY = importlib.util.find_spec("numpy") is not None
HAS_TRAINING_STACK = all(
    importlib.util.find_spec(package) is not None
    for package in ("numpy", "torch", "sklearn", "xgboost", "joblib", "threadpoolctl")
)


@unittest.skipUnless(HAS_NUMPY, "NumPy is needed for B3")
class FlowAggregationTest(unittest.TestCase):
    def test_flow_max_scores_keep_one_score_per_flow(self):
        import numpy as np

        scores = np.array([0.4, 0.7, 0.1, 0.9, 0.8])
        groups = np.array([2, 0, 1, 0, 2])
        np.testing.assert_array_equal(
            _flow_max_scores(np, scores, groups, 3), [0.9, 0.1, 0.8]
        )


@unittest.skipUnless(HAS_TRAINING_STACK, "full B3 training stack is needed")
class TrainCandidatesTest(unittest.TestCase):
    def test_four_reloadable_candidates_return_seeded_validation_scores(self):
        import numpy as np

        rng = np.random.default_rng(123)
        train_x = rng.normal(size=(48, 16))
        train_y = (train_x[:, 0] > 0).astype(int)
        val_x = np.repeat(rng.normal(size=(12, 16)), repeats=2, axis=0)
        val_y = (val_x[:, 0] > 0).astype(int)
        flow_ids = np.repeat(np.arange(12), repeats=2)
        expected_names = {"mlp", "logistic_regression", "random_forest", "xgboost"}

        with TemporaryDirectory() as first, TemporaryDirectory() as second:
            result = train_candidates(
                train_x, train_y, val_x, val_y, flow_ids, Path(first), seed=42
            )
            repeated = train_candidates(
                train_x, train_y, val_x, val_y, flow_ids, Path(second), seed=42
            )
            self.assertEqual(set(result), expected_names)
            for name, candidate in result.items():
                with self.subTest(candidate=name):
                    artifact = Path(first) / candidate["model_file"]
                    self.assertGreater(artifact.stat().st_size, 0)
                    scores = candidate["scores"]
                    self.assertEqual(scores.shape, val_y.shape)
                    self.assertTrue(np.isfinite(scores).all())
                    self.assertTrue(((0 <= scores) & (scores <= 1)).all())
                    np.testing.assert_array_equal(scores, repeated[name]["scores"])
                    self.assertEqual(candidate["config"], repeated[name]["config"])
                    self.assertEqual(candidate["training"], repeated[name]["training"])
                    np.testing.assert_array_equal(scores[::2], scores[1::2])

            self.assertEqual(result["xgboost"]["config"]["max_depth"], 3)
            mlp_record = result["mlp"]["training"]
            best_epoch = mlp_record["best_epoch"]
            validation_ap = [row["validation_flow_ap"] for row in mlp_record["learning_curve"]]
            self.assertEqual(best_epoch, validation_ap.index(max(validation_ap)) + 1)

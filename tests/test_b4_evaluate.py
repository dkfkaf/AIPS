from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools.b3_train_candidates import CANDIDATES, VERSION, _json_bytes, _sha256
from tools.b4_evaluate import (
    flow_scores, freeze_selection, maximum_false_positives, read_validation_scores, run_final,
    select_model,
)


class B4SelectionTest(unittest.TestCase):
    def test_flow_max_keeps_same_numeric_flow_ids_in_separate_samples(self):
        rows = [
            {"capture_id": "capture", "sample_id": "a", "flow_id": 1, "label": "BENIGN", "target": 0},
            {"capture_id": "capture", "sample_id": "a", "flow_id": 1, "label": "BENIGN", "target": 0},
            {"capture_id": "capture", "sample_id": "b", "flow_id": 1, "label": "DDoS", "target": 1},
        ]
        flows = flow_scores(rows, [0.8, 0.1, 0.3])
        self.assertEqual([(row["sample_id"], row["score"], row["snapshot_count"])
                          for row in flows], [("a", 0.8, 2), ("b", 0.3, 1)])

    def test_false_positive_budget_uses_exact_rate_and_floors_counts(self):
        self.assertEqual(maximum_false_positives("0.005", 7697), 38)
        self.assertEqual(maximum_false_positives("0.001", 7697), 7)
        for rate in ("nan", "inf", "-0.01", "1.01"):
            with self.subTest(rate=rate), self.assertRaises(ValueError):
                maximum_false_positives(rate, 7697)

    def test_validation_scores_reject_rows_in_the_wrong_order(self):
        dataset = SimpleNamespace(rows=[{"flow_id": 1}, {"flow_id": 2}])
        payload = b"".join(_json_bytes({**row, "score": 0.25}) for row in reversed(dataset.rows))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "scores.jsonl").write_bytes(payload)
            candidate = {"validation_scores_file": "scores.jsonl",
                         "validation_scores_sha256": _sha256(payload)}
            with self.assertRaisesRegex(ValueError, "B2 row identity mismatch"):
                read_validation_scores(root, candidate, dataset)

    def test_select_model_prefers_detection_then_false_positives_then_latency(self):
        def candidate(tp, fp, latency):
            return {"operating_points": {"0.005": {"tp": tp, "fp": fp}},
                    "inference": {"single_snapshot_p95_us": latency}, "model_bytes": 100}

        candidates = {"mlp": candidate(2, 0, 1), "logistic_regression": candidate(3, 3, 5),
                      "xgboost": candidate(3, 4, 1), "random_forest": candidate(3, 3, 4)}
        self.assertEqual(select_model(candidates, "0.005"), "random_forest")

    def test_final_rejects_a_changed_threshold_before_loading_any_split(self):
        candidates = {name: {"model_file": f"{name}.model", "model_sha256": name,
                             "model_bytes": 100, "inference": {"single_snapshot_p95_us": 1},
                             "operating_points": {"0.005": {"tp": 1, "fp": 0, "threshold": 0.8}}}
                      for name in CANDIDATES}
        comparison = _json_bytes({"stage": "B4-validation", "schema_version": VERSION,
                                  "b2_report_sha256": "b2", "b3_report_sha256": "b3",
                                  "validation_sha256": "validation", "max_false_positives": {"0.005": 0},
                                  "candidates": candidates})
        selection = freeze_selection(comparison, "0.005")
        selection["threshold"] = 0.5
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "comparison.json").write_bytes(comparison)
            (root / "selection.json").write_bytes(_json_bytes(selection))
            with patch("tools.b4_evaluate.load_inputs") as load:
                with self.assertRaisesRegex(ValueError, "frozen validation decision"):
                    run_final(root, root, root, root / "comparison.json", root / "selection.json",
                              root / "result")
                load.assert_not_called()

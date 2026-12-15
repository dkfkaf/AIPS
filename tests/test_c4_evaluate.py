"""C4 confusion cells, latency boundaries, and refusal of incomplete labels."""
import json
import unittest

from tools.c4_evaluate import early_metrics, metrics, summarize


class EvaluationTest(unittest.TestCase):
    def test_all_eight_cells_and_late_rule(self):
        rows = [{"attack": attack, "rule": rule, "score": score}
                for attack in (True, False) for rule in (True, False) for score in (0.5, 0.1)]
        result = metrics(rows, 0.5)
        for counts in result["cells"].values():
            self.assertEqual(set(counts.values()), {1})
        self.assertEqual((result["additional_tp"], result["additional_fp"]), (1, 1))
        self.assertEqual(result["miss_recovery"], .5)
        self.assertEqual(result["combined"]["tp"], 3)
        self.assertEqual(result["combined"]["fp"], 3)
        self.assertEqual(result["delta"]["recall"], .25)

    def test_undefined_precision_is_not_zero(self):
        result = metrics([{"attack": False, "score": 0.1, "rule": False}], 0.5)
        self.assertIsNone(result["delta"]["precision"])
        self.assertIsNone(result["miss_recovery"])
        self.assertIsNone(result["ai"]["roc_auc"])

    def test_post_flow_only_and_early_are_disjoint(self):
        rows = [{"early_rule": False, "score": 0.9, "early_score": s} for s in (None, .2, .9)]
        result = early_metrics(rows, .5)
        self.assertEqual((result["opportunities"], result["ai"], result["ai_only_at_end"]), (2, 1, 2))

    def test_missing_scores_or_labels_are_not_true_negatives(self):
        with self.assertRaises(ValueError):
            summarize([], {1: [{}]}, None)
        line = json.dumps({"flow_id": 1, "end": "expired", "snapshots": 1})
        with self.assertRaises(ValueError):
            summarize([line], {}, None)

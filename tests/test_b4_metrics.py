"""Check B4 Flow-level ranking and fixed-threshold decisions."""

import math
import unittest

from tools.b4_metrics import NO_ALERT_THRESHOLD, evaluate, operating_point


class OperatingPointTest(unittest.TestCase):
    def test_equal_scores_cannot_be_split_to_fit_the_false_positive_budget(self):
        targets = [0, 1, 1, 0, 1]
        scores = [0.9, 0.8, 0.95, 0.7, 0.9]

        strict = operating_point(targets, scores, 0)
        self.assertEqual((strict["threshold"], strict["tp"], strict["fp"]), (0.95, 1, 0))

        relaxed = operating_point(targets, scores, 1)
        self.assertEqual(relaxed, {
            "threshold": 0.8, "tp": 3, "fp": 1, "fn": 0, "tn": 1,
            "precision": 0.75, "recall": 1.0, "fpr": 0.5,
        })

    def test_prefer_fewer_false_alerts_among_equally_sensitive_thresholds(self):
        selected = operating_point([1, 0, 0], [0.9, 0.8, 0.7], 2)
        self.assertEqual((selected["threshold"], selected["tp"], selected["fp"]), (0.9, 1, 0))

    def test_no_alert_sentinel_even_for_a_score_of_one(self):
        selected = operating_point([0, 1], [1.0, 1.0], 0)
        self.assertGreater(selected["threshold"], 1.0)
        self.assertEqual(selected["threshold"], NO_ALERT_THRESHOLD)
        self.assertEqual((selected["tp"], selected["fp"]), (0, 0))
        self.assertIsNone(selected["precision"])
        self.assertEqual(evaluate([0, 1], [1.0, 1.0], selected["threshold"])["tp"], 0)

    def test_budget_is_a_whole_number_of_normal_flows(self):
        for budget in (True, 0.5, -1, 2):
            with self.subTest(budget=budget), self.assertRaises(ValueError):
                operating_point([0, 1], [0.4, 0.7], budget)


class EvaluationTest(unittest.TestCase):
    def test_inclusive_threshold_and_tied_ranking(self):
        metrics = evaluate([0, 1, 0, 1], [0.9, 0.8, 0.8, 0.4], 0.8)
        self.assertEqual((metrics["tp"], metrics["fp"], metrics["fn"], metrics["tn"]),
                         (1, 2, 1, 0))
        self.assertEqual(metrics["recall"], 0.5)
        self.assertEqual(metrics["fpr"], 1.0)
        self.assertAlmostEqual(metrics["average_precision"], 5 / 12)
        self.assertAlmostEqual(metrics["pr_auc"], 7 / 24)
        self.assertAlmostEqual(metrics["roc_auc"], 0.125)

    def test_perfect_ranking_and_boundary_scores(self):
        metrics = evaluate([0, 1], [0.0, 1.0], 1.0)
        for name in ("precision", "recall", "average_precision", "pr_auc", "roc_auc"):
            self.assertEqual(metrics[name], 1.0)
        self.assertEqual(metrics["fpr"], 0.0)

    def test_one_class_preserves_counts_and_reports_undefined_metrics(self):
        normal = evaluate([0], [1.0], 1.0)
        self.assertEqual(normal["fp"], 1)
        self.assertIsNone(normal["recall"])
        attack = evaluate([1], [0.0], 0.0)
        self.assertEqual(attack["tp"], 1)
        self.assertIsNone(attack["fpr"])
        for metrics in (normal, attack):
            self.assertIsNone(metrics["average_precision"])
            self.assertIsNone(metrics["pr_auc"])
            self.assertIsNone(metrics["roc_auc"])

    def test_bad_scores_targets_and_thresholds_are_rejected(self):
        for score in (True, "0.5", -0.01, 1.01, math.inf, math.nan):
            with self.subTest(score=score), self.assertRaises(ValueError):
                evaluate([1], [score], 0.5)
        for target in (True, "1", 1.0, -1, 2):
            with self.subTest(target=target), self.assertRaises(ValueError):
                evaluate([target], [0.5], 0.5)
        for threshold in (True, -0.01, 1.1, math.inf, math.nan):
            with self.subTest(threshold=threshold), self.assertRaises(ValueError):
                evaluate([1], [0.5], threshold)
        for targets, scores in (([], []), ([0, 1], [0.5]), ([0], [0.4, 0.5])):
            with self.subTest(targets=targets, scores=scores), self.assertRaises(ValueError):
                evaluate(targets, scores, 0.5)

"""Timing trial metrics count distinct connections at actual emission time."""
import unittest

from tools.evaluate_snapshot_timing import group_flows, measure, select_threshold


def example(sample, flow, at, final=True, label="DDoS"):
    return {"sample": sample, "flow_id": flow, "observed_at_us": 100 if final else 10,
            "emitted_at_us": at, "label": label, "final": final}


class TimingTest(unittest.TestCase):
    def test_early_alert_is_strict_and_flow_ids_are_local_to_a_sample(self):
        rows = [example("a", 1, 10, False), example("a", 1, 100),
                example("b", 1, 100), example("b", 2, 120_000_100)]
        stats = measure(group_flows(rows, [.5, .9, .8, .8]), .5)
        self.assertEqual((stats["attacks"], stats["tp"], stats["early_tp"]), (3, 3, 1))
        self.assertEqual(stats["median_early_alert_lead_us"], 90)
        self.assertEqual(stats["max_early_attack_score"], .5)

    def test_delayed_first_alert_and_repeated_false_positives(self):
        rows = [example("a", 1, 10, False), example("a", 1, 101),
                example("a", 2, 10, False, "BENIGN"), example("a", 2, 100, True, "BENIGN")]
        stats = measure(group_flows(rows, [.1, .9, .9, .9]), .5)
        self.assertEqual((stats["early_inputs"], stats["early_tp"], stats["tp"]), (1, 0, 1))
        self.assertEqual((stats["fp"], stats["normal_alert_snapshots"]), (1, 2))
        self.assertIsNone(stats["median_early_alert_lead_us"])
        self.assertEqual(stats["median_early_attack_score"], .1)

    def test_threshold_uses_flow_max_and_keeps_tied_normals_together(self):
        rows = [example("a", i, 100, label="BENIGN") for i in range(32)]
        rows.extend([example("a", 33, 10, False), example("a", 33, 100), example("a", 34, 100)])
        flows = group_flows(rows, [.6] * 32 + [.7, .4, .6])
        self.assertEqual(select_threshold(flows), .7)

    def test_incomplete_flow_rejected(self):
        with self.assertRaises(ValueError):
            group_flows([example("a", 1, 10, False)], [.5])

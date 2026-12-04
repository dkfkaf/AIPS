import json
import unittest

from tools.b4_rule_comparison import _rule_flags, _rule_observations, compare_rule_and_ai


EXPIRED = {
    "event_type": "flow", "reason": "expired", "flow_id": 15, "protocol": "tcp",
    "src_ip": "0.0.0.2", "src_port": 23, "dst_ip": "0.0.0.1", "dst_port": 42,
    "first_seen_us": 100, "last_seen_us": 105,
    "fwd": {"packets": 2, "bytes": 90}, "bwd": {"packets": 3, "bytes": 140},
}
SIGNATURE = ((6, (1, 42), (2, 23)), 100, 105, (3, 140), (2, 90))
STATS = {
    "event_type": "stats", "capture_complete": True, "rules_enabled": True,
    "packets_total": 5, "processing_errors": 0, "log_events_failed": 0,
    "log_events_dropped": 0, "log_io_errors": 0, "log_events_written": 3,
}


def log_rows(*rows):
    return [
        json.dumps({"mode": "pcap", "enforced": False, "schema_version": 1, "event_id": index,
                    **row})
        for index, row in enumerate(rows, 1)
    ]


class RuleComparisonTests(unittest.TestCase):
    def test_compares_same_joined_flows_and_counts_only_new_alerts(self):
        result = compare_rule_and_ai(
            [1, 1, 1, 0, 0, 0, 1, 0],
            [True, True, False, False, True, False, True, False],
            [True, False, False, True, False, False, None, None],
        )
        self.assertEqual(result["rule_only"], {"tp": 1, "fp": 1, "fn": 2, "tn": 2})
        self.assertEqual(result["ai_only"], {"tp": 2, "fp": 1, "fn": 1, "tn": 2})
        self.assertEqual(result["combined"], {"tp": 2, "fp": 2, "fn": 1, "tn": 1})
        self.assertEqual(result["additional_tp"], 1)
        self.assertEqual(result["additional_fp"], 1)
        self.assertEqual(
            result["coverage"],
            {"total": 8, "joined": 6, "unlinked": 2, "fraction": 0.75,
             "unlinked_benign": 1, "unlinked_attack": 1},
        )

    def test_no_rule_coverage_is_not_a_no_detection_baseline(self):
        result = compare_rule_and_ai([1, 0], [True, False], [None, None])
        for field in ("rule_only", "ai_only", "combined", "additional_tp", "additional_fp"):
            self.assertIsNone(result[field])
        self.assertEqual(result["coverage"]["joined"], 0)
        self.assertEqual(result["coverage"]["fraction"], 0.0)

    def test_malformed_inputs_fail_before_reporting_metrics(self):
        for inputs in (
            ([1], [True], []),
            ([True], [False], [False]),
            ([2], [True], [False]),
            ([0], [1], [None]),
            ([0], [True], [0]),
        ):
            with self.subTest(inputs=inputs), self.assertRaises(ValueError):
                compare_rule_and_ai(*inputs)

    def test_exact_signature_joins_an_independent_flow_id_and_reverse_orientation(self):
        rows = log_rows({"event_type": "verdict", "action": "drop", "flow_id": 15}, EXPIRED, STATS)
        expired, detected = _rule_observations(rows, expected_packets=5)
        flow = ("capture", "sample", 99)
        self.assertEqual(expired, {SIGNATURE: [15]})
        self.assertEqual(_rule_flags({flow: (SIGNATURE, "attack")}, expired, detected),
                         {flow: ("attack", True)})

    def test_equal_signatures_and_missing_evidence_stay_unlinked(self):
        flow = ("capture", "sample", 99)
        identities = {flow: (SIGNATURE, "attack")}
        for matches in ([], [15, 16]):
            with self.subTest(matches=matches):
                self.assertEqual(_rule_flags(identities, {SIGNATURE: matches}, {15}),
                                 {flow: ("attack", None)})
        duplicate = ("capture", "sample", 100)
        identities[duplicate] = SIGNATURE, "attack"
        self.assertEqual(_rule_flags(identities, {SIGNATURE: [15]}, set()),
                         {flow: ("attack", None), duplicate: ("attack", None)})

    def test_complete_rule_run_without_alerts_is_an_explicit_negative(self):
        rows = log_rows({"event_type": "verdict", "action": "allow", "flow_id": 15}, EXPIRED, STATS)
        expired, detected = _rule_observations(rows, expected_packets=5)
        flow = ("capture", "sample", 99)
        self.assertEqual(_rule_flags({flow: (SIGNATURE, "BENIGN")}, expired, detected),
                         {flow: ("BENIGN", False)})

    def test_rerun_requires_complete_log_and_identical_packet_count(self):
        rows = log_rows({"event_type": "alert", "action": "alert", "flow_id": 15}, EXPIRED, STATS)
        for log, count in ((rows, 4), (rows[:-1], 5), (rows[1:], 5), (rows + rows[:1], 5)):
            with self.subTest(log=log, count=count), self.assertRaises(ValueError):
                _rule_observations(log, expected_packets=count)


if __name__ == "__main__":
    unittest.main()

"""Check benchmark accounting with small synthetic JSONL streams."""
import io
import json
import unittest

from tools.benchmark_rust import percentiles, read_log


def log(rows):
    rows = rows + [dict(event_type="stats", log_events_written=len(rows) + 1)]
    return io.BytesIO(b"".join(
        json.dumps(dict({"flow_id": None, "enforced": False, "event_id": i}, **row),
                   separators=(",", ":")).encode() + b"\n"
        for i, row in enumerate(rows, 1)
    ))


class BenchmarkTest(unittest.TestCase):
    def setUp(self):
        self.expected = {"snapshots": 4, "flows": 3}
        self.rows = [
            dict(event_type="ai_verdict", flow_id=1, client_us=200, ipc_us=190),
            dict(event_type="ai_verdict", flow_id=2, client_us=300, ipc_us=50),
            dict(event_type="ai_skipped", flow_id=2, reason="flow_pending"),
            dict(event_type="ai_error", flow_id=3, reason="unfinished"),
            dict(event_type="ai_stats", ai_mode="shadow", eligible=4, submitted=3,
                 completed=2, skipped=1, failed=0, unfinished=1, busy=1, backpressure=0,
                 alerts=0, duplicates=0),
        ]

    def test_nearest_rank_and_no_observations(self):
        self.assertEqual(percentiles(range(1, 101)), {"p50": 50, "p95": 95, "p99": 99})
        self.assertIsNone(percentiles([])["p95"])

    def test_flow_coverage_and_paired_overhead(self):
        _, result = read_log(log(self.rows), "shadow", self.expected)
        self.assertEqual([result[k] for k in ("complete_flows", "partial_flows", "missed_flows")],
                         [1, 1, 1])
        self.assertEqual(result["outside_ipc_us"]["p95"], 250)
        self.assertEqual(result["reasons"]["unfinished"], 1)

    def test_rejects_incomplete_or_impossible_timings(self):
        for field, value in (("client_us", 189), ("flow_id", 2)):
            rows = [dict(self.rows[0], **{field: value}), *self.rows[1:]]
            with self.subTest(field=field), self.assertRaises(ValueError):
                read_log(log(rows), "shadow", self.expected)
        with self.assertRaises(ValueError):
            read_log(log(self.rows[1:]), "shadow", self.expected)

    def test_off_requires_summary_and_no_ai(self):
        self.assertEqual(read_log(log([]), "off", self.expected)[1], {})
        for stream in (io.BytesIO(), log(self.rows)):
            with self.assertRaises(ValueError):
                read_log(stream, "off", self.expected)

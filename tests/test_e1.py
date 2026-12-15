import json
import unittest

from tools.e1_profile import fingerprint, inspect_aips, inspect_eve


def lines(rows):
    return [(json.dumps(row) + "\n").encode() for row in rows]


def capture(*events, **overrides):
    stats = dict(event_type="stats", capture_complete=True, packets_total=1,
                 log_events_failed=0, log_events_dropped=0, processing_errors=0,
                 log_events_written=len(events) + 1, alert_events_written=0,
                 flows_created=0, flows_expired=0, flows_active_at_finish=0,
                 flows_rejected=0, reassembly_rejected=0, tcp_peak_memory_bytes=0,
                 rule_packets_evaluated=1, incomplete_directions=0)
    stats.update(overrides)
    return lines(dict(event, event_id=i) for i, event in enumerate((*events, stats), 1))


class E1Test(unittest.TestCase):
    def setUp(self):
        self.alert = dict(event_type="alert", packet_number=1, flow_id=5, sid=9101)
        self.receipt = dict(event_type="verdict", packet_number=1, flow_id=5)
        self.start = dict(event_type="flow", reason="created", flow_id=5)
        self.end = dict(self.start, reason="eof")

    def test_multiple_alerts_share_one_verdict(self):
        data = capture(self.start, self.alert, dict(self.alert, sid=9102), self.receipt,
                       self.end, flows_created=1, flows_active_at_finish=1, alert_events_written=2)
        result = inspect_aips(data)
        self.assertEqual(result["peak_active"], 1)
        self.assertEqual(result["linked_verdicts"], 1)
        self.assertEqual(result["alert_receipt_stats_bytes"], sum(map(len, data[1:4] + data[-1:])))
        self.assertEqual(result["total_bytes"], sum(map(len, data)))

    def test_reversed_untracked_packets_share_tuple(self):
        err = dict(event_type="engine_error", reason="capacity_exceeded")
        a = dict(self.receipt, flow_id=None, protocol="tcp", src_ip="192.0.2.1",
                 src_port=1234, dst_ip="192.0.2.2", dst_port=80)
        b = dict(a, packet_number=2, src_ip=a["dst_ip"], src_port=80,
                 dst_ip=a["src_ip"], dst_port=1234)
        result = inspect_aips(capture(err, dict(self.alert, flow_id=None), a, err, b,
                                      flows_rejected=2, packets_total=2, alert_events_written=1))
        self.assertEqual(result["excluded_tuple_count"], 1)
        self.assertEqual(result["excluded_once"], 0)
        self.assertEqual(result["untracked_alerts"], 1)
        self.assertEqual(result["linked_verdicts"], 1)

    def test_missing_or_wrong_receipt(self):
        with self.assertRaisesRegex(ValueError, "unfinished"):
            inspect_aips(capture(self.alert, alert_events_written=1))
        with self.assertRaisesRegex(ValueError, "wrong receipt"):
            inspect_aips(capture(self.alert, dict(self.receipt, flow_id=4), alert_events_written=1))

    def test_bad_end_or_trailing_event(self):
        with self.assertRaisesRegex(ValueError, "invalid flow end"):
            inspect_aips(capture(self.start, dict(self.end, flow_id=6)))
        with self.assertRaisesRegex(ValueError, "event sequence"):
            inspect_aips(capture(self.receipt) + lines([dict(self.end, event_id=3)]))

    def test_log_loss_or_missing_packet(self):
        with self.assertRaisesRegex(ValueError, "accounting"):
            inspect_aips(capture(self.receipt, log_events_dropped=1))
        with self.assertRaisesRegex(ValueError, "packet index"):
            inspect_aips(capture(dict(self.receipt, packet_number=2)))

    def test_eve_optional_flow_uses_last_stats(self):
        flow = dict(total=1, active=0, tcp_reuse=0, memcap=0, get_used=0,
                    get_used_failed=0, emerg_mode_entered=0, memuse=100)
        stats = dict(event_type="stats", stats=dict(
            flow=flow, detect=dict(alert=0), decoder=dict(pkts=1),
            tcp=dict(ssn_memcap_drop=0, segment_memcap_drop=0)))
        self.assertEqual(inspect_eve(lines([stats]))["packet_sid_sha256"], fingerprint([]))
        end = dict(event_type="flow", flow=dict(reason="shutdown"))
        result = inspect_eve(lines([dict(event_type="stats", stats={}), end, stats]))
        self.assertEqual(result["flow_end_reason"], {"shutdown": 1})
        with self.assertRaisesRegex(ValueError, "missing flow logs"):
            inspect_eve(lines([end, end, stats]))

    def test_fingerprint_preserves_duplicates(self):
        a, b = (1, 9101), (1, 9102)
        self.assertEqual(fingerprint([a, b]), fingerprint([b, a]))
        self.assertNotEqual(fingerprint([a, b]), fingerprint([a, b, a]))

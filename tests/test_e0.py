import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tools.e0_compare import equivalents
from tools.e0_score import compare, measure, same_packet


class E0Test(unittest.TestCase):
    def setUp(self):
        self.verdict = {"event_type": "verdict", "packet_number": 2, "timestamp_us": 1,
                        "protocol": "tcp", "src_ip": "192.0.2.1", "dst_ip": "192.0.2.2",
                        "src_port": 40000, "dst_port": 80, "flow_id": 12}
        self.eve = {"event_type": "alert", "pcap_cnt": 2, "flow_id": 999,
                    "timestamp": "1970-01-01T09:00:00.000001+0900",
                    "src_ip": "192.0.2.2", "dest_ip": "192.0.2.1", "proto": "TCP",
                    "src_port": 80, "dest_port": 40000, "alert": {"signature_id": 9101}}

    def test_d1_packet_equivalents(self):
        rules = equivalents().splitlines()
        self.assertEqual(len(rules), 9)
        self.assertTrue(all("flow:no_stream;" in line and line.startswith("alert tcp ") for line in rules))
        self.assertIn("any any -> any 80", rules[0])
        self.assertIn("any 80 -> any any", rules[1])

    def test_bidirectional_packet_match_requires_clock_number_and_tuple(self):
        self.assertTrue(same_packet(self.eve, self.verdict))
        for changes in ({"pcap_cnt": 1}, {"timestamp": "1970-01-01T09:00:00.000002+0900"},
                        {"dest_ip": "192.0.2.3"}, {"src_port": 81}, {"proto": "UDP"}):
            self.assertFalse(same_packet(self.eve | changes, self.verdict))

    def test_unknown_is_not_benign_and_repeated_alerts_count_once(self):
        rows = [(1, 1, 12, None), (2, 2, 12, None), (3, 1, 13, None),
                (4, 1, None, None), (5, 7, 88, None)]
        got = measure(rows, {12: "DDoS", 13: "BENIGN", 14: "DDoS", 15: "BENIGN"})
        self.assertEqual([got[k] for k in ("tp", "fp", "fn", "tn", "unknown_label_alerts")],
                         [1, 1, 1, 1, 2])

    def test_skipped_frame_preserves_position_and_unmatched_eve_is_visible(self):
        def write(path, rows):
            path.write_text("".join(json.dumps(row, separators=(",", ":")) + "\n" for row in rows))

        with TemporaryDirectory() as d:
            root = Path(d)
            for profile, count in (("aips9", 1), ("suri9", 1), ("etopen", 4)):
                target = root / (profile + "-0")
                target.mkdir()
                write(target / "result.json", [{"alerts": count}])
            write(root / "aips9-0/console.log", [
                {"packet_number": 1, "event_type": "parse_error"},
                self.verdict | {"event_type": "alert", "sid": 9101}, self.verdict])
            write(root / "suri9-0/eve.json", [self.eve])
            write(root / "etopen-0/eve.json", [
                self.eve, self.eve | {"pcap_cnt": 1}, self.eve | {"pcap_cnt": None},
                self.eve | {"dest_port": 11}])
            ref = dict(raw=1, tp=1, fp=0, fn=0, tn=1, unknown_label_alerts=0, pcap_sha256="fixture")
            result = compare(root, {12: "attack", 999: "BENIGN"}, 2, ref)
            self.assertEqual(result["same_packet_sid"], 1)
            self.assertEqual(result["scores"]["etopen"]["tp"], 1)
            self.assertEqual(result["scores"]["etopen"]["fp"], 0)
            self.assertEqual(result["mapping_gaps"]["etopen"], {
                "no_original_packet": 1, "unsupported_packet": 1, "tuple_or_time_mismatch": 1})
            with self.assertRaises(ValueError):
                compare(root, {12: "attack"}, 3, ref)

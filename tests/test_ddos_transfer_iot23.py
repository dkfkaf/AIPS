"""Tests for conservative offline IoT-23 label-to-flow joining."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tools.b1_extract_features import Packet
from tools.ddos_transfer_iot23 import classify_snapshots, read_labels


FIELDS = (
    "ts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\t"
    "orig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\t"
    "orig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\ttunnel_parents   label   detailed-label"
)


def line(ts, duration, fwd, bwd, fwd_bytes, bwd_bytes, label, detail, *, source=1):
    return "\t".join(map(str, (
        ts, "uid", f"192.0.2.{source}", 100, "192.0.2.250", 200, "tcp", "-", duration,
        "-", "-", "S0", "-", "-", 0, "S", fwd, fwd_bytes, bwd, bwd_bytes,
        f"-   {label}   {detail}",
    )))


class IoT23JoinTest(unittest.TestCase):
    def read(self, *rows):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "conn.log.labeled"
            path.write_text("\n".join([r"#separator \x09", "#fields\t" + FIELDS, *rows, ""]),
                            encoding="utf-8")
            return read_labels(path)

    def test_complete_counts_and_bytes_join_in_originator_orientation(self):
        intervals, source_counts, unsupported = self.read(
            line("120.000000", "0.000002", 1, 1, 54, 40, "Malicious", "DDoS"),
            line("120.000001", "-", 1, 0, 60, 0, "Benign", "-", source=2),
            line("120.000000", "-", 1, 0, 50, 0, "Benign", "-", source=3),
        )
        attack, benign, byte_mismatch = intervals
        packets = [
            Packet(0, None), Packet(120_000_000, attack.key, 1, 40),
            Packet(120_000_000, byte_mismatch.key, 0, 49),
            Packet(120_000_001, benign.key, 0, 60),
            Packet(120_000_002, attack.key, 0, 54), Packet(241_000_000, None),
        ]
        snapshots, report = classify_snapshots(packets, intervals, source_counts, unsupported)
        self.assertEqual([snapshot["label"] for snapshot in snapshots], ["DDoS", "BENIGN"])
        self.assertEqual(report["matched_by_label"], {"BENIGN": 1, "DDoS": 1})
        self.assertEqual(report["row_outcomes"]["directional_ip_bytes_mismatch"], 1)
        self.assertEqual(report["coverage_by_label"]["BENIGN"]["source_rows"], 2)
        self.assertEqual(report["coverage_by_label"]["BENIGN"]["matched_rows"], 1)

    def test_zero_count_and_overlapping_other_labels_cannot_supply_truth(self):
        intervals, source_counts, unsupported = self.read(
            line("120.000000", "-", 0, 0, 0, 0, "Malicious", "DDoS"),
            line("120.000000", "-", 1, 0, 60, 0, "Benign", "-"),
            line("120.000000", "-", 1, 0, 60, 0, "Benign", "-", source=2),
            line("120.000000", "-", 1, 0, 60, 0, "Malicious", "C&C", source=2),
        )
        packets = [Packet(0, None), Packet(120_000_000, intervals[0].key, 0, 60),
                   Packet(120_000_000, intervals[2].key, 0, 60), Packet(241_000_000, None)]
        snapshots, report = classify_snapshots(packets, intervals, source_counts, unsupported)
        self.assertEqual(snapshots, [])
        self.assertEqual(report["row_outcomes"], {
            "zero_reference_packets": 1, "ambiguous_interval": 2, "other_label": 1,
        })
        self.assertEqual(report["coverage_by_label"]["DDoS"]["source_rows"], 1)
        self.assertEqual(report["coverage_by_label"]["DDoS"]["matched_rows"], 0)

    def test_label_free_zeek_export_is_rejected(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "conn.log"
            path.write_text("#fields\t" + FIELDS.split("   ")[0] + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "labeled"):
                read_labels(path)


if __name__ == "__main__":
    unittest.main()

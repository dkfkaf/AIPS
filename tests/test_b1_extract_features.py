"""Offline Flow-v1 scheduler and join acceptance tests."""
from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tools.b0_pcap_join import Interval
from tools.b1_extract_features import (
    FEATURE_NAMES, VERSION, Packet, SnapshotSchedule, extract, sample_identity, write_results,
)


KEY = (6, (1, 80), (2, 100))
OTHER = (17, (3, 10), (4, 20))
START = 120_000_000
WINDOW = (0, 250_000_000)
CORE = (START, START + 10_000_000)


def packet(offset, *, side=0, key=KEY, size=100, flags=16):
    return Packet(START + offset, key, side, size, flags)


def row(end, fwd, bwd=0):
    return Interval(KEY, 0, START, START + end, fwd, bwd, "BENIGN")


class OfflineFeatureTest(unittest.TestCase):
    def joined(self, packets, labels, *, max_flows=10000):
        end_marker = packet(127_000_000, key=OTHER, flags=0)
        return extract([*packets, end_marker], labels, CORE, WINDOW, max_flows=max_flows)

    def test_vector_uses_first_observed_direction_and_bytes_even_when_csv_reversed(self):
        labels = [replace(row(3_000_000, 2, 1), source_side=1, forward=1, backward=2)]
        snapshots, report = self.joined([
            packet(0, flags=2), packet(1_000_000, side=1, size=60, flags=18),
            packet(3_000_000, size=140),
        ], labels)
        self.assertEqual(report["matched_label_rows"], 1)
        self.assertEqual(len(snapshots), 1)
        self.assertEqual(snapshots[0]["features"][:14],
                         (3000.0, 2, 1, 240, 60, 120.0, 60.0, 3000.0, 0.0, 2, 2, 0, 0, 0))

    def test_packet_trigger_preserves_prefix_and_emits_final(self):
        packets = [packet(index * 10, size=40 + index) for index in range(21)]
        snapshots, _ = self.joined(packets, [row(200, 21)])
        self.assertEqual([value["trigger"] for value in snapshots], ["packets", "final"])
        self.assertEqual([value["features"][1] for value in snapshots], [20, 21])
        self.assertEqual(snapshots[0]["features"][3], sum(range(40, 60)))

    def test_extra_packet_keeps_periodic_count_and_time_anchors(self):
        schedule = SnapshotSchedule(extra_packet=3)
        for offsets in (list(range(20)), [0, 1, 2, 2_000_000]):
            packets = [packet(t) for t in offsets] + [packet(125_000_000, key=OTHER)]
            rows, _ = extract(packets, [row(offsets[-1], len(offsets))], CORE, WINDOW, schedule=schedule)
            self.assertEqual([r["features"][1] for r in rows], [3, len(offsets)])
            self.assertEqual(rows[0]["trigger"], "extra_packet")
            self.assertEqual(rows[-1]["emitted_at_us"], START + offsets[-1])

    def test_extra_packet_coinciding_with_regular_or_final_emits_once(self):
        for end, trigger in [(2, "extra_packet"), (2_000_000, "time")]:
            rows, _ = extract([packet(0), packet(1), packet(end), packet(125_000_000, key=OTHER)],
                              [row(end, 3)], CORE, WINDOW, schedule=SnapshotSchedule(extra_packet=3))
            self.assertEqual([(r["trigger"], r["final"]) for r in rows], [(trigger, True)])

    def test_shorter_intervals_and_invalid_limits(self):
        for interval, count in [(500_000, 5), (1_000_000, 10)]:
            packets = [packet(i) for i in range(count)]
            end = count - 1 + interval
            rows, _ = extract([*packets, packet(end), packet(125_000_000, key=OTHER)],
                              [row(end, count + 1)], CORE, WINDOW, schedule=SnapshotSchedule(interval, count))
            self.assertEqual([r["trigger"] for r in rows], ["packets", "time"])
        for args in [(0, 5), (1, -1), (1, 5, 0), (True, 5)]:
            with self.assertRaises(ValueError):
                SnapshotSchedule(*args)

    def test_time_trigger_and_same_packet_final_are_deduplicated(self):
        snapshots, _ = self.joined([packet(0), packet(2_000_000)], [row(2_000_000, 2)])
        self.assertEqual(len(snapshots), 1)
        self.assertTrue(snapshots[0]["final"])
        self.assertEqual(snapshots[0]["trigger"], "time")
        self.assertEqual(snapshots[0]["emitted_at_us"], START + 2_000_000)

    def test_idle_final_is_emitted_at_expiry_with_earlier_feature_cutoff(self):
        snapshots, _ = self.joined([packet(0), packet(10)], [row(10, 2)])
        self.assertEqual(snapshots[0]["observed_at_us"], START + 10)
        self.assertEqual(snapshots[0]["emitted_at_us"], START + 127_000_000)

    def test_eof_or_extra_packets_cannot_inherit_label(self):
        snapshots, report = extract([packet(0), packet(10)], [row(10, 2)], CORE, WINDOW)
        self.assertFalse(snapshots)
        self.assertEqual(report["row_outcomes"], {"capture_eof": 1})
        snapshots, report = self.joined([packet(0), packet(10), packet(11)], [row(10, 2)])
        self.assertFalse(snapshots)
        self.assertEqual(report["row_outcomes"], {"flow_interval_or_count_mismatch": 1})

    def test_attempted_and_overlapping_rows_never_label_snapshots(self):
        snapshots, report = self.joined([packet(0), packet(10)], [
            replace(row(10, 2), exclusion="attempted"), row(10, 2),
        ])
        self.assertFalse(snapshots)
        self.assertEqual(report["row_outcomes"], {"attempted": 1, "ambiguous_interval": 1})

    def test_global_watermark_expiry_is_exact_and_precedes_new_observation(self):
        snapshots, report = self.joined([packet(0), packet(120_000_000)], [row(0, 1)])
        self.assertEqual(report["matched_label_rows"], 1)
        self.assertEqual(snapshots[0]["features"][1], 1)

    def test_out_of_order_packet_does_not_regress_expiry_or_directional_iat(self):
        snapshots, _ = self.joined([packet(10), packet(0), packet(20)], [row(20, 3)])
        self.assertEqual(snapshots[0]["features"][0], 0.020)
        self.assertEqual(snapshots[0]["features"][7], 0.005)

    def test_capacity_rejection_cannot_produce_labeled_partial_flow(self):
        snapshots, report = self.joined([packet(0, key=OTHER, flags=0), packet(1)],
                                         [replace(row(1, 1), start=START + 1)], max_flows=1)
        self.assertFalse(snapshots)
        self.assertEqual(report["capacity_rejected_packets"], 1)
        self.assertEqual(report["row_outcomes"], {"flow_capacity_rejected": 1})

    def test_provenance_only_reports_accepted_matches_and_keeps_results_equal(self):
        packets = [packet(0, side=1), packet(1, side=0), packet(120_000_001, key=OTHER)]
        labels = [row(1, 1, 1), replace(row(120_000_001, 1), key=OTHER)]
        matched = []
        actual = extract(packets, labels, CORE, WINDOW,
                         on_match=lambda interval, final, side: matched.append((interval, final, side)))
        self.assertEqual(actual, extract(packets, labels, CORE, WINDOW))
        self.assertEqual(matched, [(labels[0], actual[0][0], 1)])

    def test_skipped_record_can_expire_a_flow_without_counting_as_a_packet(self):
        rows, report = extract([packet(0), Packet(240_000_000, None, status="unsupported")],
                               [row(0, 1)], CORE, WINDOW)
        self.assertEqual(rows[0]["features"][1:3], (1, 0))
        self.assertEqual(report["capture_packets"], {"tracked": 1, "unsupported": 1})

    def test_same_capture_different_slices_have_separate_snapshot_id_spaces(self):
        first = sample_identity("Wednesday", "1" * 64, CORE)
        self.assertEqual(first, sample_identity("Wednesday", "1" * 64, CORE))
        self.assertNotEqual(first, sample_identity("Wednesday", "2" * 64, CORE))
        self.assertNotEqual(first, sample_identity("Wednesday", "1" * 64, (CORE[0], CORE[1] + 1)))

    def test_schema_order_matches_runtime_and_keeps_labels_outside_vector(self):
        path = Path(__file__).resolve().parents[1] / "protocol/flow_features.schema.json"
        schema = json.loads(path.read_text(encoding="utf-8"))
        names = tuple(field["title"] for field in schema["prefixItems"])
        self.assertEqual(names, FEATURE_NAMES)
        self.assertEqual((schema["minItems"], schema["maxItems"]), (16, 16))
        self.assertTrue(schema["$id"].endswith(VERSION))
        self.assertEqual({f["minimum"] for f in schema["prefixItems"]}, {0})
        self.assertNotIn("label", names)

    def test_failed_report_creation_does_not_leave_an_orphan_output(self):
        with TemporaryDirectory() as directory:
            output = Path(directory) / "features.jsonl"
            report = Path(directory) / "report.json"
            report.write_text("keep", encoding="utf-8")
            with self.assertRaises(FileExistsError):
                write_results(output, report, [], {})
            self.assertFalse(output.exists())
            self.assertEqual(report.read_text(encoding="utf-8"), "keep")

    def test_invalid_vector_leaves_neither_new_output(self):
        with TemporaryDirectory() as directory:
            output = Path(directory) / "features.jsonl"
            report = Path(directory) / "report.json"
            with self.assertRaises(ValueError):
                write_results(output, report, [{"features": [float("nan")]}], {})
            self.assertFalse(output.exists())
            self.assertFalse(report.exists())

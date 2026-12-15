"""Data isolation and schedule checks for the IoT-23 training comparison."""
from collections import Counter
from dataclasses import replace
import unittest

from tools.b1_extract_features import Packet
from tools.ddos_multi_timing import combined_labels
from tools.ddos_timing import check_sources, early_evidence, training_set
from tools.ddos_transfer_iot23 import ReferenceInterval, classify_snapshots
from tools.snapshot_timing import SCHEDULES


class DdosTimingTest(unittest.TestCase):
    def test_merge_only_exact_and_complete_packet_partitions(self):
        key = (6, (1, 100), (2, 80))
        packets = [Packet(i, key, 0, 40) for i in range(4)]
        first = ReferenceInterval(key, 0, 0, 1, 2, 0, "DDoS", None, 80, 0)
        last = replace(first, start=2, end=3)
        rows, count = combined_labels(packets, [last, first])
        self.assertEqual(count, 1)
        self.assertEqual(rows, [replace(first, end=3, forward=4, forward_ip_bytes=160)])
        for bad in [replace(last, start=1), replace(last, label="BENIGN"),
                    replace(last, forward_ip_bytes=79), replace(last, source_side=1),
                    replace(last, exclusion="ambiguous_interval")]:
            self.assertEqual(combined_labels(packets, [first, bad])[1], 0)
        self.assertEqual(combined_labels(packets + packets[:1], [first, last])[1], 0)

    def test_early_evidence_uses_first_trigger_and_peak_before_end(self):
        first = {"trigger": "extra_packet", "emitted_at_us": 3}
        second = {"trigger": "time", "emitted_at_us": 5}
        last = {"observed_at_us": 6, "emitted_at_us": 6, "label": "DDoS"}
        flows = [[(first, .7), (second, score), (last, .9)] for score in (.7, .8)]
        flows.append([(first, .8), (dict(last, label="BENIGN"), .9)])
        self.assertEqual(early_evidence(flows, .7),
                         {"first_trigger": {"extra_packet": 2}, "peak_equals_threshold": 1})

    def test_both_and_single_source_controls_keep_entire_flows(self):
        original = [{"label": "DoS GoldenEye"}]
        extra = [{"label": name} for name in ("DDoS", "BENIGN", "DDoS", "OTHER")]
        for arm, indices in [("control", []), ("normal_only", [1]),
                             ("attack_only", [0, 2]), ("both", [0, 1, 2])]:
            self.assertEqual(training_set(original, extra, arm), original + [extra[i] for i in indices])
        self.assertEqual(len(original), 1)

    def test_rejects_shared_capture_or_sample_before_training(self):
        partitions = {role: [{"capture_sha256": role, "sample_id": role + "-id"}]
                      for role in ("train", "validation", "test")}
        external = {"capture_sha256": "iot", "sample_id": "iot-id"}
        check_sources(partitions, external)
        for field in external:
            with self.assertRaisesRegex(ValueError, field):
                check_sources(partitions, {**external, field: partitions["test"][0][field]})

    def test_exact_join_tracks_schedule_but_keeps_same_final_state(self):
        key = (6, (1, 100), (2, 80))
        start = 120_000_000
        packets = [Packet(0, None), *(Packet(start + i, key, 0, 40) for i in range(6)),
                   Packet(241_000_000, None)]
        label = ReferenceInterval(key=key, source_side=0, start=start, end=start + 5,
                                  forward=6, backward=0, label="DDoS", exclusion=None,
                                  forward_ip_bytes=240, backward_ip_bytes=0)
        for key, expected in [("baseline", [6]), ("B", [5, 6]), ("C", [3, 6])]:
            rows, stats = classify_snapshots(packets, [label], Counter(DDoS=1), Counter(),
                                             schedule=SCHEDULES[key])
            self.assertEqual([row["features"][1] for row in rows], expected)
            self.assertEqual(stats["matched_by_label"], {"DDoS": 1})

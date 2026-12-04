"""Checks for the conservative offline label-interval verifier."""
import dataclasses
import unittest

from tools.b0_pcap_join import Interval, epoch_us, measure


KEY = (6, (1, 10), (2, 20))
ROW = Interval(KEY, 0, 120, 140, 2, 1, "BENIGN")
PACKETS = {KEY: ([120, 140, 300], [130])}


class ExactIntervalTests(unittest.TestCase):
    def test_same_tuple_outside_interval_does_not_count(self):
        result = measure([ROW], PACKETS, (100, 150), (80, 250))
        self.assertEqual(result["verified_rows"], 1)
        self.assertEqual(result["verified_core_packets"], 3)

    def test_correct_total_in_wrong_directions_is_rejected(self):
        result = measure([ROW], {KEY: ([120], [130, 140])}, (100, 150), (80, 250))
        self.assertEqual(result["outcomes"], {"directional_packet_count_mismatch": 1})

    def test_a_one_microsecond_boundary_difference_is_rejected(self):
        result = measure([ROW], {KEY: ([121, 140], [130])}, (100, 150), (80, 250))
        self.assertEqual(result["outcomes"], {"packet_time_mismatch": 1})

    def test_reverse_orientation_uses_csv_source(self):
        row = dataclasses.replace(ROW, source_side=1, forward=1, backward=2)
        self.assertEqual(measure([row], PACKETS, (100, 150), (80, 250))["verified_rows"], 1)

    def test_an_overlapping_context_row_blocks_a_core_match(self):
        context = dataclasses.replace(ROW, start=99, end=120)
        result = measure([ROW, context], PACKETS, (100, 150), (80, 250))
        self.assertEqual(result["denominator_label_rows"], 1)
        self.assertEqual(result["outcomes"], {"ambiguous_interval": 1})

    def test_duplicate_rows_never_create_a_unique_match(self):
        result = measure([ROW, ROW], PACKETS, (100, 150), (80, 250))
        self.assertEqual(result["outcomes"], {"ambiguous_interval": 2})

    def test_boundary_and_attempted_are_counted_separately(self):
        boundary = dataclasses.replace(ROW, start=125, end=250)
        attempted = dataclasses.replace(ROW, exclusion="attempted")
        result = measure([boundary], PACKETS, (100, 150), (80, 250))
        self.assertEqual(result["outcomes"], {"capture_boundary": 1})
        result = measure([attempted], PACKETS, (100, 150), (80, 250))
        self.assertEqual(result["outcomes"], {"attempted": 1})
        self.assertEqual(result["verified_rows"], 0)

    def test_empty_sample_has_no_rate(self):
        self.assertIsNone(measure([], {}, (100, 150), (80, 250))["verified_fraction"])

    def test_timestamp_does_not_round_sub_microsecond_precision(self):
        self.assertEqual(epoch_us("1499255340.000145000"), 1499255340000145)
        with self.assertRaises(ValueError):
            epoch_us("1499255340.000145001")

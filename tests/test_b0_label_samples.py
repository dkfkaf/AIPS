"""Checks for selecting corrected label context from the pinned archive."""
import unittest

from tools.b0_dataset_audit import parse_timestamp
from tools.b0_wednesday_labels import SAMPLES, selected_contexts


class LabelSampleSelectionTest(unittest.TestCase):
    def setUp(self):
        self.friday = SAMPLES["friday"]
        self.core_starts = tuple(map(parse_timestamp, self.friday.core_starts))

    def context(self, time, duration=0):
        return selected_contexts(time, duration, self.friday.windows, self.core_starts)

    def test_friday_member_is_selected_separately_from_wednesday(self):
        self.assertEqual(self.friday.filename, "friday.csv")
        self.assertEqual(SAMPLES["wednesday"].filename, "wednesday.csv")
        self.assertEqual(self.friday.crc, 0x2ACDECD2)

    def test_thursday_member_retains_the_two_validation_contexts(self):
        sample = SAMPLES["thursday"]
        starts = tuple(map(parse_timestamp, sample.core_starts))
        self.assertEqual((sample.filename, sample.crc), ("thursday.csv", 0xFE95440C))
        for index, start in enumerate(sample.core_starts):
            with self.subTest(start=start):
                self.assertEqual(selected_contexts(start, 0, sample.windows, starts),
                                 [(index, False)])
        end = "2017-07-06 12:39:01.000000"
        self.assertEqual(selected_contexts(end, 0, sample.windows, starts), [])

    def test_each_window_includes_its_first_but_not_its_last_timestamp(self):
        self.assertEqual(self.context("2017-07-07 12:03:00.000000"), [(0, False)])
        self.assertEqual(self.context("2017-07-07 12:10:01.000000"), [])
        self.assertEqual(self.context("2017-07-07 18:55:00.000000"), [(1, False)])
        self.assertEqual(self.context("2017-07-07 19:01:31.000000"), [])

    def test_earlier_label_ending_at_first_core_timestamp_is_kept(self):
        stamp = "2017-07-07 12:02:59.999999"
        self.assertEqual(self.context(stamp, 120000001), [(0, True)])
        self.assertEqual(self.context(stamp, 120000000), [])

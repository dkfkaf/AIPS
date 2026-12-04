import unittest

from tools.ddos_destination_counts import (
    DestinationCountError,
    Packet,
    Point,
    decode_destination_row,
    destination_counts,
)

TARGET = "192.0.2.1"
OTHER = "192.0.2.2"


class DestinationPacketTest(unittest.TestCase):
    def test_count_ipv4_without_transport(self):
        row = ["100.000010000", "eth:ethertype:ip:data", TARGET]

        self.assertEqual(decode_destination_row(row), Packet(100_000_010, TARGET))

    def test_read_outer_ipv4_destination(self):
        row = ["100.123456", "eth:ethertype:ip:icmp:ip:udp", TARGET]

        self.assertEqual(decode_destination_row(row), Packet(100_123_456, TARGET))

    def test_tunneled_ipv4_keeps_outer_ipv6_unsupported(self):
        row = ["100.123456", "eth:ethertype:ipv6:ip:udp", TARGET]

        self.assertEqual(decode_destination_row(row), Packet(100_123_456, None, "unsupported_ipv6"))

    def test_unsupported_rows_keep_timestamps(self):
        cases = (
            ("eth:ethertype:arp", "", "unsupported_non_ip"),
            ("eth:ethertype:ip", "", "missing_ipv4_destination"),
            ("eth:ethertype:ip", "256.0.0.1", "invalid_ipv4_destination"),
        )
        for protocol, destination, rejection in cases:
            with self.subTest(rejection=rejection):
                row = ["100.123456000", protocol, destination]
                self.assertEqual(decode_destination_row(row), Packet(100_123_456, None, rejection))

    def test_rejects_time_that_would_require_rounding(self):
        row = ["100.123456001", "eth:ethertype:ip:tcp", TARGET]

        with self.assertRaises(DestinationCountError):
            decode_destination_row(row)


class DestinationCountsTest(unittest.TestCase):
    def test_rolls_each_destination_with_open_left_edges_and_pre_roll(self):
        packets = [
            Packet(1_000_000, TARGET),
            Packet(1_000_001, TARGET),
            Packet(5_000_000, TARGET),
            Packet(5_000_001, TARGET),
            Packet(6_000_000, OTHER),
            Packet(6_000_000, TARGET),
            Packet(6_000_000, TARGET),
            Packet(6_000_001, TARGET),
            Packet(6_000_002, TARGET),
        ]

        points = list(destination_counts(packets, earliest_us=6_000_000, latest_us=6_000_001))

        self.assertEqual(points, [
            Point(6_000_000, OTHER, 1, 1),
            Point(6_000_000, TARGET, 2, 4),
            Point(6_000_000, TARGET, 3, 5),
            Point(6_000_001, TARGET, 3, 5),
        ])

    def test_target_filter_limits_pending_packets_and_destinations(self):
        packets = [Packet(1, OTHER), Packet(2, TARGET), Packet(3, OTHER)]

        points = list(destination_counts(
            packets, earliest_us=1, latest_us=3, targets={TARGET},
            max_pending_packets=1, max_targets=1,
        ))

        self.assertEqual(points, [Point(2, TARGET, 1, 1)])

    def test_backwards_time_in_excluded_packet_invalidates_capture(self):
        packets = [Packet(10, TARGET), Packet(11, OTHER), Packet(9, None, "unsupported_ipv6")]

        with self.assertRaisesRegex(DestinationCountError, "backward"):
            list(destination_counts(packets, earliest_us=1, latest_us=10, targets={TARGET}))

    def test_fails_if_pending_packet_capacity_would_drop_input(self):
        packets = [Packet(2, TARGET), Packet(3, TARGET)]

        with self.assertRaisesRegex(DestinationCountError, "packet limit"):
            list(destination_counts(packets, earliest_us=1, latest_us=3, max_pending_packets=1))

    def test_fails_if_destination_capacity_would_drop_input(self):
        packets = [Packet(2, TARGET), Packet(3, OTHER)]

        with self.assertRaisesRegex(DestinationCountError, "destination limit"):
            list(destination_counts(packets, earliest_us=1, latest_us=3, max_targets=1))

    def test_expired_packets_release_capacity(self):
        packets = [Packet(1_000_000, TARGET), Packet(6_000_000, OTHER)]

        points = list(destination_counts(
            packets, earliest_us=1_000_000, latest_us=6_000_000,
            max_pending_packets=1, max_targets=1,
        ))

        self.assertEqual(points, [Point(1_000_000, TARGET, 1, 1), Point(6_000_000, OTHER, 1, 1)])


if __name__ == "__main__":
    unittest.main()

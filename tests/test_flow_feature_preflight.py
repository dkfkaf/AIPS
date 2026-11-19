"""Hand-calculated oracles for candidate arithmetic, without PCAP/label claims."""
import dataclasses
import math
import unittest

from tools.flow_feature_preflight import (
    FEATURE_NAMES,
    SCHEMA_VERSION,
    PacketMetadata,
    extract_features,
)


def packet(time_us=0, length=100, reverse=False, protocol=6, flags=2):
    source, destination = ("198.51.100.20", 50000), ("192.0.2.1", 443)
    if reverse:
        source, destination = destination, source
    return PacketMetadata(time_us, source[0], source[1], destination[0], destination[1],
                          protocol, length, flags if protocol == 6 else None)


def conversation():
    return [packet(), packet(1000000, 60, True, flags=18), packet(2000000, 140, flags=16)]


class FeaturePreflightTests(unittest.TestCase):
    def assert_vector(self, actual, expected):
        self.assertEqual(len(actual.values), 16)
        for index, (value, wanted) in enumerate(zip(actual.values, expected)):
            with self.subTest(feature=FEATURE_NAMES[index]):
                if type(wanted) is int:
                    self.assertIs(type(value), int)
                    self.assertEqual(value, wanted)
                else:
                    self.assertTrue(math.isclose(value, wanted, rel_tol=1e-12, abs_tol=1e-9),
                                    (value, wanted))

    def test_basic_conversation_all_sixteen_hand_calculated_values(self):
        self.assert_vector(extract_features(conversation()), (
            2000.0, 2, 1, 240, 60, 120.0, 60.0, 2000.0, 0.0,
            2, 2, 0, 0, 0, 1.5, 150.0,
        ))

    def test_feature_order_version_and_no_identifiers_or_labels(self):
        expected = (
            "duration_ms", "fwd_packets", "bwd_packets", "fwd_bytes", "bwd_bytes",
            "fwd_pkt_len_mean", "bwd_pkt_len_mean", "fwd_iat_mean_ms", "bwd_iat_mean_ms",
            "syn_count", "ack_count", "fin_count", "rst_count", "psh_count",
            "packets_per_second", "bytes_per_second",
        )
        result = extract_features(conversation())
        self.assertEqual(FEATURE_NAMES, expected)
        self.assertEqual(tuple(result.as_dict()), expected)
        self.assertEqual(result.schema_version, "flow-v1-unit-preflight-1")
        self.assertEqual(SCHEMA_VERSION, result.schema_version)
        self.assertTrue(all(math.isfinite(value) and value >= 0 for value in result.values))

    def test_first_observation_defines_direction_even_when_address_sorts_last(self):
        result = extract_features([packet()]).as_dict()
        self.assertEqual(result["fwd_packets"], 1)
        self.assertEqual(result["bwd_packets"], 0)

    def test_first_response_can_become_forward_without_assuming_client(self):
        items = conversation()
        self.assert_vector(extract_features([items[1], items[0], items[2]]), (
            2000.0, 1, 2, 60, 240, 60.0, 120.0, 0.0, 2000.0,
            2, 2, 0, 0, 0, 1.5, 150.0,
        ))

    def test_udp_has_zero_tcp_flags_and_ip_length_bytes(self):
        self.assert_vector(extract_features([
            packet(length=28, protocol=17), packet(1000000, 48, True, protocol=17),
        ]), (1000.0, 1, 1, 28, 48, 28.0, 48.0, 0.0, 0.0, 0, 0, 0, 0, 0, 2.0, 76.0))

    def test_single_packet_empty_reverse_and_zero_duration_are_finite(self):
        self.assert_vector(extract_features([packet()]), (
            0.0, 1, 0, 100, 0, 100.0, 0.0, 0.0, 0.0,
            1, 0, 0, 0, 0, 1000000.0, 100000000.0,
        ))

    def test_simultaneous_packets_use_fixed_one_microsecond_rate_denominator(self):
        result = extract_features([packet(), packet(length=60, reverse=True)]).as_dict()
        self.assertEqual(result["duration_ms"], 0.0)
        self.assertEqual(result["packets_per_second"], 2000000.0)
        self.assertEqual(result["bytes_per_second"], 160000000.0)

    def test_microsecond_time_is_converted_to_ms_and_seconds_correctly(self):
        result = extract_features([packet(), packet(1, 140)]).as_dict()
        self.assertEqual(result["duration_ms"], 0.001)
        self.assertEqual(result["fwd_iat_mean_ms"], 0.001)
        self.assertEqual(result["packets_per_second"], 2000000.0)
        self.assertEqual(result["bytes_per_second"], 240000000.0)

    def test_out_of_order_time_uses_zero_gap_and_does_not_rewind_last_time(self):
        self.assert_vector(extract_features([packet(3000000), packet(1000000), packet(4000000)]), (
            3000.0, 3, 0, 300, 0, 100.0, 0.0, 500.0, 0.0,
            3, 0, 0, 0, 0, 1.0, 100.0,
        ))

    def test_repeated_observed_packet_is_counted_again(self):
        item = packet()
        result = extract_features([item, item]).as_dict()
        self.assertEqual(result["fwd_packets"], 2)
        self.assertEqual(result["fwd_bytes"], 200)
        self.assertEqual(result["syn_count"], 2)

    def test_multiple_tcp_flag_bits_are_counted_independently(self):
        result = extract_features([packet(flags=31)]).as_dict()
        for name in ("syn_count", "ack_count", "fin_count", "rst_count", "psh_count"):
            self.assertEqual(result[name], 1)

    def test_fin_rst_do_not_immediately_split_same_tuple_within_idle_window(self):
        result = extract_features([packet(flags=1), packet(1, flags=4), packet(2, flags=16)]).as_dict()
        self.assertEqual(result["fwd_packets"], 3)
        self.assertEqual(result["fin_count"], 1)
        self.assertEqual(result["rst_count"], 1)

    def test_snapshot_is_owned_and_cannot_gain_future_packets(self):
        prefix = conversation()[:2]
        before = extract_features(prefix)
        prefix.append(conversation()[2])
        after = extract_features(prefix)
        self.assertEqual(before.as_dict()["fwd_bytes"], 100)
        self.assertEqual(before.as_dict()["duration_ms"], 1000.0)
        self.assertEqual(after.as_dict()["fwd_bytes"], 240)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            before.values = after.values

    def test_mixed_tuple_or_protocol_is_rejected_instead_of_combined(self):
        for changes in ({"source_port": 50001}, {"destination_port": 444},
                        {"destination_ip": "192.0.2.2"}, {"protocol": 17, "tcp_flags": None}):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "mixed_flow"):
                extract_features([packet(), dataclasses.replace(packet(1), **changes)])

    def test_idle_expiry_at_exact_boundary_is_rejected(self):
        for instant in (120000000, 120000001):
            with self.subTest(instant=instant), self.assertRaisesRegex(ValueError, "idle_boundary"):
                extract_features([packet(), packet(instant)])
        self.assertAlmostEqual(extract_features([packet(), packet(119999999)]).as_dict()["duration_ms"],
                               119999.999)

    def test_idle_uses_activity_not_absolute_age(self):
        result = extract_features([packet(), packet(119000000), packet(238000000)]).as_dict()
        self.assertEqual(result["fwd_packets"], 3)
        self.assertEqual(result["duration_ms"], 238000.0)

    def test_empty_input_is_rejected_not_zero_vector(self):
        with self.assertRaisesRegex(ValueError, "empty_flow"):
            extract_features([])

    def test_invalid_metadata_is_rejected(self):
        changes = (
            {"captured_at_us": -1}, {"captured_at_us": 1.5}, {"captured_at_us": True},
            {"captured_at_us": 1 << 63}, {"source_port": -1}, {"destination_port": 65536},
            {"source_port": True}, {"source_ip": "not-an-ip"}, {"source_ip": "2001:db8::1"},
            {"protocol": 1}, {"protocol": 6.0}, {"ip_total_length": 39},
            {"ip_total_length": 65536}, {"ip_total_length": math.nan},
            {"tcp_flags": None}, {"tcp_flags": 256}, {"tcp_flags": True},
            {"protocol": 17, "tcp_flags": 0},
            {"protocol": 17, "tcp_flags": None, "ip_total_length": 27},
        )
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ValueError):
                extract_features([dataclasses.replace(packet(), **change)])
        with self.assertRaises(ValueError):
            extract_features([{"Label": "BENIGN"}])

    def test_packet_and_snapshot_are_immutable_and_mapping_is_independent(self):
        item = packet()
        with self.assertRaises(dataclasses.FrozenInstanceError):
            item.ip_total_length = 999
        result = extract_features([item])
        mapping = result.as_dict()
        mapping["fwd_bytes"] = 999
        self.assertEqual(result.as_dict()["fwd_bytes"], 100)

    def test_generator_and_list_inputs_produce_same_values(self):
        self.assertEqual(extract_features(iter(conversation())), extract_features(conversation()))


if __name__ == "__main__":
    unittest.main()

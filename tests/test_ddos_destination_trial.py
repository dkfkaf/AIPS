"""Check event scoring and causal snapshots for the offline destination trial."""
from ipaddress import IPv4Address
import json
from pathlib import Path
import tempfile
import unittest

from tools.b0_pcap_join import key_and_side
from tools.b1_extract_features import Packet
from tools.ddos_destination_experiment import read_manifest
from tools.ddos_destination_trial import (
    calibrate_limits, cooldown_alerts, emitted_features, summarize_alerts,
)


class DestinationTrialTest(unittest.TestCase):
    def test_capture_or_group_cannot_appear_in_both_roles(self):
        calibration = {
            "id": "day-one", "group": "capture-one", "role": "calibration",
            "pcap": "first.pcap", "sha256": "1" * 64, "target_ipv4": "192.0.2.1",
            "normal_us": [[100, 200]], "attacks_us": {"attack-one": [250, 350]},
            "attack_type": "tcp-reflection",
        }
        trial = {
            **calibration, "id": "day-two", "group": "capture-two", "role": "test",
            "pcap": "second.pcap", "sha256": "2" * 64, "attacks_us": {"attack-two": [450, 550]},
        }
        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / "manifest.json"
            manifest.write_text(json.dumps({"recordings": [calibration, trial]}), encoding="utf-8")
            self.assertEqual(len(read_manifest(manifest)[1]), 2)
            for duplicate in ({"group": calibration["group"]}, {"sha256": calibration["sha256"]}):
                with self.subTest(duplicate=duplicate):
                    manifest.write_text(json.dumps({"recordings": [calibration, {**trial, **duplicate}]}),
                                        encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "assigned across roles"):
                        read_manifest(manifest)

    def test_thresholds_use_only_labeled_normal_time(self):
        self.assertEqual(
            calibrate_limits([(10, 3, 7), (15, 2, 9), (20, 300, 500)], [(10, 20)]),
            (4, 10),
        )
        with self.assertRaises(ValueError):
            calibrate_limits([(20, 300, 500)], [(10, 20)])

    def test_all_methods_share_episode_boundaries_and_event_timing(self):
        alerts = list(cooldown_alerts([0, 1, 30, 45, 60, 60, 99], 30))
        self.assertEqual(alerts, [0, 30, 60, 99])
        summary = summarize_alerts(alerts, [(0, 30), (90, 100)], {"a": (40, 70), "b": (75, 85)})
        self.assertEqual(summary["false_alerts"], 2)
        self.assertEqual(summary["detected_attacks"], 1)
        self.assertEqual(summary["first_alert_delay_us"], {"a": 20, "b": None})
        self.assertEqual(summary["normal_duration_us"], 40)

    def test_flow_uses_actual_expiry_emission_and_excludes_eof_snapshots(self):
        target = int(IPv4Address("192.0.2.1"))
        sender = int(IPv4Address("192.0.2.2"))
        key, side = key_and_side(17, (sender, 10000), (target, 20000))
        other, other_side = key_and_side(17, (sender, 10001), (target, 20000))
        packets = [
            Packet(1_000_000, key, side, 64),
            Packet(121_000_001, other, other_side, 64),
            Packet(123_000_020, other, other_side, 64),
        ]
        rows = list(emitted_features(packets, target))
        self.assertEqual([time for time, _ in rows], [121_000_001, 123_000_020])
        self.assertEqual([values[1] for _, values in rows], [1, 2])

    def test_outbound_flow_is_not_attributed_to_inbound_server(self):
        target = int(IPv4Address("192.0.2.1"))
        peer = int(IPv4Address("192.0.2.2"))
        key, side = key_and_side(17, (target, 10000), (peer, 20000))
        packets = [Packet(100, key, side, 64), Packet(2_000_100, key, 1 - side, 64)]
        self.assertEqual(list(emitted_features(packets, target)), [])

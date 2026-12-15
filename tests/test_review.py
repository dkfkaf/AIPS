import io
import json
from pathlib import Path
import tempfile
import unittest

from review.cases import Archive, group, IDLE
from review.demo import demo_run
from review.events import read_run
from tools.d_report import measure


def row(eid, kind="alert", **extra):
    return dict({"schema_version": 1, "mode": "pcap", "event_id": eid, "event_type": kind,
                 "flow_id": 1, "sid": 22, "message": "test", "packet_number": 3,
                 "action": "alert", "direction": "fwd", "timestamp_us": 0}, **extra)


def stream(*rows):
    return io.BytesIO(b"".join(json.dumps(r).encode() + b"\n" for r in rows))


def grouped(*rows):
    return group(read_run(stream(*rows))["alerts"])


class ReviewTest(unittest.TestCase):
    def test_review_diagnostics_and_source_ids(self):
        err = row(1, "engine_error", reason="capacity_exceeded", log_profile="review-v1", source_event_id=4)
        self.assertEqual(read_run(stream(err))["problems"]["engine_errors"], 1)
        stats = row(2, "stats", capture_complete=True, log_profile="review-v1", source_event_id=7,
                    log_events_filtered=5, log_events_written=2, alert_events_written=0, flows_rejected=3)
        self.assertFalse(read_run(stream(err, stats))["problems"])
        self.assertIn("incomplete", read_run(stream(err, stats | {"log_events_filtered": 4}))["problems"])
        with self.assertRaises(ValueError):
            read_run(stream(err, stats | {"source_event_id": 4}))
        with self.assertRaises(ValueError):
            read_run(stream(err, row(2)))

    def test_only_detections_keep_all_rules_on_one_packet(self):
        run = read_run(stream(row(1, "ai_alert"), row(2, "verdict", action="pass"),
                              row(3), row(4, sid=43, action="drop"), row(5, "verdict", action="drop")))
        self.assertEqual([a["event"]["sid"] for a in run["alerts"]], [22, 43])
        self.assertEqual([a["outcome"] for a in run["alerts"]], ["simulated"] * 2)

    def test_confirmed_inline_requires_matching_receipt(self):
        flags = dict(mode="inline", action="drop", verdict_attempted=True, verdict_sent=True,
                     enforced=True, fallback=False)
        for update in ({}, {"packet_number": 42}, {"flow_id": 9}, {"verdict_sent": False},
                       {"enforced": False}, {"fallback": True}):
            with self.subTest(update=update):
                run = read_run(stream(row(1, mode="inline", action="drop"),
                                      row(2, "verdict", **(flags | update))))
                self.assertEqual(run["alerts"][0]["outcome"], "unknown" if update else "blocked")

    def test_truncation_gap_duplicate_and_conflicts(self):
        source = stream(row(1), row(1), row(3)).getvalue() + b'{"event_id":4'
        run = read_run(io.BytesIO(source))
        self.assertEqual(len(run["alerts"]), 2)
        for key in ("duplicate", "missing_ids", "missing_stats", "truncated"):
            self.assertEqual(run["problems"][key], 1)
        with self.assertRaises(ValueError):
            read_run(stream(row(1), row(1, sid=88)))
        with self.assertRaises(ValueError):
            read_run(stream(row(1), row(2, mode="inline")))

    def test_same_key_gap_span_and_reversed_clock(self):
        self.assertEqual(len(grouped(row(1), row(2, timestamp_us=IDLE))), 1)
        self.assertEqual(len(grouped(row(1), row(2, timestamp_us=IDLE + 1))), 2)
        self.assertEqual(len(grouped(row(1, timestamp_us=5), row(2))), 2)
        cases = grouped(*(row(n + 1, timestamp_us=IDLE * n) for n in range(8)))
        self.assertEqual([len(c["indices"]) for c in cases], [7, 1])

    def test_cannot_merge_incomplete_or_different_decisions(self):
        run = read_run(stream(row(1), row(2, "verdict", action="drop"),
                              row(3, packet_number=4), row(4, "verdict", packet_number=4, action="allow")))
        self.assertEqual(len(group(run["alerts"])), 2)
        with self.assertRaises(ValueError):
            read_run(stream(row(1, timestamp_us=float("nan"))))

    def test_splitting_preserves_the_next_review(self):
        events = [row(i + 1, timestamp_us=i * IDLE) for i in range(9)]
        with tempfile.TemporaryDirectory() as directory:
            store = Archive(directory)
            key = store.register(read_run(stream(*events)), "span")
            store.update(key, "8", 0, {"status": "closed", "note": "keep"})
            store.update(key, "1", 1, {"split": 4})
            cases = store.summary(key)["cases"]
            self.assertEqual([c["count"] for c in cases], [3, 4, 2])
            self.assertEqual(cases[-1]["review"]["note"], "keep")

    def test_different_or_unknown_context_stays_separate(self):
        for patch in ({"flow_id": 2}, {"direction": "bwd"}, {"sid": 99}, {"action": "drop"},
                      {"flow_id": None}, {"direction": None}, {"timestamp_us": None}):
            with self.subTest(patch=patch):
                self.assertEqual(len(grouped(row(1), row(2, **patch))), 2)
        self.assertEqual(len(grouped(row(1, flow_id=None), row(2, flow_id=None))), 2)

    def test_reimport_restart_split_and_stale_edit(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Archive(directory)
            run = demo_run()
            key = store.register(run, "one")
            original = (Path(directory) / key / "evidence.json").read_bytes()
            store.update(key, "1", 0, {"split": 3})
            store.update(key, "1", 1, {"status": "closed", "note": "완료"})
            store = Archive(directory)
            self.assertEqual(store.register(run, "another"), key)
            self.assertEqual(len(store.list_runs()), 1)
            cases = store.summary(key)["cases"]
            self.assertEqual((len(cases), sum(c["count"] for c in cases)), (13, 65))
            self.assertEqual(cases[0]["review"]["note"], "완료")
            self.assertEqual((Path(directory) / key / "evidence.json").read_bytes(), original)
            with self.assertRaises(ValueError):
                store.update(key, "1", 0, {"status": "new", "note": ""})
            with self.assertRaises(ValueError):
                store.summary("../other")

    def test_reference_workload_and_independent_truth(self):
        # 20 recent ordinary cases, one earlier high-priority case and one unknown.
        events = [row(1, sid=9101)]
        events.extend(row(i, sid=9107, timestamp_us=i, flow_id=i) for i in range(2, 23))
        run = read_run(stream(*events))
        result = measure({"run": run, "labels": {1: "incident", 2: "BENIGN", 88: "incident"},
                          "pcap_sha256": "fixture"})
        self.assertEqual([result[k] for k in ("tp", "fp", "fn", "tn", "unknown_label_alerts")],
                         [1, 1, 1, 0, 20])
        self.assertEqual(result["latest_attack_flows_at_20"], 0)
        self.assertEqual(result["priority_attack_flows_at_20"], 1)

    def test_demo_partition_matches_known_cases(self):
        demo = demo_run()
        self.assertFalse(demo["problems"])
        groups = group(demo["alerts"])
        self.assertEqual([len(case["indices"]) for case in groups],
                         [3, 7, 1, 5, 6, 2, 13, 5, 8, 4, 2, 9])
        self.assertEqual([c["event"]["flow_id"] for c in groups], list(range(1, 13)))

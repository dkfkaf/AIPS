"""Exercise B2 partition preparation with small B1-shaped datasets."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from tools.b2_prepare_splits import prepare_splits
from tools.flow_feature_preflight import FEATURE_NAMES


DAYS = (
    ("train", "Wednesday", "05", "DoS GoldenEye"),
    ("validation", "Thursday", "06", "Web Attack - XSS"),
    ("test", "Friday", "07", "DDoS"),
)


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


class PrepareSplitsTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.manifest_path = self.root / "manifest.json"
        self.output = self.root / "splits"
        self.manifest = {}
        self.rows = {}
        self.reports = {}
        for index, (name, day, day_of_month, attack) in enumerate(DAYS, 1):
            capture_id = "CICIDS2017-" + day
            capture_hash = f"{index:064x}"
            time_prefix = f"2017-07-{day_of_month} 12:"
            core_utc = [time_prefix + when for when in ("02:00.000000", "03:00.000000")]
            captured_utc = [time_prefix + when for when in ("00:00.000000", "07:00.000000")]
            core_us = [1499256120000000 + (index - 1) * 86400000000,
                       1499256180000000 + (index - 1) * 86400000000]
            identity = json.dumps([capture_id, capture_hash, core_us], separators=(",", ":"))
            sample_id = hashlib.sha256(identity.encode()).hexdigest()
            self.manifest[name] = {
                "capture_id": capture_id,
                "original_capture_md5": f"{index:032x}",
                "attack_executions": {attack: f"execution-{day}"},
                "samples": [{"features": name + ".jsonl", "report": name + ".json"}],
            }
            values = (2, 4, 6) if name == "train" else (23, 29, 27)
            # Two snapshots in one flow and one from a differently labeled flow.
            self.rows[name] = [
                {"capture_id": capture_id, "sample_id": sample_id, "schema_version": "Flow-v1",
                 "flow_id": flow, "snapshot_id": snapshot, "label": label,
                 "trigger": "time" if not final else "final", "final": final,
                 "observed_at_us": core_us[0] + snapshot, "emitted_at_us": core_us[0] + snapshot,
                 "features": [value] + [2] * 15}
                for (flow, snapshot, label, final), value in zip((
                    (1, 1, "BENIGN", False), (1, 2, "BENIGN", True), (2, 1, attack, True)
                ), values, strict=True)
            ]
            self.reports[name] = {
                "capture_id": capture_id, "sample_id": sample_id,
                "schema_version": "Flow-v1", "feature_names": list(FEATURE_NAMES),
                "capture_sha256": capture_hash, "labels_sha256": f"{index + 3:064x}",
                "captured_utc": captured_utc, "core_utc": core_utc,
                "row_outcomes": {"attempted": 1, "capture_eof": 1},
                "exclusions_before_supported_denominator": {"unsupported_label_protocol": 1},
            }

    def write_inputs(self):
        write_json(self.manifest_path, self.manifest)
        for name, rows in self.rows.items():
            data = "".join(json.dumps(row) + "\n" for row in rows).encode()
            (self.root / (name + ".jsonl")).write_bytes(data)
            report = self.reports[name]
            report["output_sha256"] = hashlib.sha256(data).hexdigest()
            report["snapshot_count"] = len(rows)
            report["final_snapshots"] = sum(row["final"] for row in rows)
            report["matched_label_rows"] = report["final_snapshots"]
            report["matched_by_label"] = dict(Counter(row["label"] for row in rows if row["final"]))
            report["row_outcomes"]["matched"] = report["matched_label_rows"]
            report["supported_label_rows"] = sum(report["row_outcomes"].values())
            report["all_label_rows"] = report["supported_label_rows"] + 1
            write_json(self.root / (name + ".json"), report)

    def assert_rejected(self, pattern):
        self.write_inputs()
        with self.assertRaisesRegex(ValueError, pattern):
            prepare_splits(self.manifest_path, self.output)
        self.assertFalse(self.output.exists())

    def test_fits_population_scaler_on_training_snapshots_only(self):
        self.write_inputs()
        prepare_splits(self.manifest_path, self.output)
        scaler = read_json(self.output / "scaler.json")
        self.assertEqual(scaler["feature_names"], list(FEATURE_NAMES))
        self.assertEqual(scaler["fitted_snapshot_count"], 3)
        self.assertEqual(scaler["mean"], [4] + [2] * 15)
        self.assertAlmostEqual(scaler["variance"][0], 8 / 3)
        self.assertEqual(scaler["scale"][1:], [1] * 15)
        for name, *_ in DAYS:
            with (self.output / (name + ".jsonl")).open(encoding="utf-8") as stream:
                output_rows = [json.loads(line) for line in stream]
            self.assertEqual([row["target"] for row in output_rows], [0, 0, 1])
            self.assertEqual([row["snapshot_id"] for row in output_rows], [1, 2, 1])
            self.assertEqual([row["label"] for row in output_rows],
                             [row["label"] for row in self.rows[name]])
            for raw, scaled in zip(self.rows[name], output_rows, strict=True):
                self.assertAlmostEqual(scaled["features"][0], (raw["features"][0] - 4) / (8 / 3) ** 0.5)
                self.assertEqual(scaled["features"][1:], [0] * 15)

        report = read_json(self.output / "report.json")
        self.assertEqual(report["partitions"]["train"]["flows_by_class"], {"normal": 1, "attack": 1})
        self.assertEqual(report["partitions"]["train"]["snapshots_by_class"], {"normal": 2, "attack": 1})
        for name, *_ in DAYS:
            data = (self.output / (name + ".jsonl")).read_bytes()
            self.assertEqual(report["partitions"][name]["output_sha256"], hashlib.sha256(data).hexdigest())

    def test_rejects_shared_original_capture_or_execution(self):
        self.manifest["test"]["original_capture_md5"] = self.manifest["train"]["original_capture_md5"]
        self.assert_rejected("group_leakage")
        self.manifest["test"]["original_capture_md5"] = f"{3:032x}"
        self.manifest["validation"]["attack_executions"]["Web Attack - XSS"] = "execution-Friday"
        self.assert_rejected("group_leakage")

    def test_rejects_wrong_role_for_capture(self):
        self.manifest["train"], self.manifest["validation"] = self.manifest["validation"], self.manifest["train"]
        self.assert_rejected("capture_id")

    def test_rejects_missing_or_extra_attack_execution_group(self):
        self.manifest["test"]["attack_executions"] = {}
        self.assert_rejected("attack_execution")
        self.manifest["test"]["attack_executions"] = {"DDoS": "execution-Friday", "Botnet": "unused"}
        self.assert_rejected("attack_execution")

    def test_rejects_missing_class_in_any_partition(self):
        for name, *_ in DAYS:
            with self.subTest(partition=name):
                original = self.rows[name]
                self.rows[name] = original[:-1]
                self.assert_rejected(r"must contain.*classes")
                self.rows[name] = original

    def test_rejects_nonfinite_out_of_range_and_wrong_type_values(self):
        vector = self.rows["test"][0]["features"]
        for value in (float("nan"), float("inf"), -1, True, "1", None, 1e300):
            with self.subTest(value=value):
                vector[1] = value
                self.assert_rejected("invalid_feature")
        vector[1] = 1
        vector.pop()
        self.assert_rejected("invalid_feature")

    def test_rejects_wrong_feature_order_and_tampered_source_digest(self):
        self.reports["validation"]["feature_names"][0:2] = FEATURE_NAMES[1::-1]
        self.assert_rejected("feature_names")
        self.reports["validation"]["feature_names"] = list(FEATURE_NAMES)
        self.write_inputs()
        feature_path = self.root / "validation.jsonl"
        feature_path.write_bytes(feature_path.read_bytes().replace(b'"features": [23,', b'"features": [22,'))
        with self.assertRaisesRegex(ValueError, "output_sha256"):
            prepare_splits(self.manifest_path, self.output)
        self.assertFalse(self.output.exists())

    def test_rejects_duplicate_snapshot_and_inconsistent_capture_id(self):
        row = self.rows["train"][1]
        row["snapshot_id"] = 1
        self.assert_rejected("snapshot_id")
        row["snapshot_id"] = 2
        row["capture_id"] = "CICIDS2017-Friday"
        self.assert_rejected("capture_id")

    def test_rejects_b1_flow_count_and_missing_terminal_flag(self):
        self.write_inputs()
        path = self.root / "train.json"
        receipt = read_json(path)
        receipt["matched_by_label"]["BENIGN"] = 5
        write_json(path, receipt)
        with self.assertRaisesRegex(ValueError, "matched_by_label"):
            prepare_splits(self.manifest_path, self.output)
        self.assertFalse(self.output.exists())
        self.rows["validation"][1]["final"] = False
        self.rows["validation"][1]["trigger"] = "packets"
        self.assert_rejected("final snapshot")

    def test_existing_output_directory_is_preserved(self):
        self.write_inputs()
        self.output.mkdir()
        marker = self.output / "keep.txt"
        marker.write_text("previous", encoding="utf-8")
        with self.assertRaises(FileExistsError):
            prepare_splits(self.manifest_path, self.output)
        self.assertEqual(list(self.output.iterdir()), [marker])
        self.assertEqual(marker.read_text(encoding="utf-8"), "previous")


if __name__ == "__main__":
    unittest.main()

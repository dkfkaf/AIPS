"""Verify B3 consumes only the agreed B2 training and validation inputs."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from tools.b2_prepare_splits import CAPTURES, FEATURE_NAMES, SCALER_VERSION
from tools.b3_train_candidates import load_inputs, write_validation_scores


def digest(data):
    return hashlib.sha256(data).hexdigest()


class TrainingInputsTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name)
        self.rows = {}
        self.report = {
            "schema_version": "Flow-v1",
            "feature_names": list(FEATURE_NAMES),
            "partition_group_overlap": 0,
            "partitions": {},
        }
        self.scaler = {
            "schema_version": "Flow-v1",
            "feature_names": list(FEATURE_NAMES),
            "scaler_version": SCALER_VERSION,
            "fitted_partition": "train",
            "fitted_capture_id": CAPTURES["train"][0],
            "fitted_snapshot_count": 3,
            "mean": [0.0] * 16,
            "variance": [1.0] * 16,
            "scale": [1.0] * 16,
            "zero_variance_features": [],
        }
        for role, attack in (("train", "DoS GoldenEye"), ("validation", "Web Attack - Brute Force")):
            capture = CAPTURES[role][0]
            sample = digest(role.encode())
            self.rows[role] = [
                {"schema_version": "Flow-v1", "capture_id": capture, "sample_id": sample,
                 "flow_id": flow, "snapshot_id": snapshot, "target": target,
                 "features": [float(target) - 1] * 16, "final": final,
                 "label": attack if target else "BENIGN",
                 "attack_execution": role + "-attack" if target else None,
                 "observed_at_us": 42, "emitted_at_us": 42,
                 "trigger": "final" if final else "packets"}
                for flow, snapshot, target, final in ((1, 1, 0, False), (1, 2, 0, True), (2, 1, 1, True))
            ]
            self.report["partitions"][role] = {
                "output_file": role + ".jsonl", "capture_id": capture,
                "sources": [{"sample_id": sample}],
                "snapshots_by_label": {"BENIGN": 2, attack: 1},
                "flows_by_label": {"BENIGN": 1, attack: 1},
            }

    def write_inputs(self):
        for role, rows in self.rows.items():
            raw = ("\n".join(json.dumps(row) for row in rows) + "\n").encode()
            (self.path / (role + ".jsonl")).write_bytes(raw)
            self.report["partitions"][role]["output_sha256"] = digest(raw)
        scaler = json.dumps(self.scaler).encode()
        (self.path / "scaler.json").write_bytes(scaler)
        self.report["scaler_sha256"] = digest(scaler)
        (self.path / "report.json").write_text(json.dumps(self.report), encoding="utf-8")

    def test_loads_without_friday_and_groups_snapshots_by_flow(self):
        self.write_inputs()
        inputs = load_inputs(self.path)
        self.assertEqual(inputs.train.targets, [0, 0, 1])
        self.assertEqual(inputs.validation.flow_indices, [0, 0, 1])
        self.assertEqual(inputs.train.features[0], [-1.0] * 16)
        self.assertFalse((self.path / "test.jsonl").exists())

    def test_detects_modified_input_hash(self):
        self.write_inputs()
        path = self.path / "train.jsonl"
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            load_inputs(self.path)

    def test_rejects_invalid_feature_or_wrong_label(self):
        first = self.rows["train"][0]
        for value in (float("nan"), float("inf"), True):
            with self.subTest(value=value):
                first["features"][0] = value
                self.write_inputs()
                with self.assertRaisesRegex(ValueError, "features"):
                    load_inputs(self.path)
        first["features"][0] = 0.0
        first["target"] = 1
        self.write_inputs()
        with self.assertRaisesRegex(ValueError, "target"):
            load_inputs(self.path)

    def test_rejects_repurposed_test_path_and_scaler_fit(self):
        self.report["partitions"]["train"]["output_file"] = "test.jsonl"
        self.write_inputs()
        with self.assertRaisesRegex(ValueError, "train"):
            load_inputs(self.path)
        self.report["partitions"]["train"]["output_file"] = "train.jsonl"
        self.scaler["fitted_partition"] = "validation"
        self.write_inputs()
        with self.assertRaisesRegex(ValueError, "scaler"):
            load_inputs(self.path)

    def test_writes_scores_with_identity_and_no_feature_values(self):
        self.write_inputs()
        validation = load_inputs(self.path).validation
        destination = self.path / "scores.jsonl"
        write_validation_scores(destination, validation, [0.1, 0.2, 0.8])
        rows = [json.loads(line) for line in destination.read_bytes().splitlines()]
        self.assertEqual([r["score"] for r in rows], [0.1, 0.2, 0.8])
        self.assertEqual([r["flow_id"] for r in rows], [1, 1, 2])
        self.assertTrue(all("features" not in row for row in rows))
        with self.assertRaisesRegex(ValueError, "scores"):
            write_validation_scores(self.path / "bad.jsonl", validation, [0.1, 0.2, 2.0])

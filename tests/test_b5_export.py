"""Exercise B5 bundle export with small, hash-linked validation artifacts."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools.b3_train_candidates import (
    CAPTURES, FEATURE_NAMES, SCALER_VERSION, VERSION, _json_bytes, _sha256,
    load_inputs, write_validation_scores,
)
from tools.b4_metrics import evaluate, operating_point
from tools.b5_export import export_bundle


class BundleExportTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.splits = self.root / "splits"
        self.model_dir = self.root / "selected-model"
        self.output = self.root / "bundle"
        self.splits.mkdir()
        self.model_dir.mkdir()
        self.runtime = self.root / "runtime.py"
        self.runtime.write_bytes(b"# portable runtime fixture\n")
        self.selection = self.root / "selection.json"
        self.write_splits()
        self.write_artifacts()

    def write_splits(self):
        scaler = {
            "schema_version": VERSION, "scaler_version": SCALER_VERSION,
            "feature_names": list(FEATURE_NAMES), "fitted_partition": "train",
            "fitted_capture_id": CAPTURES["train"][0], "fitted_snapshot_count": 42,
            "mean": [0.0] * 16, "variance": [1.0] * 16, "scale": [1.0] * 16,
        }
        scaler_bytes = _json_bytes(scaler)
        (self.splits / "scaler.json").write_bytes(scaler_bytes)
        partitions = {}
        for role, attack in (("train", "DoS GoldenEye"), ("validation", "Web Attack - Brute Force")):
            capture = CAPTURES[role][0]
            rows = [{
                "schema_version": VERSION, "capture_id": capture, "sample_id": role,
                "flow_id": index, "snapshot_id": 1, "target": int(index > 40),
                "label": attack if index > 40 else "BENIGN", "features": [0.0] * 16,
                "final": True, "observed_at_us": 42, "emitted_at_us": 42, "trigger": "final",
                "attack_execution": "sample-attack" if index > 40 else None,
            } for index in range(1, 43)]
            payload = b"".join(map(_json_bytes, rows))
            output_file = role + ".jsonl"
            (self.splits / output_file).write_bytes(payload)
            partitions[role] = {
                "capture_id": capture, "output_file": output_file, "output_sha256": _sha256(payload),
                "sources": [{"sample_id": role}], "snapshots_by_label": {"BENIGN": 40, attack: 2},
                "flows_by_label": {"BENIGN": 40, attack: 2},
            }
        (self.splits / "report.json").write_bytes(_json_bytes({
            "schema_version": VERSION, "feature_names": list(FEATURE_NAMES),
            "scaler_sha256": _sha256(scaler_bytes), "partition_group_overlap": 0,
            "partitions": partitions,
        }))

    def write_artifacts(self):
        inputs = load_inputs(self.splits)
        model_path = self.model_dir / "lightgbm.txt"
        model_bytes = b"native LightGBM fixture"
        model_path.write_bytes(model_bytes)
        scores = [0.9] * 17 + [0.2] * 23 + [0.8, 0.79]
        score_path = self.model_dir / "lightgbm-validation.jsonl"
        score_hash = write_validation_scores(score_path, inputs.validation, scores)
        point = operating_point(inputs.validation.targets, scores, 31)
        self.record = {
            "stage": "lightgbm-selection", "schema_version": VERSION,
            "maximum_normal_false_positives": 31, "b2_report_sha256": inputs.b2_report_sha256,
            "source_report_sha256": "f" * 64, "validation_sha256": inputs.validation.sha256,
            "training_sha256": inputs.train.sha256, "scaler_sha256": _sha256(inputs.scaler),
            "schema_sha256": _sha256(inputs.schema), "environment": {"numpy": "2.5.5"},
            "model": {
                "package": "lightgbm", "package_version": "4.6.0", "reload_verified": True,
                "model_file": model_path.name, "model_sha256": _sha256(model_bytes),
                "model_bytes": len(model_bytes), "validation_scores_file": score_path.name,
                "validation_scores_sha256": score_hash, "config": {"objective": "binary", "max_depth": 3},
                "validation": evaluate(inputs.validation.targets, scores, point["threshold"]),
            },
        }
        self.write_selection()

    def write_selection(self):
        self.selection.write_bytes(_json_bytes(self.record))

    def export(self):
        with patch("tools.b5_export.RUNTIME_SOURCE", self.runtime):
            return export_bundle(self.model_dir, self.selection, self.splits, self.output)

    def test_exports_exact_native_model_and_tighter_integer_budget(self):
        manifest = self.export()
        self.assertEqual(manifest["format"], "AIPS-B5-v1")
        self.assertEqual(manifest["model_version"], "lightgbm-flow-v1-b5-1")
        self.assertEqual(manifest["threshold"], 0.79)
        self.assertEqual(manifest["validation"]["maximum_normal_false_positives"], 31)
        self.assertEqual(manifest["validation"]["operating_points"]["lightgbm"]["fp"], 17)
        self.assertEqual(manifest["dependencies"], {"numpy": "2.5.5", "lightgbm": "4.6.0"})
        self.assertEqual((self.output / "requirements.txt").read_bytes(),
                         b"numpy==2.5.5\nlightgbm==4.6.0\n")
        self.assertEqual(set(manifest["files"]), {
            "lightgbm.txt", "scaler.json", "flow_features.schema.json", "predict.py",
        })
        for filename, digest in manifest["files"].items():
            self.assertEqual(_sha256((self.output / filename).read_bytes()), digest)
        self.assertEqual((self.output / "lightgbm.txt").read_bytes(),
                         (self.model_dir / "lightgbm.txt").read_bytes())
        self.assertEqual((self.output / "predict.py").read_bytes(), self.runtime.read_bytes())
        self.assertEqual((self.output / "manifest.json").read_bytes(), _json_bytes(manifest))
        self.assertFalse((self.splits / "test.jsonl").exists())

    def test_refuses_to_overwrite_an_existing_directory(self):
        self.output.mkdir()
        with self.assertRaises(FileExistsError):
            self.export()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_rejects_changed_bundle_source_model(self):
        (self.model_dir / "lightgbm.txt").write_bytes(b"changed bytes")
        with self.assertRaisesRegex(ValueError, "model SHA-256"):
            self.export()
        self.assertFalse(self.output.exists())

    def test_rejects_changed_validation_scores(self):
        with (self.model_dir / "lightgbm-validation.jsonl").open("ab") as stream:
            stream.write(b" ")
        with self.assertRaisesRegex(ValueError, "validation.jsonl SHA-256"):
            self.export()
        self.assertFalse(self.output.exists())

    def test_rejects_mismatched_b2_provenance(self):
        self.record["b2_report_sha256"] = "0" * 64
        self.write_selection()
        with self.assertRaisesRegex(ValueError, "selection does not match the trusted B2 inputs"):
            self.export()
        self.assertFalse(self.output.exists())

    def test_rejects_a_changed_operating_point_under_tighter_budget(self):
        self.record["model"]["validation"]["threshold"] = 0.75
        self.write_selection()
        with self.assertRaisesRegex(ValueError, "evaluated LightGBM operating point"):
            self.export()
        self.assertFalse(self.output.exists())

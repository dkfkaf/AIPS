import csv
import pathlib
import tempfile
import unittest

from tools.b0_dataset_audit import (
    audit_labels,
    parse_timestamp,
    validate_group_partition,
    write_report,
)

FIELDS = [
    "id", "Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol",
    "Timestamp", "Flow Duration", "Total Fwd Packet", "Total Bwd packets",
    "Total TCP Flow Time", "Label", "Attempted Category", "Flow Bytes/s",
]


def row(index=1, **changes):
    value = dict(zip(FIELDS, [
        str(index), "source-id", "192.0.2.1", str(10000 + index), "198.51.100.2",
        "443", "6", "2017-07-05 13:43:23.194704", "100", "2", "1", "100",
        "BENIGN", "-1", "123.4",
    ]))
    value.update(changes)
    return value


class DatasetAuditTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="aips-b0-test-")
        self.root = pathlib.Path(self.directory.name)

    def tearDown(self):
        self.directory.cleanup()

    def sample(self, rows):
        path = self.root / "labels.csv"
        with path.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, FIELDS)
            writer.writeheader()
            writer.writerows(rows)
        return path

    def audit(self, rows, **kwargs):
        return audit_labels(self.sample(rows), "capture-A", **kwargs)

    def test_utc_microseconds_are_exact(self):
        self.assertEqual(parse_timestamp("2017-07-05 13:43:23.194704"), 1499262203194704)
        for value in ("05/07/2017 13:43:23", "2017-07-05 13:43:23.194704Z",
                      "2017-07-05 13:43:23.1947049"):
            with self.assertRaises(ValueError):
                parse_timestamp(value)

    def test_valid_labels_do_not_claim_pcap_match(self):
        result = self.audit([row()])
        self.assertEqual(result["rows"], 1)
        self.assertEqual(result["eligible_label_rows"], 1)
        self.assertEqual(result["raw_label_counts"], {"BENIGN": 1})
        self.assertEqual(result["pcap_label_join"]["status"], "not_run")
        self.assertIsNone(result["pcap_label_join"]["match_rate"])
        self.assertEqual(result["readiness"], "incomplete")

    def test_either_attempted_signal_excludes_and_mismatch_is_visible(self):
        result = self.audit([
            row(1, **{"Label": "DoS GoldenEye - Attempted", "Attempted Category": "0"}),
            row(2, **{"Label": "DoS GoldenEye - Attempted"}),
            row(3, **{"Attempted Category": "2"}),
        ])
        self.assertEqual(result["flags"]["attempted_rows"], 3)
        self.assertEqual(result["flags"]["attempted_annotation_mismatch"], 2)
        self.assertEqual(result["eligible_label_rows"], 0)

    def test_unknown_and_misspelled_labels_never_become_benign(self):
        result = self.audit([row(1, Label="unknown"), row(2, Label="benign")])
        self.assertEqual(result["exclusive_exclusions"]["unknown_label"], 2)
        self.assertEqual(result["eligible_label_rows"], 0)

    def test_invalid_join_fields_are_counted_not_truncated(self):
        result = self.audit([
            row(1, **{"Flow Duration": "-1"}), row(2, **{"Flow Duration": "NaN"}),
            row(3, **{"Flow Duration": "1.5"}), row(4, **{"Src IP": "999.1.1.1"}),
            row(5, **{"Attempted Category": "7"}), row(6, **{"Src Port": "65536"}),
        ])
        self.assertEqual(result["exclusive_exclusions"]["invalid"], 6)
        self.assertEqual(result["eligible_label_rows"], 0)

    def test_unsupported_protocol_and_ipv6_are_distinct_from_invalid(self):
        result = self.audit([row(1, Protocol="1"), row(2, **{"Src IP": "2001:db8::1"})])
        self.assertEqual(result["exclusive_exclusions"]["unsupported"], 2)
        self.assertEqual(result["exclusive_exclusions"]["invalid"], 0)

    def test_nonfinite_reference_features_are_flagged_without_imputation(self):
        result = self.audit([row(1, **{"Flow Bytes/s": "Infinity"})])
        self.assertEqual(result["flags"]["nonfinite_rows"], 1)
        self.assertEqual(result["eligible_label_rows"], 0)

    def test_malformed_numeric_spelling_is_not_a_valid_join_key(self):
        result = self.audit([
            row(1, **{"Src Port": "4_43"}), row(2, Protocol="_6"),
            row(3, **{"Flow Duration": "1_000"}),
        ])
        self.assertEqual(result["exclusive_exclusions"]["invalid"], 3)
        self.assertEqual(result["eligible_label_rows"], 0)

    def test_malformed_reference_numbers_are_excluded(self):
        result = self.audit([row(1, **{"Flow Bytes/s": "1_23"}),
                             row(2, **{"Flow Bytes/s": "_6"})])
        self.assertEqual(result["exclusive_exclusions"]["nonnumeric_reference"], 2)
        self.assertEqual(result["eligible_label_rows"], 0)

    def test_standard_numeric_forms_and_nonfinite_classification_are_preserved(self):
        result = self.audit([
            row(1, Protocol="6.0", **{"Src Port": "4.43e2", "Flow Duration": "1e2",
                                     "Flow Bytes/s": "+1.25e2"}),
            row(2, **{"Flow Bytes/s": ".5"}),
            row(3, **{"Flow Bytes/s": "NaN"}),
            row(4, **{"Flow Bytes/s": "-Infinity"}),
        ])
        self.assertEqual(result["eligible_label_rows"], 2)
        self.assertEqual(result["flags"]["nonfinite_rows"], 2)
        self.assertEqual(result["exclusive_exclusions"]["nonfinite"], 2)

    def test_duplicate_interval_with_conflicting_labels_is_not_selected(self):
        result = self.audit([row(), row(Label="DoS GoldenEye")])
        self.assertEqual(result["duplicate_interval_groups"], 1)
        self.assertEqual(result["conflicting_interval_groups"], 1)
        self.assertEqual(result["exclusive_exclusions"]["duplicate_interval"], 2)

    def test_reverse_and_reused_tuple_share_one_conservative_group(self):
        reverse = row(2, **{"Src IP": "198.51.100.2", "Src Port": "443",
                           "Dst IP": "192.0.2.1", "Dst Port": "10001",
                           "Timestamp": "2017-07-05 13:43:24.194704"})
        result = self.audit([row(), reverse])
        self.assertEqual(result["flow_groups"], 1)
        self.assertEqual(result["reused_tuple_groups"], 1)

    def test_group_leakage_between_partitions_is_rejected(self):
        validate_group_partition({"train": ["same", "same"], "validation": ["other"]})
        with self.assertRaisesRegex(ValueError, "group_leakage"):
            validate_group_partition({"train": ["same"], "test": ["same"]})

    def test_duplicate_or_missing_headers_are_rejected(self):
        path = self.root / "broken.csv"
        for content in ("Label,Label\nBENIGN,BENIGN\n", "Label\nBENIGN\n"):
            path.write_text(content)
            with self.assertRaises(ValueError):
                audit_labels(path, "capture-A")

    def test_extra_csv_field_is_rejected(self):
        path = self.sample([row()])
        with path.open("a") as stream:
            stream.write(",".join(["x"] * (len(FIELDS) + 1)) + "\n")
        with self.assertRaises(ValueError):
            audit_labels(path, "capture-A")

    def test_unclosed_header_quote_is_a_validation_error(self):
        path = self.root / "bad-header.csv"
        path.write_text('"unterminated header\n')
        with self.assertRaisesRegex(ValueError, "malformed_csv"):
            audit_labels(path, "capture-A")

    def test_row_budget_is_not_reported_as_complete_input(self):
        with self.assertRaisesRegex(ValueError, "row_budget"):
            self.audit([row(1), row(2)], max_rows=1)

    def test_existing_report_is_preserved(self):
        path = self.root / "report.json"
        path.write_text("keep-me")
        with self.assertRaises(FileExistsError):
            write_report({"readiness": "incomplete"}, path)
        self.assertEqual(path.read_text(), "keep-me")


if __name__ == "__main__":
    unittest.main()

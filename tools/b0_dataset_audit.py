"""Read-only audit of local CNS2022 label CSVs; does not extract/train features.

PCAP matching and final dataset readiness are deliberately NOT inferred from CSV.
Reports are created exclusively. Input is bounded to 64MiB and 100000 rows by default.
"""
import argparse
import csv
import datetime as dt
import hashlib
import io
import ipaddress
import json
import pathlib
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation

ATTACK_LABELS = frozenset({
    "Botnet", "DDoS", "DoS GoldenEye", "DoS Hulk", "DoS Slowhttptest", "DoS Slowloris",
    "FTP-Patator", "Heartbleed", "Infiltration", "Infiltration - Portscan", "Portscan",
    "SSH-Patator", "Web Attack - Brute Force", "Web Attack - SQL Injection", "Web Attack - XSS",
})
ATTEMPTED_LABELS = frozenset(
    label + " - Attempted" for label in ATTACK_LABELS
    if label not in {"Portscan", "Infiltration - Portscan"}
)
KNOWN_LABELS = frozenset({"BENIGN"}) | ATTACK_LABELS | ATTEMPTED_LABELS
REQUIRED = frozenset({
    "Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp",
    "Flow Duration", "Total Fwd Packet", "Total Bwd packets", "Total TCP Flow Time",
    "Label", "Attempted Category",
})
TEXT_FIELDS = frozenset({"Flow ID", "Src IP", "Dst IP", "Timestamp", "Label"})
MAX_BYTES = 64 * 1024 * 1024
NUMERIC_TEXT = re.compile(
    r"[+-]?(?:(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?"
    r"|inf(?:inity)?|s?nan[0-9]*)", re.IGNORECASE
)
EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
LAST_DELTA = dt.datetime.max.replace(tzinfo=dt.timezone.utc) - EPOCH
MAX_TIME_US = ((LAST_DELTA.days * 86400 + LAST_DELTA.seconds) * 1000000
               + LAST_DELTA.microseconds)


class UnsupportedRow(ValueError):
    pass


def parse_timestamp(value):
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{6}", value):
        raise ValueError("invalid_timestamp_format")
    instant = dt.datetime.strptime(value, "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=dt.timezone.utc)
    delta = instant - EPOCH
    result = (delta.days * 86400 + delta.seconds) * 1000000 + delta.microseconds
    if result < 0:
        raise ValueError("negative_timestamp")
    return result


def _decimal(value):
    value = value.strip()
    if not NUMERIC_TEXT.fullmatch(value):
        raise InvalidOperation("invalid_numeric_syntax")
    return Decimal(value)


def _integer(value, name, low=0, high=(1 << 63) - 1):
    try:
        number = _decimal(value)
    except InvalidOperation as error:
        raise ValueError("invalid_number:" + name) from error
    if (not number.is_finite() or number < low or number > high
            or number != number.to_integral_value()):
        raise ValueError("invalid_integer:" + name)
    return int(number)


@dataclass(frozen=True)
class LabelRow:
    group: str
    start_us: int
    end_us: int
    label: str
    category: int
    attempted: bool
    mismatch: bool
    nonfinite: bool
    nonnumeric: bool
    zero_port: bool


def _parse_row(row, capture_id):
    protocol = _integer(row["Protocol"], "Protocol", 0, 255)
    source, destination = ipaddress.ip_address(row["Src IP"]), ipaddress.ip_address(row["Dst IP"])
    if protocol not in (6, 17) or source.version != 4 or destination.version != 4:
        raise UnsupportedRow("unsupported_ip_or_protocol")
    source_port = _integer(row["Src Port"], "Src Port", 0, 65535)
    destination_port = _integer(row["Dst Port"], "Dst Port", 0, 65535)
    if not row["Flow ID"]:
        raise ValueError("empty_flow_id")
    start = parse_timestamp(row["Timestamp"])
    duration = _integer(row["Flow Duration"], "Flow Duration", 0, MAX_TIME_US)
    if start + duration > MAX_TIME_US:
        raise ValueError("end_time_overflow")
    packets = sum(_integer(row[name], name) for name in ("Total Fwd Packet", "Total Bwd packets"))
    if packets == 0:
        raise ValueError("zero_packet_flow")
    _integer(row["Total TCP Flow Time"], "Total TCP Flow Time")
    category = _integer(row["Attempted Category"], "Attempted Category", -1, 6)
    label_attempted = "Attempted" in row["Label"]
    category_attempted = category != -1
    endpoints = sorted(((int(source), source_port), (int(destination), destination_port)))
    key = json.dumps([capture_id, protocol, endpoints], separators=(",", ":")).encode()
    nonfinite = nonnumeric = False
    for name, value in row.items():
        if name not in TEXT_FIELDS:
            try:
                if not _decimal(value).is_finite():
                    nonfinite = True
            except InvalidOperation:
                nonnumeric = True
    return LabelRow(
        hashlib.sha256(key).hexdigest(), start, start + duration, row["Label"], category,
        label_attempted or category_attempted, label_attempted != category_attempted,
        nonfinite, nonnumeric, source_port == 0 or destination_port == 0,
    )


def validate_group_partition(partitions):
    """Check proposed group assignments; never creates ML partitions or arrays."""
    owner = {}
    for partition, groups in partitions.items():
        for group in groups:
            if not isinstance(group, str) or not group:
                raise ValueError("invalid_group")
            if group in owner and owner[group] != partition:
                raise ValueError("group_leakage:" + group)
            owner[group] = partition


def audit_labels(path, capture_id, max_rows=100000):
    path = pathlib.Path(path)
    if not isinstance(capture_id, str) or not capture_id.strip() or not 1 <= max_rows <= 100000:
        raise ValueError("invalid_capture_id_or_row_budget")
    with path.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("byte_budget_exceeded")
    reader = csv.DictReader(io.StringIO(data.decode("utf-8-sig"), newline=""), strict=True)
    try:
        header = reader.fieldnames
    except csv.Error as error:
        raise ValueError("malformed_csv:" + str(error)) from error
    if not header or len(set(header)) != len(header) or "" in header or not REQUIRED <= set(header):
        raise ValueError("invalid_or_missing_csv_header")
    exclusions = Counter({reason: 0 for reason in (
        "invalid", "unsupported", "duplicate_interval", "unknown_label", "attempted",
        "nonfinite", "nonnumeric_reference", "zero_port",
    )})
    flags = Counter({reason: 0 for reason in (
        "attempted_rows", "attempted_annotation_mismatch", "nonfinite_rows",
        "nonnumeric_reference_rows", "zero_transport_port_rows",
    )})
    raw_labels, errors = Counter(), Counter()
    records, intervals, groups = [], defaultdict(list), defaultdict(list)
    count = 0
    try:
        for count, row in enumerate(reader, 1):
            if count > max_rows:
                raise ValueError("row_budget_exceeded")
            if None in row or any(value is None for value in row.values()):
                raise ValueError("csv_field_count_mismatch")
            raw_labels[row["Label"]] += 1
            try:
                record = _parse_row(row, capture_id)
            except UnsupportedRow:
                exclusions["unsupported"] += 1
                continue
            except ValueError as error:
                exclusions["invalid"] += 1
                errors[str(error)] += 1
                continue
            records.append(record)
            intervals[(record.group, record.start_us, record.end_us)].append(record)
            groups[record.group].append(record)
            flags["attempted_rows"] += record.attempted
            flags["attempted_annotation_mismatch"] += record.mismatch
            flags["nonfinite_rows"] += record.nonfinite
            flags["nonnumeric_reference_rows"] += record.nonnumeric
            flags["zero_transport_port_rows"] += record.zero_port
    except csv.Error as error:
        raise ValueError("malformed_csv:" + str(error)) from error
    eligible = Counter()
    for record in records:
        if len(intervals[(record.group, record.start_us, record.end_us)]) > 1:
            exclusions["duplicate_interval"] += 1
        elif record.label not in KNOWN_LABELS:
            exclusions["unknown_label"] += 1
        elif record.attempted:
            exclusions["attempted"] += 1
        elif record.nonfinite:
            exclusions["nonfinite"] += 1
        elif record.nonnumeric:
            exclusions["nonnumeric_reference"] += 1
        elif record.zero_port:
            exclusions["zero_port"] += 1
        else:
            eligible[record.label] += 1
    if count != sum(exclusions.values()) + sum(eligible.values()):
        raise RuntimeError("audit_accounting_invariant_failed")
    return {
        "readiness": "incomplete",
        "scope": "CSV label readiness only; not training or actual PCAP matching",
        "capture_id": capture_id,
        "source": {"path": str(path), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()},
        "rows": count, "header_columns": len(header), "header": header,
        "raw_label_counts": dict(raw_labels), "structurally_supported_rows": len(records),
        "eligible_label_rows": sum(eligible.values()), "eligible_label_counts": dict(eligible),
        "exclusive_exclusions": dict(exclusions), "invalid_reasons": dict(errors), "flags": dict(flags),
        "min_start_utc": (EPOCH + dt.timedelta(microseconds=min(r.start_us for r in records))).isoformat() if records else None,
        "max_end_utc": (EPOCH + dt.timedelta(microseconds=max(r.end_us for r in records))).isoformat() if records else None,
        "flow_groups": len(groups),
        "reused_tuple_groups": sum(len(items) > 1 for items in groups.values()),
        "mixed_label_tuple_groups": sum(len({r.label for r in items}) > 1 for items in groups.values()),
        "duplicate_interval_groups": sum(len(items) > 1 for items in intervals.values()),
        "duplicate_extra_rows": sum(len(items) - 1 for items in intervals.values()),
        "conflicting_interval_groups": sum(
            len({(r.label, r.category) for r in items}) > 1 for items in intervals.values()),
        "group_policy": "capture_id + canonical numeric IPv4 endpoint pair + protocol; reused tuples stay together",
        "actual_ml_partitions_created": False,
        "attack_session_grouping": "not_validated",
        "pcap_label_join": {
            "status": "not_run", "reason": "original_pcap_missing",
            "denominator_flows": None, "matched_flows": None, "match_rate": None,
            "excluded_flows": None,
        },
    }


def write_report(report, destination):
    payload = json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    with pathlib.Path(destination).open("x", encoding="utf-8") as stream:
        stream.write(payload)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=pathlib.Path)
    parser.add_argument("--capture-id", required=True)
    parser.add_argument("--output", required=True, type=pathlib.Path)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("existing report preserved; choose a NEW output")
    try:
        report = audit_labels(args.csv, args.capture_id)
        write_report(report, args.output)
    except (OSError, ValueError, UnicodeError) as error:
        parser.exit(1, "audit_error: " + str(error) + "\n")
    print(json.dumps({key: report[key] for key in (
        "readiness", "rows", "eligible_label_rows", "raw_label_counts", "pcap_label_join")}))


if __name__ == "__main__":
    main()

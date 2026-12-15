"""Join the verified IoT-23 v2 scenario 34-1 labels to offline Flow-v1 snapshots."""
import argparse
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
import ipaddress
import json
from pathlib import Path

from tools.b0_pcap_join import Interval, digest, epoch_us, key_and_side
from tools.b1_extract_features import (
    DEFAULT_SCHEDULE, FEATURE_NAMES, VERSION, extract, read_pcap, sample_identity, write_results,
)
from tools.flow_feature_preflight import IDLE_TIMEOUT_US


CAPTURE_ID = "IoT23v2-CTU-IoT-Malware-Capture-34-1"
ATTACK_EXECUTION_ID = "IoT23-CTU-IoT-Malware-Capture-34-1"
CAPTURE_SHA256 = "92ec7e2f6658ee4b007d0b816986c46cc0338bc5e2bec6ceaaca566c695e4699"
LABELS_SHA256 = "7d1d052835439d77dae246b588d7628813bbdef21fdf3b323f4b3eb2c61ef146"
EXPECTED_PACKETS = 233865
EXPECTED_LABEL_ROWS = 23145
PROTOCOLS = {"tcp": 6, "udp": 17}
BYTE_FEATURES = tuple(FEATURE_NAMES.index(name) for name in ("fwd_bytes", "bwd_bytes"))
FIELDS = (
    "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto",
    "service", "duration", "orig_bytes", "resp_bytes", "conn_state", "local_orig",
    "local_resp", "missed_bytes", "history", "orig_pkts", "orig_ip_bytes",
    "resp_pkts", "resp_ip_bytes", "tunnel_parents   label   detailed-label",
)


@dataclass(frozen=True)
class ReferenceInterval(Interval):
    forward_ip_bytes: int = 0
    backward_ip_bytes: int = 0


def count(value):
    if not value.isascii() or not value.isdecimal():
        raise ValueError("invalid Zeek count")
    return int(value)


def read_labels(path):
    """Read the published tab-separated rows with the three-space label suffix."""
    intervals, source_counts, unsupported = [], Counter(), Counter()
    header_seen = False
    with path.open(encoding="utf-8-sig") as stream:
        for line in stream:
            line = line.rstrip("\r\n")
            if line.startswith("#fields\t"):
                if header_seen or tuple(line.split("\t")[1:]) != FIELDS:
                    raise ValueError("expected the official labeled Zeek conn.log fields")
                header_seen = True
                continue
            if not line or line.startswith("#"):
                continue
            fields = line.split("\t")
            if not header_seen or len(fields) != len(FIELDS):
                raise ValueError("unexpected format in labeled Zeek conn.log")
            suffix = fields[-1].rsplit("   ", maxsplit=2)
            if len(suffix) != 3:
                raise ValueError("missing label suffix in labeled Zeek conn.log")
            _, coarse, detail = suffix
            label = {("Benign", "-"): "BENIGN", ("Malicious", "DDoS"): "DDoS"}.get(
                (coarse, detail), "OTHER")
            source_counts[label] += 1
            time, _, origin, origin_port, responder, responder_port, protocol = fields[:7]
            source, destination = ipaddress.ip_address(origin), ipaddress.ip_address(responder)
            if protocol not in PROTOCOLS or source.version != 4 or destination.version != 4:
                unsupported[label] += 1
                continue
            source_port, destination_port = count(origin_port), count(responder_port)
            if max(source_port, destination_port) > 65535:
                raise ValueError("invalid Zeek port")
            key, side = key_and_side(
                PROTOCOLS[protocol], (int(source), source_port), (int(destination), destination_port))
            start = epoch_us(time)
            duration = fields[8]
            forward, forward_bytes, backward, backward_bytes = map(count, fields[16:20])
            packet_count = forward + backward
            end = start + epoch_us(duration) if duration != "-" else start
            exclusion = None
            if packet_count == 0:
                exclusion = "zero_reference_packets"
            elif duration == "-" and packet_count != 1:
                exclusion = "missing_reference_duration"
            elif count(fields[14]) != 0:
                exclusion = "missing_reference_bytes"
            elif key[1] == key[2]:
                exclusion = "indistinguishable_directions"
            elif label == "OTHER":
                exclusion = "other_label"
            if duration == "-" and packet_count != 1:
                # An unknown end cannot rule out overlap with any later row of this tuple.
                end = (1 << 63) - 1
            intervals.append(ReferenceInterval(key, side, start, end, forward, backward,
                                               label, exclusion, forward_bytes, backward_bytes))
    if not source_counts:
        raise ValueError("labeled Zeek conn.log has no rows")
    return intervals, source_counts, unsupported


def format_window(window):
    epoch = datetime(1970, 1, 1, tzinfo=UTC)
    return [(epoch + timedelta(microseconds=value)).isoformat() for value in window]


def classify_snapshots(packets, labels, source_counts, unsupported_counts, *, schedule=DEFAULT_SCHEDULE):
    if not packets:
        raise ValueError("capture contains no packets")
    captured = (min(packet.timestamp_us for packet in packets),
                max(packet.timestamp_us for packet in packets) + 1)
    core = (captured[0] + IDLE_TIMEOUT_US, captured[1])
    mismatched = set()

    def check_bytes(row, final, side):
        directional = tuple(final["features"][index] for index in BYTE_FEATURES)
        if row.source_side != side:
            directional = directional[::-1]
        if (row.forward_ip_bytes, row.backward_ip_bytes) != directional:
            mismatched.add(final["flow_id"])

    snapshots, report = extract(packets, labels, core, captured, on_match=check_bytes, schedule=schedule)
    snapshots = [snapshot for snapshot in snapshots if snapshot["flow_id"] not in mismatched]
    counts = Counter(snapshot["label"] for snapshot in snapshots if snapshot["final"])
    if mismatched:
        report["row_outcomes"]["directional_ip_bytes_mismatch"] = len(mismatched)
        report["row_outcomes"]["matched"] -= len(mismatched)

    in_core = Counter(row.label for row in labels if core[0] <= row.start < core[1])
    prechecks = {label: Counter() for label in source_counts}
    for row in labels:
        if core[0] <= row.start < core[1] and row.exclusion:
            prechecks[row.label][row.exclusion] += 1
    coverage = {
        label: {
            "source_rows": total,
            "unsupported_protocol_rows": unsupported_counts[label],
            "supported_in_core_rows": in_core[label],
            "supported_outside_core_rows": total - unsupported_counts[label] - in_core[label],
            "in_core_reference_exclusions": dict(prechecks[label]),
            "matched_rows": counts[label],
            "matched_fraction": counts[label] / total,
        }
        for label, total in source_counts.items()
    }
    report.update({
        "captured_utc": format_window(captured),
        "core_utc": format_window(core),
        "all_label_rows": sum(source_counts.values()),
        "coverage_by_label": coverage,
        "matched_label_rows": sum(counts.values()),
        "matched_by_label": dict(counts),
        "match_fraction_all_label_rows": sum(counts.values()) / sum(source_counts.values()),
        "snapshot_count": len(snapshots),
        "snapshot_triggers": dict(Counter(snapshot["trigger"] for snapshot in snapshots)),
        "final_snapshots": sum(counts.values()),
    })
    return snapshots, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("capture", "labels", "tshark", "output", "report"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    if args.output.resolve() == args.report.resolve() or args.output.exists() or args.report.exists():
        parser.error("output and report must be new, separate files")
    if digest(args.capture) != CAPTURE_SHA256 or digest(args.labels) != LABELS_SHA256:
        raise ValueError("capture or labels do not match the verified IoT-23 v2 source")
    labels, source_counts, unsupported = read_labels(args.labels)
    if sum(source_counts.values()) != EXPECTED_LABEL_ROWS:
        raise ValueError("unexpected official label row count")
    packets = list(read_pcap(args.tshark, args.capture))
    if len(packets) != EXPECTED_PACKETS:
        raise ValueError("unexpected official packet count")
    snapshots, report = classify_snapshots(packets, labels, source_counts, unsupported)
    core = (min(packet.timestamp_us for packet in packets) + IDLE_TIMEOUT_US,
            max(packet.timestamp_us for packet in packets) + 1)
    sample_id = sample_identity(CAPTURE_ID, CAPTURE_SHA256, core)
    report.update({
        "schema_version": VERSION, "feature_names": FEATURE_NAMES, "capture_id": CAPTURE_ID,
        "sample_id": sample_id, "attack_execution_id": ATTACK_EXECUTION_ID,
        "capture_sha256": CAPTURE_SHA256, "labels_sha256": LABELS_SHA256,
        "official_packet_count": EXPECTED_PACKETS,
    })
    records = ({"capture_id": CAPTURE_ID, "sample_id": sample_id, **row} for row in snapshots)
    write_results(args.output, args.report, records, report)
    print(json.dumps(report, allow_nan=False))


if __name__ == "__main__":
    main()

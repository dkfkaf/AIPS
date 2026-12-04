"""Check original capture packet metadata against corrected CSV intervals offline."""
import argparse
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
import csv
from dataclasses import dataclass
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import tempfile

from tools.b0_dataset_audit import (
    KNOWN_LABELS, MAX_BYTES, REQUIRED, UnsupportedRow, _integer, _parse_row, parse_timestamp,
)


FIELDS = ("frame.time_epoch", "frame.protocols", "frame.cap_len", "frame.len", "ip.src",
          "ip.dst", "ip.proto", "ip.flags.mf", "ip.frag_offset", "tcp.srcport",
          "tcp.dstport", "udp.srcport", "udp.dstport")
EPOCH_PATTERN = re.compile(r"([0-9]+)\.([0-9]{6})0{0,3}")


@dataclass(frozen=True)
class Interval:
    key: tuple
    source_side: int
    start: int
    end: int
    forward: int
    backward: int
    label: str
    exclusion: str | None = None


def epoch_us(value):
    match = EPOCH_PATTERN.fullmatch(value)
    if not match:
        raise ValueError("timestamp not representable as integer microseconds")
    return int(match[1]) * 1_000_000 + int(match[2])


def key_and_side(protocol, source, destination):
    if source <= destination:
        return (protocol, source, destination), 0
    return (protocol, destination, source), 1


def read_labels(path, capture_id, core):
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("label sample exceeds byte limit")
    rows, rejected = [], Counter()
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        if not reader.fieldnames or len(set(reader.fieldnames)) != len(reader.fieldnames) or not REQUIRED <= set(reader.fieldnames):
            raise ValueError("invalid required label headers")
        for number, data in enumerate(reader, 1):
            if number > 100000 or None in data or None in data.values():
                raise ValueError("invalid sample row size or count")
            start = parse_timestamp(data["Timestamp"])
            in_core = core[0] <= start < core[1]
            try:
                label_row = _parse_row(data, capture_id)
                protocol = _integer(data["Protocol"], "Protocol")
                source = (int(ipaddress.IPv4Address(data["Src IP"])), _integer(data["Src Port"], "Src Port"))
                target = (int(ipaddress.IPv4Address(data["Dst IP"])), _integer(data["Dst Port"], "Dst Port"))
                key, side = key_and_side(protocol, source, target)
                forward = _integer(data["Total Fwd Packet"], "Total Fwd Packet")
                backward = _integer(data["Total Bwd packets"], "Total Bwd packets")
            except UnsupportedRow:
                if in_core:
                    rejected["unsupported_label_protocol"] += 1
                continue
            except ValueError:
                if in_core:
                    rejected["invalid_label_row"] += 1
                continue
            if label_row.attempted:
                exclusion = "attempted"
            elif label_row.label not in KNOWN_LABELS:
                exclusion = "unknown_label"
            elif label_row.nonfinite or label_row.nonnumeric:
                exclusion = "invalid_reference_value"
            elif label_row.zero_port:
                exclusion = "zero_port"
            else:
                exclusion = None
            rows.append(Interval(key, side, start, label_row.end_us, forward, backward,
                                 label_row.label, exclusion))
    return rows, rejected


def overlapping_indices(rows):
    groups = defaultdict(list)
    for index, row in enumerate(rows):
        groups[row.key].append((row.start, row.end, index))
    ambiguous = set()
    for group in groups.values():
        furthest_end, furthest_index = -1, -1
        for start, end, index in sorted(group):
            if start <= furthest_end:
                ambiguous.update((index, furthest_index))
            if end > furthest_end:
                furthest_end, furthest_index = end, index
    return ambiguous


def packet_check(row, packet_sides):
    fwd, bwd = packet_sides[row.source_side], packet_sides[1 - row.source_side]
    ranges = [(times, bisect_left(times, row.start), bisect_right(times, row.end))
              for times in (fwd, bwd)]
    nonempty = [(times, start, end) for times, start, end in ranges if start < end]
    if not nonempty:
        return "no_packets"
    if (min(times[start] for times, start, _ in nonempty) != row.start
            or max(times[end - 1] for times, _, end in nonempty) != row.end):
        return "packet_time_mismatch"
    if [end - start for _, start, end in ranges] != [row.forward, row.backward]:
        return "directional_packet_count_mismatch"
    return "verified"


def measure(rows, packets, core, captured):
    ambiguous = overlapping_indices(rows)
    outcomes, classes, attempted, label_counts = Counter(), Counter(), Counter(), Counter()
    verified_keys = set()
    verified_core_packets = 0
    for index, row in enumerate(rows):
        if not core[0] <= row.start < core[1]:
            continue
        label_counts[row.label] += 1
        sides = packets.get(row.key, ((), ()))
        structural = None
        if row.start < captured[0] or row.end >= captured[1]:
            structural = "capture_boundary"
        elif index in ambiguous:
            structural = "ambiguous_interval"
        if row.exclusion == "attempted":
            attempted[structural or packet_check(row, sides)] += 1
        outcome = row.exclusion or structural or packet_check(row, sides)
        outcomes[outcome] += 1
        if outcome == "verified":
            classes[row.label] += 1
            verified_keys.add(row.key)
            for times in sides:
                last = min(bisect_left(times, core[1]), bisect_right(times, row.end))
                verified_core_packets += max(0, last - bisect_left(times, row.start))
    total = sum(outcomes.values())
    return {"denominator_label_rows": total, "verified_rows": outcomes["verified"],
            "eligible_attempted_excluded": outcomes["attempted"], "outcomes": dict(outcomes),
            "csv_labels_in_core": dict(label_counts), "verified_by_label": dict(classes),
            "attempted_diagnostic_outcomes": dict(attempted), "verified_tuple_groups": len(verified_keys),
            "verified_core_packets": verified_core_packets,
            "verified_fraction": outcomes["verified"] / total if total else None}


def read_packets(tshark, capture, keys, core, captured):
    command = [str(tshark), "-n", "-r", str(capture), "-T", "fields", "-E", "occurrence=a"]
    for field in FIELDS:
        command.extend(("-e", field))
    packets = defaultdict(lambda: ([], []))
    core_status, all_status = Counter(), Counter()
    with tempfile.TemporaryFile(mode="w+b") as diagnostics:
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=diagnostics,
                              text=True, encoding="utf-8") as process:
            try:
                for line in process.stdout:
                    row = line.rstrip("\r\n").split("\t")
                    if len(row) != len(FIELDS):
                        raise ValueError("unexpected TShark field count")
                    time = epoch_us(row[0])
                    if not captured[0] <= time < captured[1]:
                        raise ValueError("packet outside recorded capture window")
                    result = classify_packet(row)
                    status = result if isinstance(result, str) else "supported"
                    all_status[status] += 1
                    if core[0] <= time < core[1]:
                        core_status[status] += 1
                    if status == "supported":
                        key, source_side = result
                        if key in keys:
                            packets[key][source_side].append(time)
                exit_code = process.wait()
                if exit_code:
                    diagnostics.seek(0)
                    raise ValueError(f"TShark exit {exit_code}: {diagnostics.read(1000)!r}")
            except BaseException:
                if process.poll() is None:
                    process.kill()
                raise
    for sides in packets.values():
        for times in sides:
            times.sort()
    return packets, all_status, core_status


def classify_packet(row):
    _, chain, captured, original, src, dst, proto, more, offset, ts, td, us, ud = row
    if captured != original:
        return "truncated_frame"
    if not chain.startswith(("eth:ethertype:ip:tcp", "eth:ethertype:ip:udp")) or proto not in ("6", "17"):
        return "unsupported_or_malformed_frame"
    if more not in ("0", "False") or offset != "0":
        return "fragment_or_ambiguous_ip"
    try:
        sp, dp = (ts, td) if proto == "6" else (us, ud)
        source = (int(ipaddress.IPv4Address(src)), int(sp))
        destination = (int(ipaddress.IPv4Address(dst)), int(dp))
    except ValueError:
        return "malformed_or_nested_headers"
    return key_and_side(int(proto), source, destination)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", required=True, type=Path)
    parser.add_argument("--labels", required=True, type=Path)
    parser.add_argument("--capture-id", required=True)
    parser.add_argument("--tshark", required=True, type=Path)
    parser.add_argument("--core", required=True, nargs=2)
    parser.add_argument("--captured", required=True, nargs=2)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("output already exists")
    core = tuple(parse_timestamp(value) for value in args.core)
    captured = tuple(parse_timestamp(value) for value in args.captured)
    if not captured[0] <= core[0] < core[1] <= captured[1]:
        parser.error("core must fit inside the captured interval")
    labels, rejected = read_labels(args.labels, args.capture_id, core)
    keys = {row.key for row in labels if core[0] <= row.start < core[1]}
    packets, all_status, core_status = read_packets(args.tshark, args.capture, keys, core, captured)
    verified = measure(labels, packets, core, captured)
    if verified["verified_core_packets"] > core_status["supported"]:
        raise ValueError("duplicate packet accounting in matched intervals")
    report = {"capture_id": args.capture_id, "capture": args.capture.name,
              "capture_bytes": args.capture.stat().st_size, "capture_sha256": digest(args.capture),
              "labels_sha256": digest(args.labels), "capture_window_utc": args.captured,
              "core_window_utc": args.core, "timestamp_tolerance_us": 0,
              "input_packets": dict(all_status), "core_packets": dict(core_status),
              "supported_core_packets_unverified": core_status["supported"] - verified["verified_core_packets"],
              "rejected_before_label_denominator": dict(rejected),
              "all_csv_rows_starting_in_core": verified["denominator_label_rows"] + sum(rejected.values()),
              **verified}
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(json.dumps(report))


if __name__ == "__main__":
    main()

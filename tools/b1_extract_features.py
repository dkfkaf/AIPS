"""Extract Flow-v1 vectors from an offline Ethernet capture and verified label windows."""
import argparse
from collections import Counter, OrderedDict, defaultdict
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from tools.b0_dataset_audit import parse_timestamp
from tools.b0_pcap_join import FIELDS, classify_packet, digest, epoch_us, overlapping_indices, read_labels
from tools.flow_feature_preflight import FEATURE_NAMES, FeatureAccumulator, IDLE_TIMEOUT_US

VERSION = "Flow-v1"
INTERVAL_US = 2_000_000
PACKET_INTERVAL = 20
PACKET_FIELDS = (*FIELDS, "ip.len", "ip.hdr_len", "ip.flags.rb", "tcp.hdr_len", "tcp.flags", "udp.length")


def sample_identity(capture_id, capture_sha256, core):
    identity = json.dumps([capture_id, capture_sha256, core], separators=(",", ":"))
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Packet:
    timestamp_us: int
    key: tuple | None
    side: int = 0
    length: int = 0
    flags: int = 0
    status: str = "supported"


@dataclass(frozen=True)
class SnapshotSchedule:
    interval_us: int = INTERVAL_US
    packet_interval: int = PACKET_INTERVAL
    extra_packet: int | None = None

    def __post_init__(self):
        limits = [self.interval_us, self.packet_interval]
        if self.extra_packet is not None:
            limits.append(self.extra_packet)
        if any(type(limit) is not int or limit <= 0 for limit in limits):
            raise ValueError("snapshot intervals must be positive integers")


DEFAULT_SCHEDULE = SnapshotSchedule()


class Flow:
    def __init__(self, flow_id, packet, track_snapshots, schedule=DEFAULT_SCHEDULE):
        self.id = flow_id
        self.side = packet.side
        self.stats = FeatureAccumulator(packet.timestamp_us)
        self.anchor = packet.timestamp_us
        self.schedule = schedule
        self.last_regular_count = 0
        self.last_emit_count = 0
        self.activity = 0
        self.snapshots = [] if track_snapshots else None

    def observe(self, packet, watermark):
        self.stats.observe(packet.timestamp_us, packet.side != self.side, packet.length, packet.flags)
        self.activity = watermark
        if self.snapshots is None:
            return False
        count_due = self.stats.packets - self.last_regular_count >= self.schedule.packet_interval
        time_due = self.stats.last_us - self.anchor >= self.schedule.interval_us
        if count_due or time_due:
            trigger = "time_and_packets" if count_due and time_due else "time" if time_due else "packets"
            self.anchor = self.stats.last_us
            self.last_regular_count = self.stats.packets
            self.append_snapshot(trigger, watermark)
            return True
        if self.stats.packets == self.schedule.extra_packet:
            # The extra snapshot never postpones the next periodic one.
            self.append_snapshot("extra_packet", watermark)
            return True
        return False

    def append_snapshot(self, trigger, emitted_at_us):
        self.snapshots.append({"trigger": trigger, "final": False,
                               "observed_at_us": self.stats.last_us, "emitted_at_us": emitted_at_us,
                               "features": self.stats.values()})
        self.last_emit_count = self.stats.packets

    def matches(self, row):
        if (self.stats.first_us, self.stats.last_us) != (row.start, row.end):
            return False
        csv_forward = row.source_side != self.side
        return (self.stats.directions[csv_forward].packets == row.forward
                and self.stats.directions[not csv_forward].packets == row.backward)

    def final_snapshots(self, label, emitted_at_us):
        if self.last_emit_count != self.stats.packets:
            self.append_snapshot("final", emitted_at_us)
        self.snapshots[-1]["final"] = True
        return [{"schema_version": VERSION, "flow_id": self.id, "snapshot_id": index,
                 "label": label, **snapshot} for index, snapshot in enumerate(self.snapshots, 1)]


def extract(packets, labels, core, captured, *, max_flows=10000, max_snapshots=250000,
            on_match=None, schedule=DEFAULT_SCHEDULE):
    """Track full capture-order flows; retain only exact and uncensored label matches."""
    if not captured[0] + IDLE_TIMEOUT_US <= core[0] < core[1] <= captured[1]:
        raise ValueError("core must have 120 seconds of capture context on the left")
    if max_flows <= 0 or max_snapshots <= 0:
        raise ValueError("limits must be positive")
    overlap = overlapping_indices(labels)
    candidates = defaultdict(list)
    outcomes, packet_counts = Counter(), Counter()
    for index, row in enumerate(labels):
        if not core[0] <= row.start < core[1]:
            continue
        exclusion = row.exclusion
        if not exclusion and index in overlap:
            exclusion = "ambiguous_interval"
        if not exclusion and row.end >= captured[1]:
            exclusion = "capture_boundary"
        if exclusion:
            outcomes[exclusion] += 1
        else:
            candidates[row.key].append((index, row))

    active = OrderedDict()
    flow_ends = Counter()
    seen_rows, exact_hits, finished = Counter(), Counter(), {}
    cutoff_keys = set()
    watermark, flow_ids, generated_snapshots = 0, 0, 0

    def close(key, flow, reason):
        nonlocal generated_snapshots
        flow_ends[reason] += 1
        for index, row in candidates.get(key, ()):
            if flow.stats.first_us > row.end or flow.stats.last_us < row.start:
                continue
            seen_rows[index] += 1
            if not flow.matches(row):
                continue
            exact_hits[index] += 1
            if exact_hits[index] > 1:
                finished.pop(index, None)
            else:
                if reason == "idle":
                    generated_snapshots += flow.stats.packets != flow.last_emit_count
                if generated_snapshots > max_snapshots:
                    raise ValueError("snapshot_limit_exceeded")
                finished[index] = (
                    reason, flow.final_snapshots(row.label, watermark) if reason == "idle" else [],
                    flow.side,
                )

    for packet in packets:
        if not captured[0] <= packet.timestamp_us < captured[1]:
            raise ValueError("packet outside declared capture window")
        watermark = max(watermark, packet.timestamp_us)
        while active and watermark - next(iter(active.values())).activity >= IDLE_TIMEOUT_US:
            key, expired = active.popitem(last=False)
            close(key, expired, "idle")
        if packet.key is None:
            packet_counts[packet.status] += 1
            continue
        flow = active.get(packet.key)
        if flow is None:
            if len(active) >= max_flows:
                if packet.key in candidates:
                    cutoff_keys.add(packet.key)
                packet_counts["flow_capacity_rejected"] += 1
                continue
            flow_ids += 1
            flow = Flow(flow_ids, packet, packet.key in candidates, schedule)
            active[packet.key] = flow
        generated_snapshots += flow.observe(packet, watermark)
        if generated_snapshots > max_snapshots:
            raise ValueError("snapshot_limit_exceeded")
        active.move_to_end(packet.key)
        packet_counts["tracked"] += 1

    for key, flow in active.items():
        close(key, flow, "eof")

    snapshots, reasons, label_counts = [], Counter(), Counter()
    for key, bucket in candidates.items():
        for index, row in bucket:
            match = finished.get(index)
            if key in cutoff_keys:
                outcome = "flow_capacity_rejected"
            elif exact_hits[index] > 1 or (match and seen_rows[index] > 1):
                outcome = "ambiguous_observed_flows"
            elif match and match[0] == "idle":
                outcome = "matched"
                snapshots.extend(match[1])
                if on_match is not None:
                    on_match(row, match[1][-1], match[2])
                label_counts[row.label] += 1
                reasons.update(snapshot["trigger"] for snapshot in match[1])
            elif match:
                outcome = "capture_eof"
            elif seen_rows[index]:
                outcome = "flow_interval_or_count_mismatch"
            else:
                outcome = "no_observed_flow"
            outcomes[outcome] += 1
    snapshots.sort(key=lambda snapshot: (snapshot["flow_id"], snapshot["snapshot_id"]))
    return snapshots, {"supported_label_rows": sum(outcomes.values()), "matched_label_rows": outcomes["matched"],
                       "matched_by_label": dict(label_counts), "row_outcomes": dict(outcomes),
                       "capture_packets": dict(packet_counts), "observed_flows": flow_ids,
                       "flow_end_reasons": dict(flow_ends), "capacity_rejected_packets": packet_counts["flow_capacity_rejected"],
                       "snapshot_count": len(snapshots), "snapshot_triggers": dict(reasons),
                       "final_snapshots": sum(snapshot["final"] for snapshot in snapshots)}


def decode_row(fields):
    if len(fields) != len(PACKET_FIELDS):
        raise ValueError("unexpected TShark field count")
    time = epoch_us(fields[0])
    base = classify_packet(fields[:len(FIELDS)])
    if isinstance(base, str):
        return Packet(time, None, status=base)
    key, side = base
    ip_length, ip_header, reserved, tcp_header, flags, udp_length = fields[len(FIELDS):]
    try:
        ip_length, ip_header = int(ip_length), int(ip_header)
        transport = ip_length - ip_header
        if (not 20 <= ip_header <= 60 or ip_header % 4 or reserved not in ("False", "0")
                or not ip_header <= ip_length <= min(int(fields[2]) - 14, 65535)):
            raise ValueError("invalid IPv4 layout")
        if key[0] == 6:
            offset, flags = int(tcp_header), int(flags, 16)
            if not 20 <= offset <= transport or offset % 4:
                raise ValueError("invalid TCP offset")
        else:
            flags = 0
            if transport < 8 or int(udp_length) != transport:
                raise ValueError("invalid UDP length")
    except ValueError:
        return Packet(time, None, status="invalid_header_lengths_or_flags")
    return Packet(time, key, side, ip_length, flags & 255)


def read_pcap(tshark, capture):
    command = [str(tshark), "-n", "-r", str(capture), "-T", "fields", "-E", "occurrence=a"]
    for field in PACKET_FIELDS:
        command.extend(("-e", field))
    with tempfile.TemporaryFile(mode="w+b") as diagnostics:
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=diagnostics,
                              text=True, encoding="utf-8") as process:
            try:
                for line in process.stdout:
                    yield decode_row(line.rstrip("\r\n").split("\t"))
                if process.wait():
                    diagnostics.seek(0)
                    raise ValueError(f"TShark exit {process.returncode}: {diagnostics.read(1000)!r}")
            finally:
                if process.poll() is None:
                    process.kill()


def write_results(output_path, report_path, records, report):
    """Preserve existing files and clear new outputs if either write fails."""
    owned = []
    checksum = hashlib.sha256()
    try:
        with report_path.open("x", encoding="utf-8") as report_file:
            owned.append(report_path)
            with output_path.open("xb") as output:
                owned.append(output_path)
                for record in records:
                    line = (json.dumps(record, allow_nan=False, separators=(",", ":")) + "\n").encode("utf-8")
                    output.write(line)
                    checksum.update(line)
            report["output_sha256"] = checksum.hexdigest()
            json.dump(report, report_file, allow_nan=False, indent=2)
            report_file.write("\n")
    except (OSError, ValueError, TypeError):
        for path in reversed(owned):
            path.unlink(missing_ok=True)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("capture", "labels", "tshark", "output", "report"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--capture-id", required=True)
    parser.add_argument("--core", nargs=2, required=True)
    parser.add_argument("--captured", nargs=2, required=True)
    args = parser.parse_args()
    if args.output.resolve() == args.report.resolve() or args.output.exists() or args.report.exists():
        parser.error("output and report must be new, separate files")
    core, captured = (tuple(map(parse_timestamp, times)) for times in (args.core, args.captured))
    labels, early_exclusions = read_labels(args.labels, args.capture_id, core)
    source = read_pcap(args.tshark, args.capture)
    try:
        snapshots, report = extract(source, labels, core, captured)
    finally:
        source.close()
    all_rows = report["supported_label_rows"] + sum(early_exclusions.values())
    capture_hash = digest(args.capture)
    sample_id = sample_identity(args.capture_id, capture_hash, core)
    report.update({"schema_version": VERSION, "feature_names": FEATURE_NAMES, "capture_id": args.capture_id,
                   "sample_id": sample_id, "capture_sha256": capture_hash, "labels_sha256": digest(args.labels),
                   "captured_utc": args.captured, "core_utc": args.core,
                   "exclusions_before_supported_denominator": dict(early_exclusions),
                   "all_label_rows": all_rows,
                   "match_fraction_all_label_rows": report["matched_label_rows"] / all_rows if all_rows else None})
    records = ({"capture_id": args.capture_id, "sample_id": sample_id, **row} for row in snapshots)
    write_results(args.output, args.report, records, report)
    print(json.dumps(report, allow_nan=False))


if __name__ == "__main__":
    main()

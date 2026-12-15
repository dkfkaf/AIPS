"""Supplementary IoT-23 experiment using complete, exactly partitioned DDoS flows."""
import argparse
from collections import defaultdict
from dataclasses import replace
import json
from pathlib import Path

from tools import ddos_transfer_iot23 as iot
from tools.b0_pcap_join import digest
from tools.ddos_timing import IOT, JOIN, POLICIES, PRIOR, check_sources, trial
from tools.evaluate_snapshot_timing import BUNDLE, load_rows
from tools.flow_feature_preflight import IDLE_TIMEOUT_US
from tools.snapshot_timing import SCHEDULES, final_states, read_packets


def combined_labels(packets, labels):
    """Merge only when every packet for the key belongs to one exact DDoS interval."""
    groups = defaultdict(list)
    for row in labels:
        groups[row.key].append(row)
    candidates = {key: sorted(group, key=lambda r: r.start) for key, group in groups.items()
                  if len(group) > 1 and any(r.forward + r.backward > 1 for r in group)
                  and all(r.label == "DDoS" and not r.exclusion for r in group)}
    by_key = defaultdict(list)
    for packet in packets:
        if packet.key in candidates:
            by_key[packet.key].append(packet)

    merged = []
    for key, group in candidates.items():
        first, stream = group[0], by_key[key]
        idx = 0
        for i, row in enumerate(group):
            if i and not 0 < row.start - group[i - 1].end < IDLE_TIMEOUT_US:
                break
            part = stream[idx:idx + row.forward + row.backward]
            if (row.source_side != first.source_side or not part or part[0].timestamp_us != row.start
                    or part[-1].timestamp_us != row.end
                    or any(not 0 <= b.timestamp_us - a.timestamp_us < IDLE_TIMEOUT_US
                           for a, b in zip(part, part[1:]))):
                break
            fwd = [p.length for p in part if p.side == row.source_side]
            bwd = [p.length for p in part if p.side != row.source_side]
            if (len(fwd), len(bwd), sum(fwd), sum(bwd)) != (
                    row.forward, row.backward, row.forward_ip_bytes, row.backward_ip_bytes):
                break
            idx += len(part)
        else:
            if idx == len(stream):
                merged.append(replace(first, end=group[-1].end, **{
                    field: sum(getattr(r, field) for r in group)
                    for field in ("forward", "backward", "forward_ip_bytes", "backward_ip_bytes")
                }))
    keys = {r.key for r in merged}
    return [r for r in labels if r.key not in keys] + merged, len(merged)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--replay", type=Path, required=True)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--decoded", type=Path)
    source.add_argument("--tshark", type=Path)
    args = parser.parse_args()
    prior = json.loads(PRIOR.read_bytes())
    partitions = prior["replay"]["partitions"]
    receipt = json.loads(JOIN.read_bytes())["external_label_join"]
    check_sources(partitions, receipt)
    capture, truth = IOT / "capture.pcap", IOT / "conn.log.labeled"
    if digest(capture) != iot.CAPTURE_SHA256 or digest(truth) != iot.LABELS_SHA256:
        raise ValueError("unexpected IoT-23 source")
    packets = read_packets(capture, "iot", args.decoded, args.tshark, iot.CAPTURE_SHA256)
    labels, counts, unsupported = iot.read_labels(truth)
    joined, total = combined_labels(packets, labels)
    if not total or len(packets) != iot.EXPECTED_PACKETS:
        raise ValueError("no verified multi-packet data or incomplete capture")
    counts["DDoS"] -= len(labels) - len(joined)
    report = {"merged_flows": total, "segments": len(labels) - len(joined) + total,
              "capture_sha256": iot.CAPTURE_SHA256, "labels_sha256": iot.LABELS_SHA256,
              "prior_sha256": digest(PRIOR), "policies": {}}
    if digest(BUNDLE / "manifest.json") != prior["bundle_sha256"]:
        raise ValueError("B5 settings changed")
    config = json.loads((BUNDLE / "manifest.json").read_bytes())["model_config"]
    args.output.mkdir(parents=True, exist_ok=False)
    for key in POLICIES:
        extra, stats = iot.classify_snapshots(packets, joined, counts, unsupported, schedule=SCHEDULES[key])
        multi = {r["flow_id"]: sum(r["features"][1:3]) for r in extra
                 if r["final"] and r["label"] == "DDoS" and sum(r["features"][1:3]) > 1}
        if len(multi) != total or stats["matched_by_label"] != {"BENIGN": 762, "DDoS": 113 + total}:
            raise ValueError("unexpected final matches")
        if key == "baseline":
            baseline = final_states(extra)
            report["packet_counts"] = sorted(multi.values())
        elif final_states(extra) != baseline:
            raise ValueError("inconsistent final states")
        rows = {part: load_rows(args.replay, samples, key) for part, samples in partitions.items()}
        policy = report["policies"][key] = {}
        for name, selected in (
            ("multi", [r for r in extra if r["flow_id"] in multi]),
            ("all_attacks", [r for r in extra if r["label"] == "DDoS"]),
            ("both", extra),
        ):
            result = trial(rows, rows["train"] + selected, args.output / f"{key}-{name}.txt", config)
            policy[name] = result
            print(key, name, result["validation"]["tp"], result["test"]["tp"], flush=True)
    (args.output / "report.json").write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

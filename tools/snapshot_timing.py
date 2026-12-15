"""Replay four experimental schedules against the same B1 Flow-v1 cohorts."""
import argparse
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
from time import process_time

from tools.b0_dataset_audit import parse_timestamp
from tools.b0_pcap_join import digest, read_labels
from tools.b1_extract_features import DEFAULT_SCHEDULE, SnapshotSchedule, decode_row, extract, read_pcap

MANIFEST = Path("build-b2-work/manifest-2026-11-27.json")
INPUTS = {
    "validation": (Path("build-b2-work/thursday-2026-11-27"), "web-brute-force"),
    "test": (Path("build-b0-work/friday-independent-2026-11-27"), "ddos"),
    "train": (Path("build-b0-work/real-2026-11-24"), "goldeneye"),
}
SCHEDULES = {
    "baseline": DEFAULT_SCHEDULE,
    "A": SnapshotSchedule(1_000_000, 10),
    "B": SnapshotSchedule(500_000, 5),
    "C": SnapshotSchedule(extra_packet=3),
}


def final_states(rows):
    return [(r["flow_id"], r["label"], r["observed_at_us"], r["features"]) for r in rows if r["final"]]


def check_baseline(rows, reference, capture_id, sample_id):
    with reference.open(encoding="utf-8") as stream:
        for row, line in zip(rows, stream, strict=True):
            expected = json.loads(line)
            actual = dict(row, features=list(row["features"]), capture_id=capture_id, sample_id=sample_id)
            if actual != expected:
                raise ValueError(f"B1 mismatch at {reference} Flow {row['flow_id']}")


def read_packets(capture, source, decoded, tshark, expected_hash):
    if decoded is None:
        if digest(capture) != expected_hash:
            raise ValueError(f"capture hash mismatch: {capture}")
        return list(read_pcap(tshark, capture))
    # For cross-OS runs the TShark export and its capture checksum are produced together.
    if (decoded / f"{source}.sha256").read_text().strip() != expected_hash:
        raise ValueError(f"export capture hash mismatch: {source}")
    with (decoded / f"{source}.tsv").open(encoding="utf-8") as stream:
        return [decode_row(line.rstrip("\r\n").split("\t")) for line in stream]


def replay(role, name, entry, output, decoded, tshark):
    source = f"{role}-{name}"
    directory = INPUTS[role][0]
    receipt = json.loads((MANIFEST.parent / entry["report"]).read_bytes())
    reference = MANIFEST.parent / entry["features"]
    labels_path = directory / "labels.csv"
    if digest(labels_path) != receipt["labels_sha256"] or digest(reference) != receipt["output_sha256"]:
        raise ValueError(f"label or reference mismatch: {source}")
    core = tuple(map(parse_timestamp, receipt["core_utc"]))
    window = tuple(map(parse_timestamp, receipt["captured_utc"]))
    labels, _ = read_labels(labels_path, receipt["capture_id"], core)
    packets = read_packets(directory / f"{name}.pcapng", source, decoded, tshark, receipt["capture_sha256"])
    if len(packets) != sum(receipt["capture_packets"].values()):
        raise ValueError(f"frame count mismatch: {source}")
    print(source, len(packets), "frames", flush=True)
    timings = {key: [] for key in SCHEDULES}
    hashes = {}
    order = list(SCHEDULES)
    # Rotate the first policy. Only validation and test are used for CPU comparisons.
    for repeat in range(1 if role == "train" else 3):
        for key in order:
            start = process_time()
            rows, stats = extract(packets, labels, core, window, schedule=SCHEDULES[key])
            timings[key].append(process_time() - start)
            for field in ("capture_packets", "row_outcomes", "matched_by_label", "observed_flows"):
                if stats[field] != receipt[field]:
                    raise ValueError(f"{source} {key} changed {field}")
            if not repeat and key == "baseline":
                check_baseline(rows, reference, receipt["capture_id"], receipt["sample_id"])
                baseline = final_states(rows)
            if final_states(rows) != baseline:
                raise ValueError(f"{source} {key} changed matched final states")
            payload = b"".join((json.dumps(r, allow_nan=False, separators=(",", ":")) + "\n").encode()
                               for r in rows)
            checksum = hashlib.sha256(payload).hexdigest()
            if not repeat:
                hashes[key] = checksum
                with (output / f"{source}-{key}.jsonl").open("xb") as stream:
                    stream.write(payload)
                print(source, key, len(rows), "snapshots", flush=True)
            elif hashes[key] != checksum:
                raise ValueError("non-reproducible extraction")
        order = order[1:] + order[:1]
    return {"source": source, "sample_id": receipt["sample_id"], "frames": len(packets),
            "capture_sha256": receipt["capture_sha256"], "labels_sha256": receipt["labels_sha256"],
            "b1_sha256": receipt["output_sha256"], "sha256": hashes, "extraction_cpu_s": timings}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--tshark", type=Path)
    source.add_argument("--decoded", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    manifest = json.loads(MANIFEST.read_bytes())
    args.output.mkdir(parents=True, exist_ok=False)
    report = {"schedules": {k: asdict(v) for k, v in SCHEDULES.items()}, "partitions": {}}
    for role, (_, attack) in INPUTS.items():
        report["partitions"][role] = [
            replay(role, name, entry, args.output, args.decoded, args.tshark)
            for name, entry in zip(("benign", attack), manifest[role]["samples"], strict=True)
        ]
    (args.output / "replay.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

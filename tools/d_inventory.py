"""Offline D0 survey of frozen A8 rules against the six pinned B2 windows."""
from collections import Counter
from hashlib import file_digest
import json
from pathlib import Path
import subprocess
import sys

SOURCES = {
    "train": Path("build-b0-work/real-2026-11-24"),
    "validation": Path("build-b2-work/thursday-2026-11-27"),
    "test": Path("build-b0-work/friday-independent-2026-11-27"),
}
BASE = Path("rules/a8-baseline.json")


def sha(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def windows(staged=None):
    parts = json.loads(Path("docs/snapshot-timing-2026-12-12.json").read_bytes())["replay"]["partitions"]
    split = Path("build-b2-work/manifest-2026-11-27.json")
    manifest = json.loads(split.read_bytes())
    for group, root in SOURCES.items():
        for pin, entry in zip(parts[group], manifest[group]["samples"], strict=True):
            path = root / (pin["source"].removeprefix(group + "-") + ".pcapng")
            if staged is not None:
                path = staged / (pin["source"] + ".pcapng")
            features = split.parent / entry["features"]
            if sha(path) != pin["capture_sha256"] or sha(features) != pin["b1_sha256"]:
                raise ValueError(f"changed input for {path.name}")
            labels = {}
            with features.open(encoding="utf8") as stream:
                for line in stream:
                    row = json.loads(line)
                    if (row["sample_id"] != pin["sample_id"]
                            or labels.setdefault(row["flow_id"], row["label"]) != row["label"]):
                        raise ValueError("ambiguous reference")
            yield pin, path, labels


def inventory(binary):
    if sha(BASE) != json.loads(Path("docs/c4-evaluation-2026-12-12.json").read_bytes())["rules_sha256"]:
        raise ValueError("baseline rules changed")
    out = {"rules_sha256": sha(BASE), "captures": {}}
    for pin, path, labels in windows():
        row = json.loads(subprocess.check_output([binary, path, BASE]))
        if row["packets_total"] != pin["frames"] or not row["capture_complete"]:
            raise ValueError("incomplete replay")
        out["captures"][pin["source"]] = dict(frames=pin["frames"], flows=row["flows_created"],
            rejected_packets=row["flows_rejected"], labeled_flows=dict(Counter(labels.values())),
            detections=row["detections"])
        print(pin["source"], out["captures"][pin["source"]], flush=True)
    return out


if __name__ == "__main__":
    result = inventory(sys.argv[1])
    with Path(sys.argv[2]).open("x", encoding="utf8") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")

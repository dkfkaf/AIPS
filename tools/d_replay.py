"""Replay fixed development and held-out windows. The engine sees no labels."""
from collections import Counter
import json
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory

from review.replay import analyze, RULES
from tools.d_inventory import BASE, sha, windows


def prepare(folder, inventory):
    for pin, path, labels in windows():
        name = pin["source"]
        target = folder / (name + ".json")
        if target.exists():
            raise ValueError(f"choose a fresh folder for {name}")
        with TemporaryDirectory() as directory:
            copy = Path(directory) / path.name
            shutil.copyfile(path, copy)
            if sha(copy) != pin["capture_sha256"]:
                raise ValueError("capture changed")
            if inventory[name]["detections"]:
                old = analyze(copy, BASE.resolve())
                print(name, "baseline", Counter(a["event"]["sid"] for a in old["alerts"]), flush=True)
                (folder / (name + "-baseline.json")).write_text(json.dumps(old), encoding="utf8")
            run = analyze(copy)
        stats = run["stats"]
        if (not stats or not stats["capture_complete"] or stats["packets_total"] != pin["frames"]
                or stats["flows_created"] != inventory[name]["flows"]
                or stats["detections"] != len(run["alerts"]) or run["rules_sha256"] != sha(RULES)
                or set(run["problems"]) - {"engine_errors"}):
            raise ValueError(f"invalid replay {name}: {run['problems']}")
        with target.open("x", encoding="utf8") as stream:
            json.dump({"run": run, "labels": labels, "pcap_sha256": pin["capture_sha256"]}, stream)
        print(name, len(run["alerts"]), Counter(a["event"]["sid"] for a in run["alerts"]), flush=True)


if __name__ == "__main__":
    directory = Path(sys.argv[1])
    directory.mkdir(exist_ok=True)
    prepare(directory, json.loads(Path(sys.argv[2]).read_bytes())["captures"])

"""Measure asynchronous coverage separately from the lossless C4 experiment."""
import argparse
from collections import defaultdict
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from tools.c4_evaluate import BUNDLE, CAPTURES, MANIFEST, PRIOR, RULE_HASH, RULES, digest, reference


def run(binary, path, address=None):
    command = [binary, "--mode", "pcap", "--input", path, "--rules", RULES, "--log", "-"]
    if address:
        command += ["--ai-mode", "shadow", "--ai-socket", address]
    decisions = sha256()
    scores = defaultdict(dict)
    stats, coverage = {}, {}
    missed = set()
    alerts = set()
    elapsed = []
    start = monotonic()
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        try:
            for line in process.stdout:
                event = json.loads(line)
                kind, key = event["event_type"], event["flow_id"]
                if kind in ("verdict", "alert"):
                    del event["event_id"]
                    decisions.update(json.dumps(event, sort_keys=True).encode())
                elif kind == "ai_verdict":
                    scores[key][event["snapshot_id"]] = event["ai_score"]
                    elapsed.append(event["ipc_us"])
                elif kind == "ai_alert":
                    if key in alerts or event["enforced"]:
                        raise ValueError("duplicate or enforced AI alert")
                    alerts.add(key)
                elif kind in ("ai_error", "ai_skipped"):
                    missed.add(key)
                elif kind == "ai_stats":
                    coverage = event
                elif kind == "stats":
                    stats = event
            if process.wait(timeout=10) or not stats.get("capture_complete"):
                raise ValueError("incomplete Rust replay")
        finally:
            if process.poll() is None:
                process.kill()
    result = {"seconds": monotonic() - start, "rule_digest": decisions.hexdigest(),
              "frames": stats["packets_total"], "detections": stats["detections"]}
    if address:
        for name in ("eligible", "submitted", "completed", "failed", "skipped", "unfinished",
                     "alerts", "duplicates", "backpressure", "busy"):
            result[name] = coverage[name]
        if (len(alerts) != coverage["alerts"] or len(elapsed) != coverage["completed"]
                or coverage["eligible"] != sum(result[k] for k in ("completed", "failed", "skipped", "unfinished"))):
            raise ValueError("inconsistent AI accounting")
        elapsed.sort()
        result["ipc_us"] = {f"p{p}": elapsed[len(elapsed) * p // 100] if elapsed else None
                            for p in (50, 95, 99)}
        result.update(connected_flows=len(scores.keys() | missed), partial=len(scores.keys() & missed),
                      not_evaluated=len(missed - scores.keys()), complete=len(scores.keys() - missed))
    return result, scores


def compare(binary, directory, address):
    pins = json.loads(PRIOR.read_bytes())["replay"]["partitions"]["test"]
    samples = json.loads(MANIFEST.read_bytes())["test"]["samples"]
    threshold = json.loads((BUNDLE / "manifest.json").read_bytes())["threshold"]
    if digest(RULES) != RULE_HASH:
        raise ValueError("different rules")
    report = {}
    for entry, pin in zip(samples, pins, strict=True):
        name = pin["source"].removeprefix("test-")
        expected = reference(entry, pin)
        path = directory / (name + ".pcapng")
        shutil.copyfile(CAPTURES / path.name, path)
        if digest(path) != pin["capture_sha256"]:
            raise ValueError("different capture")
        off, _ = run(binary, path)
        shadow, scores = run(binary, path, address)
        if off["rule_digest"] != shadow["rule_digest"] or off["frames"] != shadow["frames"]:
            raise ValueError("shadow changed packet decisions")
        labeled = {}
        for label in ("BENIGN", "DDoS"):
            group = {k: v for k, v in expected.items() if v[0]["label"] == label}
            complete = sum(set(scores.get(k, {})) == {r["snapshot_id"] for r in refs}
                           for k, refs in group.items())
            missing = sum(k not in scores for k in group)
            labeled[label] = {"total": len(group), "complete": complete, "not_evaluated": missing,
                              "partial": len(group) - complete - missing,
                              "observed_alerts": sum(max(scores.get(k, {}).values(), default=-1) >= threshold
                                                     for k in group)}
        report[name] = {"off": off, "shadow": shadow, "labeled": labeled}
        print(name, json.dumps(report[name]), flush=True)
    return report


@contextmanager
def local_server():
    with TemporaryDirectory() as directory:
        folder = Path(directory)
        address = folder / "ai.sock"
        with subprocess.Popen([sys.executable, "-m", "miniips_ai.server", "--socket", address,
                               "--model-dir", BUNDLE]) as server:
            try:
                deadline = monotonic() + 120
                while not address.exists():
                    if server.poll() is not None or monotonic() >= deadline:
                        raise RuntimeError("C1 startup failed")
                    sleep(.05)
                yield address, server
            finally:
                if server.poll() is None:
                    server.terminate()
                    try:
                        server.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        server.kill()
        if server.returncode or address.exists():
            raise RuntimeError("C1 shutdown failed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    with local_server() as (address, _):
        report = compare(args.binary, address.parent, address)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, allow_nan=False)
        stream.write("\n")


if __name__ == "__main__":
    main()

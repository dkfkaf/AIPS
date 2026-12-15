"""Auditable Friday replay. Never send labels to the engine or fit a threshold here."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import subprocess
import tempfile

from miniips_ai.server import MANIFEST_SHA256, load_model
from tools.ai_protocol import FIELDS, model_input
from tools.b0_pcap_join import digest
from tools.b4_metrics import evaluate

RULES = Path("rules/a8-baseline.json")
RULE_HASH = "09df84f8ff0e4781cfd3a5b8af4656bf323b78fe1ab72a9bda0a3b99c20064b8"
BUNDLE = Path("build-b5-work/lightgbm-flow-v1-b5-1")
CAPTURES = Path("build-b0-work/friday-independent-2026-11-27")
MANIFEST = Path("build-b2-work/manifest-2026-11-27.json")
PRIOR = Path("docs/snapshot-timing-2026-12-12.json")
NAMES = [f["title"] for f in FIELDS]


def metrics(rows, threshold):
    targets = [int(r["attack"]) for r in rows]
    scores = [r["score"] for r in rows]
    rules = [int(r["rule"]) for r in rows]
    ai = evaluate(targets, scores, threshold)
    ai["f1"] = ratio(2 * ai["tp"], 2 * ai["tp"] + ai["fp"] + ai["fn"])

    def binary(predictions):
        point = evaluate(targets, predictions, 1)
        return {k: point[k] for k in ("tp", "fp", "fn", "tn", "precision", "recall", "fpr")}

    rule = binary(rules)
    combined = binary([int(r or s >= threshold) for r, s in zip(rules, scores, strict=True)])
    cells = {truth: dict.fromkeys(("both", "rule_only", "ai_only", "neither"), 0)
             for truth in ("attack", "normal")}
    for target, rule_hit, score in zip(targets, rules, scores, strict=True):
        bucket = ("neither", "ai_only", "rule_only", "both")[rule_hit * 2 + (score >= threshold)]
        cells["attack" if target else "normal"][bucket] += 1
    delta = {key: combined[key] - rule[key] if None not in (combined[key], rule[key]) else None
             for key in ("recall", "fpr", "precision")}
    return {"flows": len(rows), "rule": rule, "ai": ai, "combined": combined, "cells": cells,
            "additional_tp": cells["attack"]["ai_only"], "additional_fp": cells["normal"]["ai_only"],
            "miss_recovery": ratio(cells["attack"]["ai_only"], rule["fn"]), "delta": delta}


def ratio(n, d):
    return n / d if d else None


def reference(entry, pin):
    path = MANIFEST.parent / entry["features"]
    if digest(path) != pin["b1_sha256"]:
        raise ValueError("B1 reference mismatch")
    expected = defaultdict(list)
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            if row["label"] not in ("BENIGN", "DDoS") or row["sample_id"] != pin["sample_id"]:
                raise ValueError("invalid test sample")
            expected[row["flow_id"]].append(row)
    return expected


def verify(row, expected):
    for name in ("flow_id", "snapshot_id", "trigger", "observed_at_us", "emitted_at_us"):
        if row[name] != expected[name]:
            raise ValueError(f"Rust/B1 mismatch in {name} at Flow {row['flow_id']}")
    if model_input(row)["features"] != expected["features"] or set(row["features"]) != set(NAMES):
        raise ValueError(f"Rust/B1 feature mismatch at Flow {row['flow_id']}")


def summarize(stream, expected, scorer):
    """Score all snapshots before joining the exact B1 cohort. No sampling on rule or label."""
    samples, judged, ends = defaultdict(list), [], set()
    totals = Counter()
    for line in stream:
        row = json.loads(line)
        flow_id = row["flow_id"]
        if flow_id in ends:
            raise ValueError("snapshot after end")
        if "end" not in row:
            if row["snapshot_id"] != len(samples[flow_id]) + 1:
                raise ValueError("out of sequence")
            prediction = scorer.predict(model_input(row))
            totals["snapshots"] += 1
            totals["positive_snapshots"] += prediction["suspicious"]
            samples[flow_id].append((row, prediction["score"]))
            continue
        ends.add(flow_id)
        snapshots = samples.pop(flow_id, [])
        if not snapshots or len(snapshots) != row["snapshots"]:
            raise ValueError("incomplete replay")
        totals["flows"] += 1
        totals["rule_flows"] += row["first_rule_us"] is not None
        if flow_id not in expected:
            continue
        refs = expected.pop(flow_id)
        if row["end"] != "expired" or not refs[-1]["final"] or row["last_us"] != refs[-1]["observed_at_us"]:
            raise ValueError("ineligible or incomplete flow")
        for (snapshot, _), ref in zip(snapshots, refs, strict=True):
            verify(snapshot, ref)
        totals["verified_snapshots"] += len(refs)
        early = [s for snap, s in snapshots if snap["emitted_at_us"] < row["last_us"]]
        judged.append({"flow_id": flow_id, "attack": refs[-1]["label"] == "DDoS",
                       "rule": row["first_rule_us"] is not None, "score": max(s for _, s in snapshots),
                       "early_rule": row["first_rule_us"] is not None and row["first_rule_us"] < row["last_us"],
                       "early_score": max(early, default=None), "snapshots": len(refs)})
    if samples or expected:
        raise ValueError("missing flows in replay")
    return judged, dict(totals)


def early_metrics(rows, threshold):
    eligible = [r for r in rows if r["early_score"] is not None]
    return {"opportunities": len(eligible), "no_early_input": len(rows) - len(eligible),
            "rule": sum(r["early_rule"] for r in rows),
            "ai": sum(r["early_score"] >= threshold for r in eligible),
            "ai_only_at_end": sum(r["score"] >= threshold and
                                  (r["early_score"] is None or r["early_score"] < threshold) for r in rows)}


def run(binary, output):
    prior = json.loads(PRIOR.read_bytes())
    declaration = json.loads(MANIFEST.read_bytes())["test"]
    if digest(RULES) != RULE_HASH or prior["bundle_sha256"] != MANIFEST_SHA256:
        raise ValueError("unexpected rule or model version")
    scorer = load_model(BUNDLE)
    threshold = json.loads((BUNDLE / "manifest.json").read_bytes())["threshold"]
    rows = []
    report = {"rules_sha256": RULE_HASH, "manifest_sha256": MANIFEST_SHA256,
              "model": BUNDLE.name, "test": declaration["capture_id"], "captures": {}}
    for entry, pin in zip(declaration["samples"], prior["replay"]["partitions"]["test"], strict=True):
        name = pin["source"].removeprefix("test-")
        capture = CAPTURES / (name + ".pcapng")
        if digest(capture) != pin["capture_sha256"]:
            raise ValueError("unexpected PCAP")
        expected = reference(entry, pin)
        with tempfile.TemporaryFile() as raw:
            proc = subprocess.run([binary, capture, RULES], stdout=raw, stderr=subprocess.PIPE, check=True)
            raw.seek(0)
            judged, totals = summarize(raw, expected, scorer)
        stats = json.loads(proc.stderr)
        if stats["frames"] != pin["frames"] or stats["flows"] != totals["flows"]:
            raise ValueError("incomplete capture replay")
        report["captures"][name] = {**stats, **totals, "labeled": len(judged),
                                    "pcap_sha256": pin["capture_sha256"], "reference_sha256": pin["b1_sha256"]}
        rows.extend(judged)
    report["overall"] = metrics(rows, threshold)
    report["early"] = {label: early_metrics([r for r in rows if r["attack"] == attack], threshold)
                       for label, attack in (("DDoS", True), ("BENIGN", False))}
    with output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, allow_nan=False, indent=2)
        stream.write("\n")
    print(json.dumps(report["overall"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    run(args.binary, args.output)

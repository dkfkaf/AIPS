"""Compare grouped workload and the first 20 reviewed items without counting unknowns as benign."""
from collections import Counter
import json
from pathlib import Path
import sys

from review.cases import group
from review.replay import RULES
from tools.d_inventory import sha

BUDGET = 20


def measure(data):
    run = data["run"]
    alerts = run["alerts"]
    cases = group(alerts)
    labels = {int(k): v for k, v in data["labels"].items()}
    attack = {k for k, label in labels.items() if label != "BENIGN"}
    normal = labels.keys() - attack
    matched = {a["event"]["flow_id"] for a in alerts}
    if sum(len(c["indices"]) for c in cases) != len(alerts):
        raise ValueError("inconsistent grouping")

    def hits(order):
        top = {case["event"]["flow_id"] for case in order[:BUDGET]}
        return len(top & attack)

    def first(order):
        return next((i for i, case in enumerate(order, 1) if case["event"]["flow_id"] in attack), None)

    priority = {"high": 0, "medium": 1, "low": 2}
    latest = sorted(cases, key=lambda c: (-c["last"], int(c["id"])))
    ordered = sorted(latest, key=lambda c: priority[c["level"]])
    if {c["event"]["flow_id"] for c in cases} != matched:
        raise ValueError("grouping changed Flow coverage")
    return {"pcap_sha256": data["pcap_sha256"], "raw": len(alerts), "cases": len(cases),
            "by_sid": dict(sorted(Counter(a["event"]["sid"] for a in alerts).items())),
            "unknown_label_alerts": sum(a["event"]["flow_id"] not in labels for a in alerts),
            "attack_flows": len(attack), "tp": len(matched & attack), "fn": len(attack - matched),
            "normal_flows": len(normal), "fp": len(matched & normal), "tn": len(normal - matched),
            "latest_attack_flows_at_20": hits(latest), "priority_attack_flows_at_20": hits(ordered),
            "latest_first_labeled_attack": first(latest), "priority_first_labeled_attack": first(ordered),
            "unlabeled_in_priority_top_20": sum(c["event"]["flow_id"] not in labels for c in ordered[:BUDGET]),
            "log_bytes": run["bytes"], "warnings": run["problems"]}


def main(directory, output):
    summary = {"rules_sha256": sha(RULES), "budget": BUDGET, "captures": {}}
    for name in ("train-benign", "train-goldeneye", "validation-benign",
                 "validation-web-brute-force", "test-benign", "test-ddos"):
        data = json.loads((directory / (name + ".json")).read_bytes())
        if data["run"]["rules_sha256"] != summary["rules_sha256"]:
            raise ValueError("inconsistent rule set")
        summary["captures"][name] = measure(data)
    with output.open("x", encoding="utf8") as stream:
        json.dump(summary, stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:]))

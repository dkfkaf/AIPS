"""Offline E2/E3 replay from the repository root. Keep only aggregate evidence."""
import argparse
from collections import Counter
import json
from pathlib import Path
import subprocess
import time
from tempfile import TemporaryDirectory

from review.events import read_run
from tools.d_inventory import SOURCES, sha
from tools.e0_compare import MINI, RULES, check
from tools.e1_profile import E0, fingerprint

REVIEW = ["--log-profile", "review"]


def replay(binary, src, folder, args):
    folder.mkdir()
    cmd = [binary, "--mode", "pcap", "--input", src, "--rules", RULES, "--log", "-", *args]
    log = folder / "console.log"
    with log.open("wb") as out, (folder / "diagnostics").open("wb") as err:
        start = time.perf_counter()
        subprocess.run(["/usr/bin/time", "-f", "%U %S %M", "-o", folder / "time", *cmd],
                       check=True, stdout=out, stderr=err, timeout=600)
        elapsed = time.perf_counter() - start
    user, system, rss = map(float, (folder / "time").read_text().split())
    metrics = dict(seconds=round(elapsed, 6), cpu_seconds=round(user + system, 3), peak_rss_kib=int(rss))
    metrics["bytes"] = log.stat().st_size
    return log, metrics


def inspect_review(log, metrics, ref):
    with log.open("rb") as stream:
        run = read_run(stream)
    check(not run["problems"], f"review integrity: {run['problems']}")
    alerts = run["alerts"]
    stats = run["stats"]
    check(stats["packets_total"] == ref["frames"] and stats["actual_drop_packets"] == 0
          and stats["alert_events_written"] == ref["scores"]["aips9"]["raw"]
          and stats["log_profile"] == "review-v1" and not stats["processing_errors"],
          "capture mismatch")
    metrics.update({k: stats[k] for k in ("packets_total", "flows_rejected", "flows_created",
                   "reassembly_rejected", "tcp_peak_memory_bytes", "incomplete_directions",
                   "log_events_written", "log_events_filtered", "alert_events_written")})
    metrics["untracked_alerts"] = sum(a["event"]["flow_id"] is None for a in alerts)
    metrics["packet_sid_sha256"] = fingerprint([(a["event"]["packet_number"], a["event"]["sid"])
                                                 for a in alerts])
    metrics["peak_active"] = stats.get("flows_peak_active")
    return alerts


def compare_full(full, review):
    with review.open("rb") as stream:
        selected = {row["source_event_id"]: row for row in map(json.loads, stream)}
    stats = selected[max(selected)]
    diagnostics = Counter()
    with full.open("rb") as stream:
        for number, line in enumerate(stream, 1):
            if any(kind in line for kind in (b'"event_type":"reassembly_warning"',
                                             b'"event_type":"engine_error"', b'"event_type":"parse_error"')):
                diagnostics[json.loads(line)["reason"]] += 1
            if number not in selected:
                check(b'"event_type":"alert"' not in line, "omitted alert")
                continue
            old, new = json.loads(line), selected.pop(number)
            check(old["event_id"] == new.pop("source_event_id"), "wrong source")
            new.pop("log_profile")
            new["event_id"] = number
            if old["event_type"] == "stats":
                for k in ("log_events_attempted", "log_events_written"):
                    new[k] += new["log_events_filtered"]
                new.pop("log_events_filtered")
                check(new.pop("diagnostics_by_reason") == diagnostics, "diagnostic mismatch")
                new.pop("flows_peak_active", None)
            check(old == new, f"changed event {number}")
    check(not selected and stats["event_id"] == number, "missing events")


def measure(binary, phase, inputs):
    reference = json.loads(E0.read_bytes())
    check(sha(RULES) == reference["setup"]["sha256"][RULES.name], "rules changed")
    report = {"binary_sha256": sha(binary), "rules_sha256": sha(RULES), "captures": {}}
    for name, ref in reversed(reference["captures"].items()):
        group, file = name.split("-", 1)
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = (inputs / (name + ".pcapng") if inputs else SOURCES[group] / (file + ".pcapng"))
            check(sha(src) == ref["sha256"], "capture changed")
            runs = {}
            if phase == "e2":
                full, runs["full"] = replay(binary, src, root / "full", [])
                expected_bytes = ref["process"]["aips9"]["log_bytes"]
                check(runs["full"]["bytes"] == expected_bytes,
                      f"E0 size drift: {runs['full']['bytes']} vs {expected_bytes}")
                log, runs["review"] = replay(binary, src, root / "review", REVIEW)
                inspect_review(log, runs["review"], ref)
                compare_full(full, log)
            else:
                base = REVIEW + ["--max-flows", "20000"]
                def run(key, args):
                    log, runs[key] = replay(binary, src, root / key, base + args)
                    return inspect_review(log, runs[key], ref)

                expected = run("fixed", ["--tcp-memory-bytes", "268435456"])
                alerts = run("grow", ["--tcp-grow"])
                if runs["fixed"]["reassembly_rejected"]:
                    # Preserve mismatches from the constrained control. Verify the entire
                    # output of each alert + receipt against a control without rejections.
                    for part in ("event", "verdict"):
                        changes = Counter(k for a, b in zip(expected, alerts, strict=True)
                                          for k in a[part].keys() | b[part].keys()
                                          if a[part].get(k) != b[part].get(k))
                        runs["fixed"][part + "_field_changes"] = changes
                        allowed = {"event_id", "source_event_id"}
                        if part == "verdict":
                            allowed.add("stream_issues")
                        check(changes.keys() <= allowed, "different decision in limited control")
                    expected = run("fixed512", ["--tcp-memory-bytes", "536870912"])
                    check(not runs["fixed512"]["reassembly_rejected"], "reference still limited")
                check(alerts == expected, "changed alert or receipt")
                check(not runs["grow"]["flows_rejected"] and not runs["grow"]["reassembly_rejected"],
                      "growing profile hit capacity")
                e2 = json.loads(Path("docs/e2-results.json").read_bytes())["captures"][name]["review"]
                check(e2["packet_sid_sha256"] == runs["grow"]["packet_sid_sha256"], "E2 alert drift")
            report["captures"][name] = runs
            print(name, [(k, r["bytes"], r["seconds"], r.get("reassembly_rejected"))
                         for k, r in runs.items()], flush=True)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=["e2", "e3"])
    parser.add_argument("output", type=Path)
    parser.add_argument("--binary", type=Path, default=MINI)
    parser.add_argument("--inputs", type=Path)
    args = parser.parse_args()
    result = measure(args.binary.resolve(), args.phase, args.inputs)
    with args.output.open("x") as output:
        json.dump(result, output, indent=2)
        output.write("\n")

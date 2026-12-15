"""E1 read-only offline study. Aggregate counters only, no packet contents in reports."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory

from tools.d_inventory import sha
from tools.e0_compare import MINI, RULES, check, run_measured, suri_cmd

E0 = Path("docs/e0-comparison-2026-12-13.json")
# (max active flows, idle seconds, TCP buffer MiB). Sensitivity checks, not defaults.
VARIANTS = [(10000, 120, 128), (20000, 120, 128), (20000, 120, 256), (10000, 60, 128)]


def fingerprint(alerts):
    return sha256(json.dumps(sorted(alerts)).encode()).hexdigest()


def inspect_aips(stream):
    counts, sizes, issues = Counter(), Counter(), Counter()
    alerts, waiting = [], {}
    active, excluded = set(), Counter()
    peak = untracked = linked = linked_bytes = 0
    ended = Counter()
    stats = None
    for num, raw in enumerate(stream, 1):
        row = json.loads(raw)
        check(stats is None and row["event_id"] == num, "broken event sequence")
        kind = row["event_type"]
        packet = row.get("packet_number")
        counts[kind] += 1
        sizes[kind] += len(raw)
        if kind in ("verdict", "parse_error"):
            check(packet == counts["verdict"] + counts["parse_error"], "packet index drift")
        if kind == "flow":
            flow_id = row["flow_id"]
            reason = row["reason"]
            if reason == "created":
                check(flow_id not in active, "duplicate flow")
                active.add(flow_id)
                peak = max(len(active), peak)
            else:
                check(reason in ("expired", "eof") and flow_id in active, "invalid flow end")
                active.remove(flow_id)
                ended[reason] += 1
        elif kind == "engine_error":
            check(row["reason"] == "capacity_exceeded", "unexpected engine error")
        elif kind == "reassembly_warning":
            issues[row["reason"]] += 1
        elif kind == "alert":
            alerts.append((packet, row["sid"]))
            untracked += row["flow_id"] is None
            check(waiting.setdefault(packet, row["flow_id"]) == row["flow_id"], "alert conflict")
        elif kind == "verdict":
            if row["flow_id"] is None:
                a = (row["src_ip"], row["src_port"])
                b = (row["dst_ip"], row["dst_port"])
                excluded[row["protocol"], min(a, b), max(a, b)] += 1
            if packet in waiting:
                check(waiting.pop(packet) == row["flow_id"], "wrong receipt")
                linked += 1
                linked_bytes += len(raw)
        elif kind == "stats":
            stats = row
    check(stats and stats["capture_complete"] and not waiting and not active, "unfinished run")
    check(not any(stats[k] for k in ("log_events_failed", "log_events_dropped", "processing_errors"))
          and stats["log_events_written"] == sum(counts.values())
          and stats["alert_events_written"] == len(alerts)
          and counts["verdict"] + counts["parse_error"] == stats["packets_total"]
          and sum(excluded.values()) == counts["engine_error"] == stats["flows_rejected"]
          and ended["expired"] == stats["flows_expired"]
          and ended["eof"] == stats["flows_active_at_finish"]
          and counts["flow"] == 2 * stats["flows_created"], "AIPS accounting mismatch")
    keys = ("packets_total", "flows_created", "flows_expired", "flows_active_at_finish",
            "flows_rejected", "reassembly_rejected", "tcp_peak_memory_bytes",
            "rule_packets_evaluated", "incomplete_directions")
    return {"counts": counts, "bytes": sizes, "total_bytes": sum(sizes.values()),
            "linked_verdicts": linked, "linked_verdict_bytes": linked_bytes,
            "alert_receipt_stats_bytes": sizes["alert"] + linked_bytes + sizes["stats"],
            "excluded_tuple_count": len(excluded), "excluded_once": sum(n == 1 for n in excluded.values()),
            "peak_active": peak, "untracked_alerts": untracked, "warnings": issues,
            "packet_sid_sha256": fingerprint(alerts), **{k: stats[k] for k in keys}}


def inspect_eve(stream):
    counts, sizes, reasons = Counter(), Counter(), Counter()
    alerts = []
    stats = None
    for raw in stream:
        row = json.loads(raw)
        kind = row["event_type"]
        counts[kind] += 1
        sizes[kind] += len(raw)
        if kind == "alert":
            alerts.append((row["pcap_cnt"], row["alert"]["signature_id"]))
        elif kind == "flow":
            reasons[row["flow"]["reason"]] += 1
        elif kind == "stats":
            stats = row["stats"]
    check(stats and stats["detect"]["alert"] == len(alerts), "EVE accounting mismatch")
    flow = stats["flow"]
    if counts["flow"]:
        check(counts["flow"] == flow["total"], "missing flow logs")
    keys = ("total", "active", "tcp_reuse", "memcap", "get_used", "get_used_failed",
            "emerg_mode_entered", "memuse")
    return {"counts": counts, "bytes": sizes, "total_bytes": sum(sizes.values()),
            "flow_end_reason": reasons, "packet_sid_sha256": fingerprint(alerts),
            "packets_total": stats["decoder"]["pkts"], "flow": {k: flow[k] for k in keys},
            "tcp": {k: stats["tcp"][k] for k in ("ssn_memcap_drop", "segment_memcap_drop")}}


def profile(env, source, ref, with_flow, options=None):
    with TemporaryDirectory() as tmp:
        target = Path(tmp)
        if options:
            limit, idle, memory = options
            cmd = [MINI, "--mode", "pcap", "--input", source, "--rules", RULES.resolve(),
                   "--max-flows", str(limit), "--flow-idle-timeout-seconds", str(idle),
                   "--tcp-memory-bytes", str(memory * 1024**2), "--log", "-"]
            log, parse = target / "console.log", inspect_aips
        else:
            root = env / "e0"
            if with_flow:
                config = (root / "offline.yaml").read_text()
                check(config.count("        - alert\n") == 1, "unexpected EVE configuration")
                (target / "offline.yaml").write_text(
                    config.replace("        - alert\n", "        - alert\n        - flow\n"))
                shutil.copyfile(root / "d1.rules", target / "d1.rules")
                root = target
            cmd = suri_cmd(env, root, "suri9", target, source)
            log, parse = target / "eve.json", inspect_eve
        resources = run_measured(cmd, target)
        with log.open("rb") as stream:
            result = parse(stream)
        check(result["packets_total"] == ref["frames"], "incomplete capture")
        check(result["counts"]["alert"] == ref["scores"]["aips9"]["raw"], "alerts changed")
        if options:
            result["settings"] = dict(zip(("max_flows", "idle_seconds", "tcp_mib"), options))
        result["peak_rss_kib"] = resources["peak_rss_kib"]
        return result


def study(env, inputs):
    e0 = json.loads(E0.read_bytes())
    for path in (MINI, RULES, Path(shutil.which("suricata")), env / "e0/offline.yaml",
                 env / "e0/d1.rules", env / "et/rules/classification.config"):
        check(sha(path) == e0["setup"]["sha256"][path.name], f"not the E0 artifact: {path.name}")
    results = {"e0_sha256": sha(E0), "captures": {}}
    for name in ("test-ddos", "test-benign"):
        ref = e0["captures"][name]
        source = inputs / (name + ".pcapng")
        check(sha(source) == ref["sha256"], "capture differs from E0")
        runs = {}
        for settings in (VARIANTS if name == "test-ddos" else VARIANTS[:1]):
            key = "aips-" + "-".join(map(str, settings))
            runs[key] = profile(env, source, ref, False, settings)
            print(name, key, runs[key]["flows_rejected"], runs[key]["reassembly_rejected"], flush=True)
        for flow in (False, True):
            key = "suri-flow" if flow else "suri"
            runs[key] = profile(env, source, ref, flow)
            check(bool(runs[key]["counts"]["flow"]) == flow, "wrong EVE output types")
            print(name, key, runs[key]["counts"], flush=True)
        check(len({x["packet_sid_sha256"] for x in runs.values()}) == 1, "packet/SID drift")
        baseline = runs["aips-10000-120-128"]
        check(baseline["total_bytes"] == ref["process"]["aips9"]["log_bytes"]
              and baseline["flows_rejected"] == ref["process"]["aips9"]["rejected"],
              "AIPS differs from E0")
        results["captures"][name] = runs
    return results


if __name__ == "__main__":
    import sys
    result = study(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
    with Path(sys.argv[3]).open("x") as out:
        json.dump(result, out, indent=2)
        out.write("\n")

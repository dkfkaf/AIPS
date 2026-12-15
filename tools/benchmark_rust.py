"""Linux offline throughput controls and real C1 integration. No packet injection."""
import argparse
from collections import Counter
import json
import math
import os
from pathlib import Path
import platform
import shutil
import signal
from statistics import median
import subprocess
from tempfile import TemporaryFile
from time import perf_counter, perf_counter_ns

from miniips_ai import server as service
from tools.c4_evaluate import BUNDLE, CAPTURES, MANIFEST_SHA256, RULE_HASH, RULES, digest
from tools.c4_runtime import local_server

BASELINE = Path("docs/c4-evaluation-2026-12-12.json")
MODES = ("no_rules", "core", "off", "shadow", "alert")
AI = ("shadow", "alert")
COUNTERS = ("packets_total", "packets_parsed", "flows_created", "flows_rejected", "detections",
            "tcp_peak_memory_bytes", "rule_peak_state_bytes", "reassembly_rejected")


def percentiles(values):
    ordered = sorted(values)
    return {f"p{p}": ordered[math.ceil(len(ordered) * p / 100) - 1] if ordered else None
            for p in (50, 95, 99)}


def service_usage(pid):
    proc = Path("/proc") / str(pid)
    fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    ticks = int(fields[11]) + int(fields[12])
    status = (proc / "status").read_text().splitlines()
    rss = next(int(line.split()[1]) for line in status if line.startswith("VmRSS:"))
    return ticks / os.sysconf("SC_CLK_TCK"), rss


def profile_server():
    """Time the actual C1 functions locally, excluding socket I/O and the event loop."""
    scorer = service.load_model(BUNDLE)
    frame = service.encode(json.loads(Path("protocol/ai.examples.json").read_bytes())["request"])

    class TimedScorer:
        def predict(self, request):
            start = perf_counter_ns()
            result = scorer.predict(request)
            self.elapsed = perf_counter_ns() - start
            return result

    timed = TimedScorer()
    samples = {"request": [], "predict": [], "reply_and_conversion": [], "total": []}
    for i in range(2100):
        start = perf_counter_ns()
        request = service.ipc.parse_request(frame)
        parsed = perf_counter_ns()
        response = service.respond(request, timed)
        end = perf_counter_ns()
        if json.loads(response)["status"] != "ok":
            raise ValueError("scoring failed")
        if i >= 100:
            samples["request"].append(parsed - start)
            samples["predict"].append(timed.elapsed)
            samples["reply_and_conversion"].append(end - parsed - timed.elapsed)
            samples["total"].append(end - start)
    return {key: {**percentiles([round(t / 1000, 2) for t in values]),
                  "share_pct": round(100 * sum(values) / sum(samples["total"]), 2)}
            for key, values in samples.items()}


def read_log(stream, mode, expected):
    """Parse AI events and summary only, after timing has stopped."""
    ipc, total, outside = [], [], []
    scored, missed, alerts = set(), set(), set()
    reasons = Counter()
    stats = ai = None
    lines = 0
    for lines, raw in enumerate(stream, 1):
        if b'"event_type":"ai_' not in raw and b'"event_type":"stats"' not in raw:
            continue
        event = json.loads(raw)
        kind, key = event["event_type"], event["flow_id"]
        if event["enforced"]:
            raise ValueError("unexpected enforcement")
        if kind == "stats":
            stats = event
        elif kind == "ai_stats":
            ai = event
        elif kind == "ai_verdict":
            duration, exchange = event["client_us"], event["ipc_us"]
            if duration < exchange:
                raise ValueError("invalid client timing")
            scored.add(key)
            ipc.append(exchange)
            total.append(duration)
            outside.append(duration - exchange)
        elif kind == "ai_alert":
            if key in alerts or event["action"] != ("alert" if mode == "alert" else "observe"):
                raise ValueError("wrong alert policy")
            alerts.add(key)
        elif kind in ("ai_skipped", "ai_error"):
            missed.add(key)
            reasons[event["reason"]] += 1
    if not stats or stats["log_events_written"] != lines or stats["event_id"] != lines:
        raise ValueError("incomplete JSONL")
    if mode not in AI:
        if ai or scored or missed or alerts:
            raise ValueError("AI in off mode")
        return stats, {}
    keys = ("eligible", "submitted", "completed", "skipped", "failed", "unfinished",
            "busy", "backpressure", "alerts", "duplicates")
    if (not ai or ai["ai_mode"] != mode or ai["eligible"] != expected["snapshots"]
            or ai["submitted"] + ai["skipped"] != ai["eligible"]
            or ai["completed"] + ai["failed"] + ai["unfinished"] != ai["submitted"]
            or ai["completed"] != len(total) or ai["alerts"] != len(alerts)
            or sum(reasons.values()) + len(total) != ai["eligible"]
            or reasons["flow_pending"] != ai["busy"] or reasons["backpressure"] != ai["backpressure"]
            or len(scored | missed) != expected["flows"]):
        raise ValueError("inconsistent AI counts")
    result = {key: ai[key] for key in keys}
    result.update(reasons=dict(reasons), complete_flows=len(scored - missed),
                  partial_flows=len(scored & missed), missed_flows=len(missed - scored),
                  ipc_us=percentiles(ipc), client_us=percentiles(total),
                  outside_ipc_us=percentiles(outside))
    return stats, result


def timed_run(command, output, directory):
    usage = directory / "usage.txt"
    start = perf_counter()
    with subprocess.Popen(["/usr/bin/time", "-o", usage, "-f", "%U %S %M", "--", *command],
                          stdout=output, stderr=subprocess.PIPE, start_new_session=True) as child:
        try:
            _, errors = child.communicate(timeout=180)
        except BaseException:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGKILL)
            raise
    seconds = perf_counter() - start
    if child.returncode:
        raise RuntimeError(errors.decode(errors="replace")[-1000:])
    user, system, peak = usage.read_text().split()
    return seconds, float(user) + float(system), int(peak)


def trial(folder, address, server, name, mode, expected):
    path = address.parent / (name + ".pcapng")
    core = mode in ("core", "no_rules")
    if core:
        command = [folder / "examples/bench_engine", path]
    else:
        command = [folder / "miniips", "--mode", "pcap", "--input", path, "--log", "-", "--rules"]
    if mode != "no_rules":
        command.append(RULES)
    if mode in AI:
        command += ["--ai-mode", mode, "--ai-socket", address]
    with TemporaryFile(dir=address.parent) as output:
        before, idle = service_usage(server.pid)
        seconds, cpu, peak = timed_run(command, output, address.parent)
        after, rss = service_usage(server.pid)
        size = output.tell()
        output.seek(0)
        stats, ai = (json.load(output), {}) if core else read_log(output, mode, expected)
    if (not stats["capture_complete"] or stats["processing_errors"]
            or stats["rules_enabled"] != (mode != "no_rules")
            or stats["packets_total"] != expected["frames"]
            or stats["flows_created"] != expected["flows"]
            or stats["flows_rejected"] != expected["rejected"]
            or stats["detections"] != expected["detections"]):
        raise ValueError("engine counters changed")
    row = {key: stats[key] for key in COUNTERS}
    row.update(seconds=round(seconds, 6), pps=round(stats["packets_total"] / seconds),
               rust_cpu_pct=round(100 * cpu / seconds, 2), rust_peak_kib=peak,
               server_cpu_pct=round(100 * (after - before) / seconds, 2),
               server_before_kib=idle, server_after_kib=rss,
               jsonl_bytes=0 if core else size, peak_flows=stats.get("peak_flows"))
    if ai:
        ai.update(completed_per_s=round(ai["completed"] / seconds, 1),
                  skipped_pct=round(100 * ai["skipped"] / ai["eligible"], 3))
        row["ai"] = ai
    return row


def benchmark(folder, repeats, journal):
    baseline = json.loads(BASELINE.read_bytes())
    if (digest(RULES) != RULE_HASH or baseline["rules_sha256"] != RULE_HASH
            or baseline["manifest_sha256"] != MANIFEST_SHA256):
        raise ValueError("C4 inputs changed")
    cpu = next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
               if line.startswith("model name"))
    report = {"kernel": platform.release(), "cpu": cpu, "cpus": len(os.sched_getaffinity(0)),
              "python": platform.python_version(), "binary_sha256": digest(folder / "miniips"),
              "core_sha256": digest(folder / "examples/bench_engine"), "c4_sha256": digest(BASELINE),
              "repeats": repeats, "warmups_excluded": 1, "captures": {}}
    with local_server() as (address, server):
        for name in ("benign", "ddos"):
            expected = baseline["captures"][name]
            path = address.parent / (name + ".pcapng")
            shutil.copyfile(CAPTURES / path.name, path)
            if digest(path) != expected["pcap_sha256"]:
                raise ValueError("unexpected PCAP")
            results = {mode: [] for mode in MODES}
            for index in range(repeats + 1):
                for mode in MODES[index % len(MODES):] + MODES[:index % len(MODES)]:
                    row = trial(folder, address, server, name, mode, expected)
                    print(name, index, mode, row["pps"], row.get("ai", {}).get("skipped_pct"), flush=True)
                    if index:
                        results[mode].append(row)
                        print(json.dumps({"capture": name, "trial": index, "mode": mode, **row}),
                              file=journal, flush=True)
            report["captures"][name] = {
                mode: {"median_pps": median(r["pps"] for r in rows), "runs": rows}
                for mode, rows in results.items()}
    report["service_probe_us"] = profile_server()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--repeats", type=int, default=3)
    args = parser.parse_args()
    if args.output.exists() or args.repeats < 1:
        parser.error("choose a new report and at least one repetition")
    journal = args.output.with_suffix(args.output.suffix + ".partial")
    with journal.open("x", encoding="utf-8") as stream:
        result = benchmark(args.release, args.repeats, stream)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, allow_nan=False)
        stream.write("\n")
    journal.unlink()


if __name__ == "__main__":
    main()

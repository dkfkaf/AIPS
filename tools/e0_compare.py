"""E0: offline, same-capture Suricata/AIPS comparison. Run from the repo root."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

from tools.d_inventory import sha

RULES = Path("rules/d1-review.json")
MINI = Path("build-rust-work/target/release/miniips").resolve()
BENCH = Path("build-perf-work/target/release/examples/bench_engine").resolve()
D4 = Path("docs/d1-d4-review-2026-12-13.json")
PROFILES = ("aips9", "suri9", "etopen")


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def equivalents():
    """Only the fixed packet-level D1 subset. Do not silently weaken a new rule."""
    rows = json.loads(RULES.read_bytes())["rules"]
    result = []
    for row in rows:
        keys = set(row) - {"sid", "enabled", "priority", "protocol", "action", "scope",
                           "message", "content"}
        check(row["enabled"] and row["protocol"] == "tcp" and row["scope"] == "packet"
              and row["action"] == "alert" and keys in ({"src_port"}, {"dst_port"}),
              "only supports the frozen D1 packet rules")
        src, dst = row.get("src_port", "any"), row.get("dst_port", "any")
        sid = row["sid"]
        pattern = row["content"].encode("ascii").hex(" ")
        result.append(f'alert tcp any {src} -> any {dst} (msg:"D1 {sid}"; '
                      f'flow:no_stream; content:"|{pattern}|"; sid:{sid}; rev:1;)')
    check(len(result) == 9, "expected D1 rules")
    return "\n".join(result) + "\n"


def config(base, output):
    # Keep the packaged decoders, protocol configuration, HOME_NET and limits.
    text = (base / "suricata.yaml").read_text()
    start = text.index("\noutputs:\n")
    end = text.index("\nlogging:", start)
    section = """
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert
        - stats:
            totals: yes
            threads: no
logging:
  default-log-level: info
  outputs:
    - console:
        enabled: yes
"""
    rest = re.search(r"\n[a-z][\w-]*:", text[end + 1:])
    check(rest is not None, "unexpected packaged configuration")
    output.write_text(text[:start] + section + text[end + 1 + rest.start():])


def suri_cmd(env, root, profile, folder, cap):
    base = env / "pkg/etc/suricata"
    rules = env / "et/rules/suricata.rules" if profile == "etopen" else root / "d1.rules"
    cmd = ["suricata", "-c", root / "offline.yaml", "-l", folder, "-S", rules,
           "--runmode", "single", "-k", "none", "--set", "unix-command.enabled=no",
           "--set", "classification-file=" + str(env / "et/rules/classification.config"),
           "--set", "threshold-file=" + str(base / "threshold.config"),
           "--set", "reference-config-file=" + str(base / "reference.config")]
    return cmd + ["-r", cap]


def run_measured(args, folder):
    with (folder / "console.log").open("wb") as log, (folder / "diagnostics.log").open("wb") as err:
        start = time.perf_counter()
        subprocess.run(["/usr/bin/time", "-f", "%U %S %M", "-o", folder / "time", *args],
                       check=True, timeout=600, stdout=log, stderr=err if args[0] == MINI else subprocess.STDOUT)
        elapsed = time.perf_counter() - start
    user, sys, rss = map(float, (folder / "time").read_text().split())
    return {"seconds": round(elapsed, 6), "cpu_seconds": round(user + sys, 3),
            "cpu_percent": round(100 * (user + sys) / elapsed, 2), "peak_rss_kib": int(rss)}

def captures(env):
    parts = json.loads(Path("docs/snapshot-timing-2026-12-12.json").read_bytes())["replay"]["partitions"]
    for group in ("test", "train", "validation"):
        for pin in reversed(parts[group]):
            capture = env / "inputs" / (pin["source"] + ".pcapng")
            check(sha(capture) == pin["capture_sha256"], "changed capture")
            yield pin, capture


def execute(env, root):
    root.mkdir(mode=0o700)
    config(env / "pkg/etc/suricata", root / "offline.yaml")
    (root / "d1.rules").write_text(equivalents())
    ref = json.loads(D4.read_bytes())
    check(sha(RULES) == ref["rules_sha256"], "D1 changed")
    et = env / "et/rules/suricata.rules"
    meta = {"version": subprocess.check_output(["suricata", "-V"], text=True).strip(),
            "sha256": {p.name: sha(p) for p in (Path(shutil.which("suricata")), et,
                env / "et/rules/classification.config", root / "offline.yaml", root / "d1.rules",
                MINI, BENCH, RULES)}, "trials": 1}
    (root / "meta.json").write_text(json.dumps(meta, indent=2))
    for pin, capture in captures(env):
        name = pin["source"]
        folder = root / name
        folder.mkdir()
        for profile in PROFILES:
            target = folder / f"{profile}-0"
            target.mkdir()
            if profile == "aips9":
                args = [MINI, "--mode", "pcap", "--input", capture, "--rules", RULES.resolve(),
                        "--log", "-"]
            else:
                args = suri_cmd(env, root, profile, target, capture)
            result = run_measured(args, target)
            if profile == "aips9":
                log = target / "console.log"
                with log.open("rb") as stream:
                    stream.seek(max(log.stat().st_size - 65536, 0))
                    stats = json.loads(stream.readlines()[-1])
                check(stats["capture_complete"] and stats["packets_total"] == pin["frames"]
                      and stats["alert_events_written"] == ref["captures"][name]["raw"]
                      and not stats["log_events_failed"] and not stats["log_events_dropped"],
                      f"incomplete MiniIPS {name}")
                result.update(alerts=stats["alert_events_written"], rejected=stats["flows_rejected"])
            else:
                log = target / "eve.json"
                stats = None
                count = 0
                with log.open() as stream:
                    for line in stream:
                        row = json.loads(line)
                        if row["event_type"] == "stats":
                            stats = row["stats"]
                        elif row["event_type"] == "alert":
                            count += 1
                check(stats and stats["decoder"]["pkts"] == pin["frames"] and
                      stats["detect"]["alert"] == count, f"incomplete Suricata {name}")
                console = (target / "console.log").read_text()
                loaded = re.search(r"(\d+) rules successfully loaded, 0 rules failed", console)
                check(loaded and int(loaded[1]) > 0, "rule load error")
                result["rules_loaded"] = int(loaded[1])
                play = re.search(r"time elapsed ([\d.]+)s", console)
                result.update(play_seconds=float(play[1]) if play else None, alerts=count,
                              queue_overflow=stats["detect"].get("alert_queue_overflow", 0))
            result.update(log_bytes=log.stat().st_size, fps=round(pin["frames"] / result["seconds"]))
            (target / "result.json").write_text(json.dumps(result))
            print(name, profile, result["alerts"], result["seconds"], flush=True)


if __name__ == "__main__":
    base = Path(os.environ["E"])
    execute(base, base / "e0")

"""Three paired, single-worker, nine-rule replays without per-packet/event output."""
import json
import os
from pathlib import Path
from statistics import median

from tools.e0_compare import BENCH, RULES, captures, check, run_measured, sha, suri_cmd

REPEATS = 3


def measure(env, root):
    prior = env / "e0"
    meta = json.loads((prior / "meta.json").read_bytes())
    root.mkdir(mode=0o700)
    config = (prior / "offline.yaml").read_text()
    check(config.count("        - alert\n") == 1, "unexpected EVE output")
    (root / "offline.yaml").write_text(config.replace("        - alert\n", ""))
    (root / "d1.rules").write_bytes((prior / "d1.rules").read_bytes())
    for f in (BENCH, RULES, root / "d1.rules"):
        check(sha(f) == meta["sha256"][f.name], "benchmark input changed")
    report = {"repeat": REPEATS, "captures": {}}
    for index, (pin, capture) in enumerate(captures(env)):
        name = pin["source"]
        runs = {"aips9": [], "suri9": []}
        expected = {p: json.loads((prior / name / f"{p}-0/result.json").read_bytes())["alerts"]
                    for p in runs}
        for trial in range(REPEATS):
            order = list(runs) if (trial + index) % 2 == 0 else list(reversed(runs))
            for p in order:
                target = root / f"{name}-{p}-{trial}"
                target.mkdir()
                if p == "aips9":
                    result = run_measured([BENCH, capture, RULES], target)
                    stats = json.loads((target / "console.log").read_bytes())
                    frames, alerts = stats["packets_total"], stats["detections"]
                    check(stats["capture_complete"] and not stats["processing_errors"], "AIPS replay")
                else:
                    result = run_measured(suri_cmd(env, root, p, target, capture), target)
                    with (target / "eve.json").open() as stream:
                        stats = [json.loads(line)["stats"] for line in stream][-1]
                    frames, alerts = stats["decoder"]["pkts"], stats["detect"]["alert"]
                check(frames == pin["frames"] and alerts == expected[p], f"inconsistent {name} {p}")
                runs[p].append(result)
        report["captures"][name] = {"frames": frames, "trials": runs,
            "medians": {p: {k: median(t[k] for t in trials) for k in trials[0]} for p, trials in runs.items()}}
        print(name, report["captures"][name]["medians"], flush=True)
    total = sum(row["frames"] for row in report["captures"].values())
    report["frames"] = total
    report["summary"] = {}
    for p in ("aips9", "suri9"):
        rows = [row["medians"][p] for row in report["captures"].values()]
        seconds = sum(row["seconds"] for row in rows)
        cpu = sum(row["cpu_seconds"] for row in rows)
        report["summary"][p] = {"fps": round(total/seconds), "seconds": round(seconds, 6),
                                "cpu_seconds": round(cpu, 3), "cpu_percent": round(100*cpu/seconds, 2),
                                "peak_rss_kib": max(row["peak_rss_kib"] for row in rows)}
    return report


if __name__ == "__main__":
    base = Path(os.environ["E"])
    results = measure(base, base / "bench")
    with Path("build-e0-work/bench.json").open("x") as out:
        json.dump(results, out, indent=2)
        out.write("\n")
    print(results["summary"])

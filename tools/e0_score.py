"""Join only verified original packets to the pinned B1 references. No addresses in reports."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import os
from pathlib import Path

from tools.d_inventory import windows
from tools.e0_compare import D4, PROFILES, check

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def same_packet(alert, verdict):
    if alert.get("pcap_cnt") != verdict.get("packet_number"):
        return False
    stamp = datetime.fromisoformat(alert["timestamp"])
    if stamp.tzinfo is None:
        return False
    delta = stamp - EPOCH
    us = (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds
    if us != verdict.get("timestamp_us") or alert.get("proto", "").lower() != verdict.get("protocol"):
        return False
    src = (alert.get("src_ip"), alert.get("src_port"))
    dst = (alert.get("dest_ip"), alert.get("dest_port"))
    a = (verdict.get("src_ip"), verdict.get("src_port"))
    b = (verdict.get("dst_ip"), verdict.get("dst_port"))
    return (src, dst) in ((a, b), (b, a))


def measure(records, labels):
    attacks = {i for i, label in labels.items() if label != "BENIGN"}
    benign = labels.keys() - attacks
    matched = {flow for _, _, flow, _ in records if flow in labels}
    by_sid = {}
    groups = defaultdict(list)
    for packet, sid, flow, category in records:
        groups[sid].append((flow, category))
    for sid, rows in sorted(groups.items()):
        flows = {flow for flow, _ in rows}
        by_sid[sid] = dict(alerts=len(rows), attack=len(flows & attacks), benign=len(flows & benign),
                           unknown=sum(flow not in labels for flow, _ in rows), category=rows[0][1])
    return dict(raw=len(records), tp=len(matched & attacks), fp=len(matched & benign),
                fn=len(attacks - matched), tn=len(benign - matched),
                unknown_label_alerts=sum(f not in labels for _, _, f, _ in records), by_sid=by_sid)


def compare(folder, labels, frames, reference):
    by_packet = defaultdict(list)
    data = {p: [] for p in PROFILES}
    reasons = {p: Counter() for p in PROFILES[1:]}
    times = {p: json.loads((folder / (p + "-0/result.json")).read_bytes()) for p in PROFILES}
    for p in PROFILES[1:]:
        with (folder / (p + "-0/eve.json")).open() as stream:
            for line in stream:
                row = json.loads(line)
                if row["event_type"] != "alert":
                    continue
                cnt = row.get("pcap_cnt")
                if type(cnt) is int and 1 <= cnt <= frames:
                    by_packet[cnt].append((p, row))
                else:
                    reasons[p]["no_original_packet"] += 1
                    data[p].append((None, row["alert"]["signature_id"], None,
                                    row["alert"].get("category")))
    seen = skipped = 0
    with (folder / "aips9-0/console.log").open("rb") as stream:
        for line in stream:
            if b'"event_type":"alert"' in line:
                row = json.loads(line)
                data["aips9"].append((row["packet_number"], row["sid"], row["flow_id"], "D1"))
            elif b'"event_type":"verdict"' in line or b'"event_type":"parse_error"' in line:
                seen += 1
                row = json.loads(line)
                packet = row["packet_number"]
                check(seen == packet, "packet index drift")
                skipped += row["event_type"] == "parse_error"
                for p, eve in by_packet.pop(packet, []):
                    flow = None
                    if row["event_type"] == "parse_error":
                        reasons[p]["unsupported_packet"] += 1
                    elif not same_packet(eve, row):
                        reasons[p]["tuple_or_time_mismatch"] += 1
                    else:
                        flow = row.get("flow_id")
                        if flow is None:
                            reasons[p]["no_aips_flow"] += 1
                        elif flow not in labels:
                            reasons[p]["no_reference_label"] += 1
                    data[p].append((seen, eve["alert"]["signature_id"], flow,
                                    eve["alert"].get("category")))
    check(seen == frames and not by_packet, "missing packet verdicts")
    scores = {p: measure(data[p], labels) for p in PROFILES}
    for p in PROFILES:
        check(times[p]["alerts"] == scores[p]["raw"], "alert mismatch")
        if p in reasons:
            check(scores[p]["unknown_label_alerts"] == sum(reasons[p].values()), "lost alerts")
    for k in ("raw", "tp", "fp", "fn", "tn", "unknown_label_alerts"):
        check(scores["aips9"][k] == reference[k], "D4 reference mismatch: " + k)
    a, b = (Counter((packet, sid) for packet, sid, _, _ in data[p]) for p in PROFILES[:2])
    return {"frames": frames, "skipped": skipped, "sha256": reference["pcap_sha256"], "scores": scores,
            "mapping_gaps": reasons, "process": times,
            "same_packet_sid": sum((a & b).values()), "aips_only": sum((a - b).values()),
            "suri_only": sum((b - a).values())}


def report(env, root):
    output = {"setup": json.loads((root / "meta.json").read_bytes()), "captures": {}}
    reference = json.loads(D4.read_bytes())["captures"]
    for pin, _, labels in windows(env / "inputs"):
        name = pin["source"]
        ref = reference[name]
        check(ref["pcap_sha256"] == pin["capture_sha256"], "D4 capture mismatch")
        result = compare(root / name, labels, pin["frames"], ref)
        output["captures"][name] = result
        print(name, result["same_packet_sid"], result["mapping_gaps"], flush=True)
    output["totals"] = {
        profile: {k: sum(c["scores"][profile][k] for c in output["captures"].values())
                  for k in ("raw", "tp", "fp", "fn", "tn", "unknown_label_alerts")}
        for profile in PROFILES
    }
    return output


if __name__ == "__main__":
    base = Path(os.environ["E"])
    summary = report(base, base / "e0")
    print(summary["totals"])
    with Path("build-e0-work/scores.json").open("x") as out:
        json.dump(summary, out, ensure_ascii=False, indent=2)
        out.write("\n")

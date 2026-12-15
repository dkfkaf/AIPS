"""Read one finalized A5 run. Keep evidence, never treat a verdict as a second alert."""
from collections import Counter
from hashlib import sha256
import json
from math import isfinite

MAX_LINE = 65_536
MAX_ALERTS = 100_000


def finite_number(number):
    value = float(number)
    if not isfinite(value):
        raise ValueError("invalid JSON number")
    return value


def positive(value):
    return type(value) is int and 0 < value < 2**53


def valid_alert(row):
    return (row.get("action") in ("alert", "drop") and positive(row.get("sid"))
            and positive(row.get("packet_number")) and isinstance(row.get("message"), str)
            and (row.get("flow_id") is None or positive(row["flow_id"]))
            and (row.get("timestamp_us") is None or type(row["timestamp_us"]) is int)
            and all(row.get(k) is None or isinstance(row[k], str)
                    for k in ("direction", "src_ip", "dst_ip", "protocol"))
            and all(row.get(k) is None or type(row[k]) is int for k in ("src_port", "dst_port")))


def outcome(alert, verdict):
    if not verdict:
        return "unknown"
    if alert["mode"] != "inline":
        return {"drop": "simulated", "allow": "observe"}.get(verdict.get("action"), "unknown")
    if (verdict.get("verdict_attempted") is not True or verdict.get("verdict_sent") is not True
            or verdict.get("enforced") is not True or verdict.get("fallback") is not False):
        return "unknown"
    return {"drop": "blocked", "allow": "allowed"}.get(verdict.get("action"), "unknown")


def read_run(stream):
    digest = sha256()
    problems = Counter()
    alerts, pending = [], {}
    last = source_id = capacity_errors = 0
    review = None
    mode = stats = previous = None
    while raw := stream.readline(MAX_LINE + 1):
        if len(raw) > MAX_LINE:
            raise ValueError("AIPS 로그 한 줄의 최대 길이를 초과했습니다.")
        digest.update(raw)
        if not raw.endswith(b"\n"):
            problems["truncated"] += 1
            break
        try:
            row = json.loads(raw.decode("utf-8"), parse_constant=finite_number, parse_float=finite_number)
        except (ValueError, RecursionError):
            problems["malformed"] += 1
            continue
        if (not isinstance(row, dict) or row.get("schema_version") != 1 or not positive(row.get("event_id"))
                or not isinstance(row.get("event_type"), str)):
            problems["malformed"] += 1
            continue
        eid = row["event_id"]
        if eid == last and raw == previous:
            problems["duplicate"] += 1
            continue
        if eid <= last or stats is not None:
            raise ValueError("실행 기록이 섞였거나 이벤트 번호가 역전됐습니다. 실행 한 건씩 열어 주세요.")
        if row.get("mode") not in ("pcap", "live", "inline") or (mode and mode != row["mode"]):
            raise ValueError("지원하지 않거나 서로 다른 실행 모드가 섞인 기록입니다.")
        if eid > last + 1:
            problems["missing_ids"] += eid - last - 1
        compact = row.get("log_profile") == "review-v1"
        if (review is not None and review != compact) or (not compact and row.get("log_profile") is not None):
            raise ValueError("서로 다른 로그 형식이 섞였거나 지원하지 않는 형식입니다.")
        review = compact
        if compact:
            source = row.get("source_event_id")
            if row["mode"] != "pcap" or not positive(source) or source <= source_id or source < eid:
                raise ValueError("검토용 로그의 원본 이벤트 번호를 확인하세요.")
            source_id = source
        previous, last, mode = raw, eid, row["mode"]
        kind, packet = row.get("event_type"), row.get("packet_number")
        if kind == "alert":
            if not valid_alert(row):
                problems["invalid_alert"] += 1
                continue
            if len(alerts) >= MAX_ALERTS:
                raise ValueError("한 번에 경고 10만 건까지 열 수 있습니다. 구간을 나눠 주세요.")
            item = {"event": row, "verdict": None, "outcome": "unknown"}
            alerts.append(item)
            pending.setdefault(packet, []).append(item)
        elif kind == "verdict" and positive(packet):
            for item in pending.pop(packet, []):
                if item["event"].get("flow_id") == row.get("flow_id"):
                    item["verdict"] = row
                    item["outcome"] = outcome(item["event"], row)
        elif kind == "stats":
            stats = row
        elif kind == "engine_error" and row.get("reason") == "capacity_exceeded":
            capacity_errors += 1
        elif kind in ("engine_error", "error", "capture_error", "queue_error"):
            problems["engine_errors"] += 1
    if not last:
        raise ValueError("유효한 MiniIPS JSONL 이벤트가 없습니다.")
    rejected = (stats or {}).get("flows_rejected")
    if capacity_errors and (not positive(rejected) or rejected < capacity_errors):
        problems["engine_errors"] += capacity_errors
    if not stats:
        problems["missing_stats"] += 1
    elif ((review and stats.get("log_events_filtered") != source_id - last)
          or stats.get("log_events_written") != last or stats.get("alert_events_written") != len(alerts)
          or not stats.get("run_complete", stats.get("capture_complete"))
          or stats.get("log_events_failed") or stats.get("log_events_dropped")):
        problems["incomplete"] += 1
    unknown = sum(a["outcome"] == "unknown" for a in alerts)
    if unknown:
        problems["unverified"] = unknown
    return {"id": digest.hexdigest(), "mode": mode, "problems": dict(problems),
            "alerts": alerts, "stats": stats, "bytes": stream.tell()}

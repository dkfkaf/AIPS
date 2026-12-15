"""Deterministic, run-local grouping and review persistence. No AI scoring."""
import json
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile
from time import time_ns

IDLE = 10_000_000
SPAN = 60_000_000
URGENT = {9101, 9104, 9105}
WATCH = {9102, 9103, 9108}
STATES = ("new", "checking", "escalate", "benign", "closed")


def priority(event):
    if event["action"] == "drop" or event["sid"] in URGENT:
        return "high"
    if event["sid"] in WATCH or event["sid"] not in {9106, 9107, 9109}:
        return "medium"
    return "low"


def group(alerts, splits=()):
    active = {}
    cases = []
    for index, alert in enumerate(alerts):
        event = alert["event"]
        when = event.get("timestamp_us")
        key = tuple(event.get(k) for k in ("flow_id", "sid", "action", "direction", "protocol",
                                           "src_ip", "src_port", "dst_ip", "dst_port")) + (alert["outcome"],)
        eligible = (key[0] is not None and key[3] in ("fwd", "bwd")
                    and when is not None and when >= 0)
        case = active.get(key) if eligible else None
        if (case is None or event["event_id"] in splits or not 0 <= when - case["last"] <= IDLE
                or when - case["first"] > SPAN):
            case = {"id": str(event["event_id"]), "first": when, "last": when,
                    "event": event, "outcome": alert["outcome"], "level": priority(event),
                    "indices": []}
            cases.append(case)
            if eligible:
                active[key] = case
        case["indices"].append(index)
        case["last"] = when
    return cases


def save(path, data):
    temp = NamedTemporaryFile("w", dir=path.parent, delete=False, encoding="utf8")
    try:
        with temp:
            json.dump(data, temp, allow_nan=False, separators=(",", ":"))
            temp.flush()
            os.fsync(temp.fileno())
        os.replace(temp.name, path)
    finally:
        Path(temp.name).unlink(missing_ok=True)


class Archive:
    def __init__(self, folder):
        self.folder = Path(folder)
        self.folder.mkdir(mode=0o700, exist_ok=True, parents=True)

    def path(self, key):
        if not isinstance(key, str) or not re.fullmatch("[a-f0-9]{64}", key):
            raise ValueError("잘못된 실행 ID입니다.")
        return self.folder / key

    def register(self, run, name, demo=False):
        path = self.path(run["id"])
        if path.exists():
            return run["id"]
        path.mkdir(mode=0o700)
        try:
            save(path / "evidence.json", run)
            save(path / "state.json", {"id": run["id"], "name": name, "demo": demo,
                 "created": time_ns() // 1000000, "reviews": {}, "splits": [], "version": 0})
        except BaseException:
            (path / "evidence.json").unlink(missing_ok=True)
            path.rmdir()
            raise
        return run["id"]

    def list_runs(self):
        result = []
        for path in self.folder.glob("*/state.json"):
            state = json.loads(path.read_bytes())
            result.append({k: state[k] for k in ("id", "name", "created", "demo")})
        return sorted(result, key=lambda r: (r["demo"], -r["created"]))

    def load(self, key):
        path = self.path(key)
        state = json.loads((path / "state.json").read_bytes())
        run = json.loads((path / "evidence.json").read_bytes())
        cases = group(run["alerts"], set(state["splits"]))
        return run, state, cases

    def summary(self, key):
        run, state, cases = self.load(key)
        for case in cases:
            case["count"] = len(case.pop("indices"))
            case["review"] = state["reviews"].get(case["id"], {"status": "new", "note": ""})
        return {"id": key, "version": state["version"], "mode": run["mode"], "cases": cases,
                "warnings": run["problems"], "count": len(run["alerts"]), "stats": run["stats"],
                "rules": run.get("rules_sha256")}

    def case(self, key, cid, version):
        run, state, cases = self.load(key)
        if version != state["version"]:
            raise ValueError("기록이 변경됐습니다. 새로 고침 후 다시 확인하세요.")
        case = next((c for c in cases if c["id"] == cid), None)
        if case is None:
            raise ValueError("선택한 사건을 찾지 못했습니다.")
        return state, [run["alerts"][i] for i in case["indices"]]

    def update(self, key, cid, version, edit):
        state, items = self.case(key, cid, version)
        if "split" in edit:
            if (cid in state["reviews"] or edit["split"] not in
                    {item["event"]["event_id"] for item in items[1:]}):
                raise ValueError("검토 전 묶음의 두 번째 경고부터 분리할 수 있습니다.")
            # A new time anchor must not absorb a later, already reviewed case.
            existing = self.summary(key)["cases"]
            state["splits"] = sorted({int(case["id"]) for case in existing} | {edit["split"]})
        else:
            status, note = edit.get("status"), edit.get("note")
            if status not in STATES or not isinstance(note, str) or len(note) > 1000:
                raise ValueError("검토 결과와 메모를 확인하세요.")
            if status == "new" and not note:
                state["reviews"].pop(cid, None)
            else:
                state["reviews"][cid] = {"status": status, "note": note, "at": time_ns() // 1000000}
        state["version"] += 1
        save(self.path(key) / "state.json", state)

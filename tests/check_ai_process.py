"""C2/C3 offline end-to-end checks. No real interface or firewall is touched."""
import json
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from tools import ai_protocol as ipc
from tools.flow_feature_preflight import FeatureAccumulator


def packet(port, data=b"test", reverse=False):
    src, dst = (8080, port) if reverse else (port, 8080)
    udp = struct.pack("!HHHH", src, dst, 8 + len(data), 0) + data
    a, b = (2, 1) if reverse else (1, 2)
    ip = struct.pack("!BBHHHBBHII", 69, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                     0xC0000200 + a, 0xC0000200 + b)
    return bytes(12) + b"\x08\x00" + ip + udp


def capture(path, frames):
    with path.open("wb") as stream:
        stream.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for usec, frame in frames:
            stream.write(struct.pack("<IIII", *divmod(usec, 1_000_000), len(frame), len(frame)))
            stream.write(frame)


def run(binary, path, sock=None, mode="shadow"):
    args = [binary, "--mode", "pcap", "--input", path, "--rules", "rules/a8-baseline.json", "--log", "-"]
    if sock:
        args.extend(["--ai-mode", mode, "--ai-socket", sock])
    proc = subprocess.run(args, capture_output=True, check=True, timeout=10)
    rows = list(map(json.loads, proc.stdout.splitlines()))
    assert [r["event_id"] for r in rows] == list(range(1, len(rows) + 1))
    assert rows[-1]["event_type"] == "stats"
    assert not any(r["enforced"] for r in rows)
    return rows


def stats(rows):
    result, = [r for r in rows if r["event_type"] == "ai_stats"]
    assert result["eligible"] == result["submitted"] + result["skipped"]
    assert result["submitted"] == result["completed"] + result["failed"] + result["unfinished"]
    assert result["completed"] == sum(r["event_type"] == "ai_verdict" for r in rows)
    return result


def verdicts(rows):
    return [{k: v for k, v in row.items() if k != "event_id"} for row in rows
            if row["event_type"] in ("verdict", "alert")]


def peer(listener, requests, behavior):
    base = json.loads((ipc.PROTOCOL / "ai.examples.json").read_bytes())
    while True:
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        with conn, conn.makefile("rb") as stream:
            for line in stream:
                req = ipc.parse_request(line)
                requests.append(req)
                n = len(requests)
                if behavior == "slow":
                    time.sleep(0.25)
                    break
                if behavior == "recover" and n == 1:
                    break
                reply = base["error" if behavior == "mix" and n == 4 else "ok"].copy()
                reply.update({k: req[k] for k in ipc.CORRELATION})
                if behavior == "recover" and n == 2:
                    reply["flow_id"] = "flow-999"
                if behavior == "mix" and n == 3:
                    reply.update(score=0.1, suspicious=False)
                data = (json.dumps(reply) + "\n").encode()
                try:
                    conn.sendall(data[:13])
                    conn.sendall(data[13:])
                except OSError:
                    break


def exercise(binary, path, behavior, mode="shadow"):
    address = path.with_suffix("." + behavior)
    requests = []
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(address))
        address.chmod(0o600)
        listener.listen()
        listener.settimeout(3)
        thread = threading.Thread(target=peer, args=(listener, requests, behavior), daemon=True)
        thread.start()
        rows = run(binary, path, address, mode)
    return rows, requests


def main(binary):
    if not __debug__:
        raise RuntimeError("assertions required")
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "test.pcap"
        capture(path, [(n, packet(1000 + n, payload)) for n, payload in
                       enumerate([b"NOTICE", b"SAFE", b"normal", b"test", b"BLOCKME"])])
        baseline = verdicts(run(binary, path))
        assert baseline
        rows, requests = exercise(binary, path, "mix", "alert")
        assert len(requests) == 5 == len({r["request_id"] for r in requests})
        assert verdicts(rows) == baseline
        assert stats(rows)["failed"] == 1
        alerts = {r["flow_id"]: r["detected_by"] for r in rows if r["event_type"] == "ai_alert"}
        assert alerts == {1: "rule_and_ai", 2: "ai_only", 5: "rule_and_ai"}
        assert any(r["event_type"] == "ai_error" and r["flow_id"] == 4 for r in rows)
        assert any(r["event_type"] == "ai_verdict" and not r["suspicious"] for r in rows)
        recovered, _ = exercise(binary, path, "recover")
        assert stats(recovered)["completed"] == 3 and stats(recovered)["failed"] == 2
        assert verdicts(recovered) == baseline
        absent = run(binary, path, Path(temp) / "absent")
        assert stats(absent)["failed"] == 5 and verdicts(absent) == baseline
        delayed, _ = exercise(binary, path, "slow")
        assert stats(delayed)["failed"] == 5 and verdicts(delayed) == baseline
        assert any(r.get("reason") == "timeout" for r in delayed)

        # 20 packets including reversed timestamps, then an independent time trigger.
        times = [3000, 2000, 2001] + list(range(4000, 4017))
        frames = [(t, packet(3000, b"x" * (i + 1), bool(i % 2))) for i, t in enumerate(times)]
        frames.extend([(5000, packet(3001)), (2_005_000, packet(3001))])
        capture(path, frames)
        parity, requests = exercise(binary, path, "parity")
        assert len(requests) == 2 and stats(parity)["eligible"] == 2
        ref = FeatureAccumulator(times[0])
        for i, t in enumerate(times):
            ref.observe(t, bool(i % 2), 29+i, 0)
        assert tuple(ipc.model_input(requests[0])["features"]) == ref.values()
        assert requests[1]["features"]["duration_ms"] == 2000
        assert all(r["action"] == "observe" for r in parity if r["event_type"] == "ai_alert")

        capture(path, [(n, packet(4000+n)) for n in range(1100)])
        pressure, _ = exercise(binary, path, "pressure")
        assert stats(pressure)["backpressure"] == 76
        assert stats(pressure)["eligible"] == 1100
        print(json.dumps({"mixed_flows": 5, "recovered": 3, "features": 16,
                          "pressure_skips": 76, "verdicts_unchanged": True}))


if __name__ == "__main__":
    main(sys.argv[1])

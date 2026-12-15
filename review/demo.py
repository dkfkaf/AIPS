"""Clearly labelled, deterministic examples. Addresses are documentation ranges."""
import io
import json

from .events import read_run
from .replay import RULES


def demo_run():
    rules = {r["sid"]: r["message"] for r in json.loads(RULES.read_bytes())["rules"]}
    # Event times are UTC. Examples contain no captured payload or real endpoints.
    examples = [(9106, 3), (9107, 7), (9109, 1), (9108, 5), (9102, 6), (9103, 2),
                (9107, 13), (9105, 5), (9106, 8), (9102, 4), (9101, 2), (9104, 9)]
    rows = []

    def emit(kind, **values):
        rows.append({"schema_version": 1, "event_type": kind, "mode": "pcap",
                     "event_id": len(rows) + 1, "enforced": False, **values})

    packet = 0
    for flow, (sid, count) in enumerate(examples, 1):
        reverse = sid in (9102, 9103, 9104, 9105)
        client = (f"192.0.2.{20 + flow}", 53000 + flow)
        server = (f"198.51.100.{10 + flow % 3}", 80)
        src, dst = (server, client) if reverse else (client, server)
        for n in range(count):
            packet += 1
            fields = dict(packet_number=packet, flow_id=flow,
                          timestamp_us=1797094800000000 + flow * 76000000 + n * 700000,
                          protocol="tcp", direction="bwd" if reverse else "fwd",
                          src_ip=src[0], src_port=src[1], dst_ip=dst[0], dst_port=dst[1])
            emit("alert", **fields, action="alert", sid=sid, scope="packet", message=rules[sid])
            emit("verdict", **fields, action="allow", reason="rules")
    emit("stats", capture_complete=True, packets_total=packet, log_events_written=len(rows) + 1,
         alert_events_written=packet, detections=packet)
    return read_run(io.BytesIO(b"".join(json.dumps(row).encode() + b"\n" for row in rows)))

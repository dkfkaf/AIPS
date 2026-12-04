"""Evaluate offline DDoS alerts for a protected IPv4 address."""
from bisect import bisect_left
from collections import OrderedDict

from tools.b1_extract_features import Flow
from tools.flow_feature_preflight import IDLE_TIMEOUT_US


SECOND_US = 1_000_000
COOLDOWN_US = 30 * SECOND_US


def calibrate_limits(points, normal):
    """Freeze each packet limit one above its observed normal maximum."""
    highest_1s = highest_5s = 0
    for time, count_1s, count_5s in points:
        if any(start <= time < end for start, end in normal):
            highest_1s = max(highest_1s, count_1s)
            highest_5s = max(highest_5s, count_5s)
    if not highest_1s:
        raise ValueError("no destination packets observed during calibration normal intervals")
    return highest_1s + 1, highest_5s + 1


def cooldown_alerts(candidate_times, cooldown_us=COOLDOWN_US):
    """Count at most one alert per destination per cooldown interval."""
    if cooldown_us <= 0:
        raise ValueError("alert cooldown must be positive")
    previous_time = None
    next_time = None
    for timestamp in candidate_times:
        if previous_time is not None and timestamp < previous_time:
            raise ValueError("candidate alerts must be chronological")
        previous_time = timestamp
        if next_time is None or timestamp >= next_time:
            yield timestamp
            next_time = timestamp + cooldown_us


def summarize_alerts(alert_times, normal, attacks):
    """Measure false alerts and first event alert delays in half-open intervals."""
    times = list(alert_times)
    if any(left >= right for left, right in zip(times, times[1:])):
        raise ValueError("alert times must be strictly increasing")
    normal_duration = sum(end - start for start, end in normal)
    false_alerts = sum(bisect_left(times, end) - bisect_left(times, start) for start, end in normal)
    delays = {}
    for event, (start, end) in attacks.items():
        index = bisect_left(times, start)
        delays[event] = times[index] - start if index < len(times) and times[index] < end else None
    return {
        "alert_episodes": len(times),
        "false_alerts": false_alerts,
        "normal_duration_us": normal_duration,
        "false_alerts_per_hour": false_alerts * 3600 * SECOND_US / normal_duration
        if normal_duration else None,
        "attack_count": len(attacks),
        "detected_attacks": sum(delay is not None for delay in delays.values()),
        "first_alert_delay_us": delays,
    }


def emitted_features(packets, target, *, max_flows=10000):
    """Yield existing Flow-v1 snapshots when first emitted for inbound conversations."""
    if max_flows <= 0:
        raise ValueError("Flow capacity must be positive")
    active = OrderedDict()
    serial = 0
    previous_time = None
    for packet in packets:
        time = packet.timestamp_us
        if previous_time is not None and time < previous_time:
            raise ValueError("capture timestamp went backward")
        previous_time = time
        while active and time - next(iter(active.values())).activity >= IDLE_TIMEOUT_US:
            _, expired = active.popitem(last=False)
            if expired.snapshots is not None and expired.last_emit_count != expired.stats.packets:
                yield time, expired.stats.values()
        if packet.key is None or not any(endpoint[0] == target for endpoint in packet.key[1:]):
            continue
        flow = active.get(packet.key)
        if flow is None:
            if len(active) >= max_flows:
                raise ValueError("protected destination Flow capacity exceeded")
            destination = packet.key[2 - packet.side][0]
            serial += 1
            flow = Flow(serial, packet, destination == target)
            active[packet.key] = flow
        if flow.observe(packet, time):
            snapshot = flow.snapshots.pop()
            yield snapshot["emitted_at_us"], snapshot["features"]
        active.move_to_end(packet.key)

"""Candidate16-feature arithmetic on decoded synthetic IPv4 packet metadata.

This preflight is not a PCAP parser, label joiner, ML pipeline or C++ parity
claim. Supply one Flow's observed prefix in arrival order. Mixed tuples and
idle boundaries are rejected; the caller must separate flows beforehand.
"""
from collections.abc import Iterable
from dataclasses import dataclass
import ipaddress

SCHEMA_VERSION = "flow-v1-unit-preflight-1"
RATE_EPSILON_SECONDS = 1e-6
IDLE_TIMEOUT_US = 120000000
FEATURE_NAMES = (
    "duration_ms", "fwd_packets", "bwd_packets", "fwd_bytes", "bwd_bytes",
    "fwd_pkt_len_mean", "bwd_pkt_len_mean", "fwd_iat_mean_ms", "bwd_iat_mean_ms",
    "syn_count", "ack_count", "fin_count", "rst_count", "psh_count",
    "packets_per_second", "bytes_per_second",
)
TCP_FLAG_BITS = (2, 16, 1, 4, 8)


@dataclass(frozen=True)
class PacketMetadata:
    """Decoded metadata only; timestamps inµs, length includes the IPv4 header."""

    captured_at_us: int
    source_ip: str
    source_port: int
    destination_ip: str
    destination_port: int
    protocol: int
    ip_total_length: int
    tcp_flags: int | None = None


@dataclass(frozen=True)
class FeatureVector:
    """Owned result in FEATURE_NAMES order; as_dict returns an independent copy."""

    schema_version: str
    values: tuple[int | float, ...]

    def as_dict(self) -> dict[str, int | float]:
        return dict(zip(FEATURE_NAMES, self.values, strict=True))


@dataclass
class _Direction:
    packets: int = 0
    ip_bytes: int = 0
    iat_sum_us: int = 0
    iat_samples: int = 0
    last_us: int | None = None

    def observe(self, timestamp_us: int, ip_total_length: int) -> None:
        self.packets += 1
        self.ip_bytes += ip_total_length
        if self.last_us is not None:
            self.iat_sum_us += max(0, timestamp_us - self.last_us)
            self.iat_samples += 1
            self.last_us = max(self.last_us, timestamp_us)
        else:
            self.last_us = timestamp_us

    def mean_length(self) -> float:
        return self.ip_bytes / self.packets if self.packets else 0.0

    def mean_iat_ms(self) -> float:
        return self.iat_sum_us / self.iat_samples / 1000 if self.iat_samples else 0.0


class FeatureAccumulator:
    """Accumulate validated packets for one Flow in observation order."""

    def __init__(self, first_us: int):
        self.first_us = self.last_us = first_us
        self.directions = (_Direction(), _Direction())
        self.flags = [0] * len(TCP_FLAG_BITS)
        self.packets = 0

    def observe(self, timestamp_us: int, reverse: bool, length: int, flags: int) -> None:
        self.first_us = min(self.first_us, timestamp_us)
        self.last_us = max(self.last_us, timestamp_us)
        self.directions[reverse].observe(timestamp_us, length)
        self.packets += 1
        if flags:
            for index, bit in enumerate(TCP_FLAG_BITS):
                self.flags[index] += bool(flags & bit)

    def values(self) -> tuple[int | float, ...]:
        forward, backward = self.directions
        duration = self.last_us - self.first_us
        seconds = max(duration / 1_000_000, RATE_EPSILON_SECONDS)
        return (
            duration / 1000, forward.packets, backward.packets,
            forward.ip_bytes, backward.ip_bytes, forward.mean_length(), backward.mean_length(),
            forward.mean_iat_ms(), backward.mean_iat_ms(), *self.flags,
            self.packets / seconds, (forward.ip_bytes + backward.ip_bytes) / seconds,
        )


def _integer(value: int, name: str, low: int, high: int) -> None:
    if type(value) is not int or not low <= value <= high:
        raise ValueError("invalid_metadata:" + name)


def _identity(packet: PacketMetadata) -> tuple[tuple, tuple[int, int]]:
    if not isinstance(packet, PacketMetadata):
        raise ValueError("invalid_metadata:packet")
    _integer(packet.captured_at_us, "captured_at_us", 0, (1 << 63) - 1)
    _integer(packet.protocol, "protocol", 0, 255)
    if packet.protocol not in (6, 17):
        raise ValueError("unsupported_protocol")
    _integer(packet.source_port, "source_port", 0, 65535)
    _integer(packet.destination_port, "destination_port", 0, 65535)
    _integer(packet.ip_total_length, "ip_total_length", 40 if packet.protocol == 6 else 28, 65535)
    if packet.protocol == 6:
        _integer(packet.tcp_flags, "tcp_flags", 0, 255)
    elif packet.tcp_flags is not None:
        raise ValueError("invalid_metadata:udp_tcp_flags")
    if not isinstance(packet.source_ip, str) or not isinstance(packet.destination_ip, str):
        raise ValueError("invalid_metadata:ip_address")
    source = (int(ipaddress.IPv4Address(packet.source_ip)), packet.source_port)
    destination = (int(ipaddress.IPv4Address(packet.destination_ip)), packet.destination_port)
    return (packet.protocol, min(source, destination), max(source, destination)), source


def extract_features(packets: Iterable[PacketMetadata]) -> FeatureVector:
    """Compute the observed prefix; raise ValueError for empty/invalid/mixed flows.

    The temporary1µs rate denominator is versioned. FIN/RST do not split a
    tuple before idle expiry, matching the documented current Flow policy.
    """
    first_key = first_source = None
    stats = None
    for packet in packets:
        key, source = _identity(packet)
        if first_key is None:
            first_key, first_source = key, source
            stats = FeatureAccumulator(packet.captured_at_us)
        elif key != first_key:
            raise ValueError("mixed_flow")
        elif packet.captured_at_us - stats.last_us >= IDLE_TIMEOUT_US:
            raise ValueError("idle_boundary:caller_must_separate_flows")
        stats.observe(packet.captured_at_us, source != first_source,
                      packet.ip_total_length, packet.tcp_flags or 0)
    if stats is None:
        raise ValueError("empty_flow")
    return FeatureVector(SCHEMA_VERSION, stats.values())

"""Count packets by outer IPv4 destination in offline captures."""

from collections import deque
from collections.abc import Generator, Iterable, Sequence, Set
from dataclasses import dataclass
from ipaddress import IPv4Address
from os import PathLike
import subprocess
import tempfile

from tools.b0_pcap_join import epoch_us

ONE_SECOND_US = 1_000_000
FIVE_SECONDS_US = 5_000_000
DEFAULT_MAX_PENDING_PACKETS = 1_000_000
DEFAULT_MAX_TARGETS = 65_536
FIELDS = ("frame.time_epoch", "frame.protocols", "ip.dst")


class DestinationCountError(ValueError):
    """The input cannot produce an exact destination count."""


@dataclass(frozen=True, slots=True)
class Packet:
    ts_us: int
    dst_ip: str | None
    rejection: str | None = None


@dataclass(frozen=True, slots=True)
class Point:
    ts_us: int
    dst_ip: str
    count_1s: int
    count_5s: int


def decode_destination_row(fields: Sequence[str]) -> Packet:
    """Decode metadata emitted in TShark single-occurrence field mode."""
    if len(fields) != len(FIELDS):
        raise DestinationCountError("unexpected TShark destination field count")
    timestamp, protocols, destination = fields
    try:
        ts_us = epoch_us(timestamp)
    except ValueError as exc:
        raise DestinationCountError(str(exc)) from exc

    # The first network layer distinguishes IPv4 transport from IPv4 inside
    # IPv6, and occurrence=f selects the outer IPv4 destination in IPv4 tunnels.
    outer_ip = next(
        (protocol for protocol in protocols.split(":") if protocol in ("ip", "ipv6")),
        None,
    )
    if outer_ip == "ipv6":
        return Packet(ts_us, None, "unsupported_ipv6")
    if outer_ip is None:
        return Packet(ts_us, None, "unsupported_non_ip")
    if not destination:
        return Packet(ts_us, None, "missing_ipv4_destination")
    try:
        dst_ip = str(IPv4Address(destination))
    except ValueError:
        return Packet(ts_us, None, "invalid_ipv4_destination")
    return Packet(ts_us, dst_ip)


def read_destination_packets(
    tshark: str | PathLike[str],
    capture: str | PathLike[str],
) -> Generator[Packet, None, None]:
    """Read only timestamp, protocol stack and destination in capture order."""
    if str(capture) == "-":
        raise DestinationCountError("a capture file is required")
    command = [
        str(tshark), "-n", "-r", str(capture), "-M", "100000",
        "-o", "ip.defragment:false",
        "-o", "ipv6.defragment:false",
        "-o", "tcp.analyze_sequence_numbers:false",
        "-o", "tcp.desegment_tcp_streams:false",
        "-T", "fields", "-E", "occurrence=f",
    ]
    for field in FIELDS:
        command.extend(("-e", field))
    try:
        with tempfile.TemporaryFile(mode="w+b") as diagnostics:
            with subprocess.Popen(
                command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=diagnostics, text=True, encoding="utf-8",
            ) as process:
                try:
                    for line in process.stdout:
                        yield decode_destination_row(line.rstrip("\r\n").split("\t"))
                    exit_code = process.wait()
                    if exit_code:
                        diagnostics.seek(0)
                        raise DestinationCountError(
                            f"TShark exit {exit_code}: {diagnostics.read(1000)!r}",
                        )
                finally:
                    if process.poll() is None:
                        process.kill()
    except OSError as exc:
        raise DestinationCountError(f"cannot read offline capture with TShark: {exc}") from exc


def _expire(
    pending: deque[tuple[int, str]],
    counts: dict[str, int],
    cutoff_us: int,
) -> None:
    while pending and pending[0][0] <= cutoff_us:
        _, dst_ip = pending.popleft()
        counts[dst_ip] -= 1
        if counts[dst_ip] == 0:
            del counts[dst_ip]


def destination_counts(
    packets: Iterable[Packet],
    *,
    earliest_us: int,
    latest_us: int,
    targets: Set[str] | None = None,
    max_pending_packets: int = DEFAULT_MAX_PENDING_PACKETS,
    max_targets: int = DEFAULT_MAX_TARGETS,
) -> Generator[Point, None, None]:
    """Yield counts for (t-W, t] at each eligible packet in inclusive output bounds.

    Packets at equal times enter the windows in capture order. The source is
    consumed completely so backwards timestamps are detected even outside the
    output bounds or on an unsupported frame. Capacity limits apply to the
    packets and distinct destinations currently retained in the 5-second window.
    """
    if earliest_us > latest_us:
        raise DestinationCountError("invalid destination count time bounds")
    if max_pending_packets < 1 or max_targets < 1:
        raise DestinationCountError("destination count limits must be positive")

    pending_1s = deque()
    pending_5s = deque()
    counts_1s: dict[str, int] = {}
    counts_5s: dict[str, int] = {}
    first_cutoff_us = earliest_us - FIVE_SECONDS_US
    previous_us = None
    for packet in packets:
        ts_us = packet.ts_us
        if previous_us is not None and ts_us < previous_us:
            raise DestinationCountError(f"backward capture timestamp: {ts_us} < {previous_us}")
        previous_us = ts_us
        dst_ip = packet.dst_ip
        if ts_us <= first_cutoff_us or ts_us > latest_us or dst_ip is None:
            continue
        if targets is not None and dst_ip not in targets:
            continue

        _expire(pending_1s, counts_1s, ts_us - ONE_SECOND_US)
        _expire(pending_5s, counts_5s, ts_us - FIVE_SECONDS_US)
        if len(pending_5s) == max_pending_packets:
            raise DestinationCountError("pending destination packet limit exceeded")
        if len(counts_5s) == max_targets and dst_ip not in counts_5s:
            raise DestinationCountError("active destination limit exceeded")

        event = (ts_us, dst_ip)
        pending_1s.append(event)
        pending_5s.append(event)
        count_1s = counts_1s.get(dst_ip, 0) + 1
        count_5s = counts_5s.get(dst_ip, 0) + 1
        counts_1s[dst_ip] = count_1s
        counts_5s[dst_ip] = count_5s
        if ts_us >= earliest_us:
            yield Point(ts_us, dst_ip, count_1s, count_5s)

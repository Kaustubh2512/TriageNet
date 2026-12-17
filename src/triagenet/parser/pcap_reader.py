"""Streaming PCAP/PCAPNG reader and capture-level aggregation.

``PcapReader`` yields one packet at a time, so a multi-hundred-megabyte capture
never has to fit in memory. We keep flows and compact protocol observations, but
never the packets themselves.

Error tolerance is intentional: captures from the wild are often truncated or
corrupt. One bad packet is counted and skipped; a bad file raises a clear
``PcapReadError`` so the CLI/API can return a useful message.
"""

from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from pydantic import BaseModel, ConfigDict, Field
from scapy.error import Scapy_Exception
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP
from scapy.utils import PcapReader

from triagenet.models import (
    CaptureStats,
    Flow,
    IPAddress,
    Packet,
    Protocol,
    TalkerStat,
)
from triagenet.parser.flows import FlowBuilder
from triagenet.parser.protocols import (
    ArpEvent,
    DnsObservation,
    FtpCommand,
    HttpRequest,
    IcmpEcho,
    TlsClientHello,
    extract_arp,
    extract_dns,
    extract_ftp,
    extract_http,
    extract_icmp,
    extract_tls_client_hello,
)

_TOP_TALKERS = 10


class PcapReadError(Exception):
    """Raised when a file cannot be opened or is not a capture at all."""


class ParsedCapture(BaseModel):
    """Everything the parse stage learned, ready for detectors and reports."""

    model_config = ConfigDict(extra="forbid")

    stats: CaptureStats
    flows: list[Flow] = Field(default_factory=list)
    dns: list[DnsObservation] = Field(default_factory=list)
    http: list[HttpRequest] = Field(default_factory=list)
    tls: list[TlsClientHello] = Field(default_factory=list)
    ftp: list[FtpCommand] = Field(default_factory=list)
    icmp_echoes: list[IcmpEcho] = Field(default_factory=list)
    arp: list[ArpEvent] = Field(default_factory=list)
    malformed_packets: int = Field(default=0, ge=0)
    unsupported_packets: int = Field(default=0, ge=0)
    warnings: list[str] = Field(default_factory=list)


@dataclass
class _Accumulator:
    """Mutable counters used while streaming; never leaves this module."""

    packets_read: int = 0
    packets_analyzed: int = 0
    bytes_total: int = 0
    malformed_packets: int = 0
    unsupported_packets: int = 0
    first_ts: float | None = None
    last_ts: float | None = None
    protocol_counts: Counter[str] = field(default_factory=Counter)
    talkers: dict[IPAddress, tuple[int, int]] = field(default_factory=dict)
    flows: FlowBuilder = field(default_factory=FlowBuilder)
    dns: list[DnsObservation] = field(default_factory=list)
    http: list[HttpRequest] = field(default_factory=list)
    tls: list[TlsClientHello] = field(default_factory=list)
    ftp: list[FtpCommand] = field(default_factory=list)
    icmp_echoes: list[IcmpEcho] = field(default_factory=list)
    arp: list[ArpEvent] = field(default_factory=list)


def parse_capture(path: str | Path, max_packets: int) -> ParsedCapture:
    """Parse up to ``max_packets`` frames from a capture.

    ``max_packets`` is a hard safety cap, not a target. When the capture has
    more frames, the result is marked ``stats.truncated``.
    """
    if max_packets < 1:
        raise ValueError("max_packets must be at least 1")

    source = Path(path)
    # Own the file handle so a bad header cannot leave it open. On Windows an
    # open handle prevents the API from deleting its temporary upload.
    try:
        stream = source.open("rb")
    except OSError as exc:
        raise PcapReadError(f"Could not read '{source.name}': {exc}") from exc

    accumulator = _Accumulator()
    warnings: list[str] = []
    truncated = False

    try:
        with stream:
            try:
                # Scapy accepts a file object, but its typing only advertises
                # paths. Passing our handle keeps cleanup on Windows reliable.
                reader = PcapReader(cast(Any, stream))
            except (Scapy_Exception, OSError, EOFError) as exc:
                raise PcapReadError(f"Could not read '{source.name}': {exc}") from exc
            with reader:
                for raw_packet in reader:
                    if accumulator.packets_read >= max_packets:
                        # We only learn a capture is oversized by pulling one
                        # packet past the cap, so do not count this one.
                        truncated = True
                        break
                    accumulator.packets_read += 1
                    try:
                        _process_packet(accumulator, raw_packet)
                    except Exception:
                        # The input is untrusted: one odd frame must not abort
                        # the triage run. Count it and keep going.
                        accumulator.malformed_packets += 1
    except (Scapy_Exception, OSError, EOFError) as exc:
        warnings.append(f"Capture ended early: {exc}")

    return _build_capture(accumulator, truncated, warnings)


def _process_packet(accumulator: _Accumulator, raw_packet: Any) -> None:
    """Convert one Scapy frame and fold it into all capture aggregates."""
    packet = _packet_from_scapy(raw_packet)
    if packet is None:
        accumulator.unsupported_packets += 1
        return

    accumulator.packets_analyzed += 1
    accumulator.bytes_total += packet.length
    accumulator.protocol_counts[packet.protocol.value] += 1
    _record_talker(accumulator, packet.src_ip, packet.length)
    _record_talker(accumulator, packet.dst_ip, packet.length)
    accumulator.flows.add(packet)

    if accumulator.first_ts is None or packet.ts < accumulator.first_ts:
        accumulator.first_ts = packet.ts
    if accumulator.last_ts is None or packet.ts > accumulator.last_ts:
        accumulator.last_ts = packet.ts

    _collect_observations(accumulator, raw_packet, packet)


def _collect_observations(accumulator: _Accumulator, raw_packet: Any, packet: Packet) -> None:
    """Run only the extractors that can apply to this protocol."""
    if packet.protocol is Protocol.ARP:
        arp = extract_arp(raw_packet, packet)
        if arp is not None:
            accumulator.arp.append(arp)
        return

    if packet.protocol is Protocol.ICMP:
        icmp = extract_icmp(raw_packet, packet)
        if icmp is not None:
            accumulator.icmp_echoes.append(icmp)
        return

    if packet.protocol not in (Protocol.TCP, Protocol.UDP):
        return

    dns = extract_dns(raw_packet, packet)
    if dns is not None:
        accumulator.dns.append(dns)

    if packet.protocol is Protocol.TCP:
        http = extract_http(raw_packet, packet)
        if http is not None:
            accumulator.http.append(http)
        tls = extract_tls_client_hello(raw_packet, packet)
        if tls is not None:
            accumulator.tls.append(tls)
        accumulator.ftp.extend(extract_ftp(raw_packet, packet))


def _packet_from_scapy(raw_packet: Any) -> Packet | None:
    """Convert a Scapy frame to our Packet model, or ``None`` if unsupported."""
    timestamp = float(getattr(raw_packet, "time", 0.0))
    length = len(raw_packet)

    arp = raw_packet.getlayer(ARP)
    if arp is not None:
        return Packet(
            ts=timestamp,
            src_ip=arp.psrc,
            dst_ip=arp.pdst,
            protocol=Protocol.ARP,
            length=length,
        )

    ip_layer = raw_packet.getlayer(IP)
    if ip_layer is None:
        ip_layer = raw_packet.getlayer(IPv6)
    if ip_layer is None:
        return None

    tcp = raw_packet.getlayer(TCP)
    udp = raw_packet.getlayer(UDP)
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags = 0

    if tcp is not None:
        protocol = Protocol.TCP
        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)
        tcp_flags = int(tcp.flags)
    elif udp is not None:
        protocol = Protocol.UDP
        src_port = int(udp.sport)
        dst_port = int(udp.dport)
    elif (
        raw_packet.haslayer(ICMP)
        or raw_packet.haslayer(ICMPv6EchoRequest)
        or raw_packet.haslayer(ICMPv6EchoReply)
    ):
        protocol = Protocol.ICMP
    else:
        protocol = Protocol.OTHER

    return Packet(
        ts=timestamp,
        src_ip=ip_layer.src,
        dst_ip=ip_layer.dst,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        length=length,
        tcp_flags=tcp_flags,
    )


def _record_talker(accumulator: _Accumulator, ip: IPAddress, length: int) -> None:
    """Count packets and bytes for every endpoint, both directions."""
    packets, byte_count = accumulator.talkers.get(ip, (0, 0))
    accumulator.talkers[ip] = (packets + 1, byte_count + length)


def _build_capture(
    accumulator: _Accumulator, truncated: bool, warnings: list[str]
) -> ParsedCapture:
    """Freeze the mutable accumulator into the public result model."""
    stats = CaptureStats(
        packets_read=accumulator.packets_read,
        packets_analyzed=accumulator.packets_analyzed,
        bytes_total=accumulator.bytes_total,
        flows=len(accumulator.flows.flows()),
        first_packet_at=_to_datetime(accumulator.first_ts),
        last_packet_at=_to_datetime(accumulator.last_ts),
        duration_s=_duration(accumulator.first_ts, accumulator.last_ts),
        truncated=truncated,
        protocol_counts=dict(accumulator.protocol_counts),
        top_talkers=_top_talkers(accumulator.talkers),
    )

    if truncated:
        warnings.append(
            f"Packet cap reached after {accumulator.packets_read:,} packets; "
            "analysis was truncated."
        )
    if accumulator.malformed_packets:
        warnings.append(f"Skipped {accumulator.malformed_packets:,} malformed packet(s).")
    if accumulator.unsupported_packets:
        warnings.append(f"Skipped {accumulator.unsupported_packets:,} non-IP/non-ARP frame(s).")

    return ParsedCapture(
        stats=stats,
        flows=accumulator.flows.flows(),
        dns=accumulator.dns,
        http=accumulator.http,
        tls=accumulator.tls,
        ftp=accumulator.ftp,
        icmp_echoes=accumulator.icmp_echoes,
        arp=accumulator.arp,
        malformed_packets=accumulator.malformed_packets,
        unsupported_packets=accumulator.unsupported_packets,
        warnings=warnings,
    )


def _top_talkers(talkers: dict[IPAddress, tuple[int, int]]) -> list[TalkerStat]:
    """Return the ten busiest endpoints, ranked by bytes then packets."""
    ranked = sorted(
        talkers.items(),
        key=lambda item: (-item[1][1], -item[1][0], str(item[0])),
    )
    return [
        TalkerStat(ip=ip, packets=packets, bytes=byte_count)
        for ip, (packets, byte_count) in ranked[:_TOP_TALKERS]
    ]


def _to_datetime(timestamp: float | None) -> datetime | None:
    """Convert an epoch timestamp safely; corrupt timestamps become ``None``."""
    if timestamp is None:
        return None
    try:
        return datetime.fromtimestamp(timestamp, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


def _duration(first_ts: float | None, last_ts: float | None) -> float:
    """Return the observed capture window in seconds."""
    if first_ts is None or last_ts is None:
        return 0.0
    return max(0.0, last_ts - first_ts)

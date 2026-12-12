"""Data models shared by every stage of the TriageNet pipeline.

The pipeline is ``ingest -> parse -> detect -> enrich -> score -> report``.
Detectors consume flows and protocol observations and return ``Finding``
objects; the report layer consumes a ``Report``. Keeping that contract in one
module means the parser, detectors, CLI, API and tests all speak the same
language.

WHY no raw payload field: payload bytes are attacker-controlled and potentially
huge. Protocol extractors keep only the small, already-parsed facts they need,
which keeps memory flat and avoids accidentally rendering captured content.
"""

from datetime import UTC, datetime
from enum import StrEnum
from ipaddress import IPv4Address, IPv6Address
from typing import Self
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

# Hard cap from the detection spec, so reports stay scannable.
MAX_EVIDENCE_ITEMS = 10
# Longest single evidence string after sanitising.
MAX_EVIDENCE_CHARS = 200

# Pydantic coerces dotted/colon strings into real ipaddress objects. A union is
# used instead of ``IPvAnyAddress`` so type checkers (and readers) see exactly
# which two types are possible.
IPAddress = IPv4Address | IPv6Address


class Severity(StrEnum):
    """How dangerous a finding would be if it is real."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Verdict(StrEnum):
    """Overall triage outcome for a capture."""

    ESCALATE = "escalate"
    INVESTIGATE = "investigate"
    CLOSE = "close"


class Protocol(StrEnum):
    """L4 protocol bucket used by the parser and detectors."""

    TCP = "tcp"
    UDP = "udp"
    ICMP = "icmp"
    ARP = "arp"
    OTHER = "other"


class IocType(StrEnum):
    """Kinds of indicators listed in the report."""

    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    USER_AGENT = "user_agent"


def _as_utc(value: datetime) -> datetime:
    """Return an aware datetime in UTC; reject naive timestamps."""
    if value.tzinfo is None:
        raise ValueError("timestamp must be timezone-aware")
    return value.astimezone(UTC)


def _validate_port(port: int | None) -> int | None:
    """Return a valid TCP/UDP port, or ``None`` for protocols without ports."""
    if port is not None and not 1 <= port <= 65_535:
        raise ValueError("port must be between 1 and 65535")
    return port


class MitreRef(BaseModel):
    """A MITRE ATT&CK technique linked to a finding."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    technique_id: str = Field(pattern=r"^T\d{4}(?:\.\d{3})?$")
    technique_name: str = Field(min_length=1, max_length=200)


class Packet(BaseModel):
    """One parsed packet, used transiently while building flows.

    Timestamps are epoch seconds (floats) because interval maths is hot-path
    work. Human-facing report times use timezone-aware ``datetime`` objects.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    ts: float = Field(ge=0)
    src_ip: IPAddress
    dst_ip: IPAddress
    src_port: int | None = None
    dst_port: int | None = None
    protocol: Protocol
    length: int = Field(ge=0)
    tcp_flags: int = Field(default=0, ge=0, le=0xFF)

    @field_validator("src_port", "dst_port")
    @classmethod
    def port_is_valid(cls, port: int | None) -> int | None:
        """Reject corrupt port numbers at the parsing boundary."""
        return _validate_port(port)


class Flow(BaseModel):
    """A directional conversation aggregated from packets with one 5-tuple.

    ``bytes_out`` is traffic sent by ``src_ip``; ``bytes_in`` is the reply
    direction. That split is what the exfiltration detector needs to compare
    upload and download volume.
    """

    model_config = ConfigDict(extra="forbid")

    src_ip: IPAddress
    dst_ip: IPAddress
    src_port: int | None = None
    dst_port: int | None = None
    protocol: Protocol
    start_ts: float = Field(ge=0)
    last_ts: float = Field(ge=0)
    packets_out: int = Field(default=0, ge=0)
    packets_in: int = Field(default=0, ge=0)
    bytes_out: int = Field(default=0, ge=0)
    bytes_in: int = Field(default=0, ge=0)
    syn_count: int = Field(default=0, ge=0)
    ack_count: int = Field(default=0, ge=0)
    fin_count: int = Field(default=0, ge=0)
    rst_count: int = Field(default=0, ge=0)
    handshake_completed: bool = False

    @property
    def total_packets(self) -> int:
        """Return packets seen in both directions."""
        return self.packets_out + self.packets_in

    @property
    def duration_s(self) -> float:
        """Return the wall-clock length of the conversation in seconds."""
        return max(0.0, self.last_ts - self.start_ts)

    @field_validator("src_port", "dst_port")
    @classmethod
    def port_is_valid(cls, port: int | None) -> int | None:
        """Reject corrupt port numbers before detectors see them."""
        return _validate_port(port)

    @model_validator(mode="after")
    def window_is_ordered(self) -> Self:
        """Reject a flow whose last packet predates its first packet."""
        if self.last_ts < self.start_ts:
            raise ValueError("last_ts must not be before start_ts")
        return self


class Finding(BaseModel):
    """One suspicious behaviour, ready to be enriched and scored.

    Detectors set everything except ``risk_score`` and ``score_reasons``;
    the scoring stage fills those in after enrichment.
    """

    model_config = ConfigDict(extra="forbid")

    # Random ids keep report links unguessable and avoid collisions between
    # detectors that both spot the same behaviour.
    id: str = Field(default_factory=lambda: uuid4().hex)
    title: str = Field(min_length=1, max_length=200)
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    src_ip: IPAddress
    dst_ip: IPAddress
    evidence: list[str] = Field(default_factory=list, max_length=MAX_EVIDENCE_ITEMS)
    first_seen: datetime
    last_seen: datetime
    mitre: MitreRef
    recommended_actions: list[str] = Field(default_factory=list)
    false_positive_notes: str = ""
    risk_score: int = Field(default=0, ge=0, le=100)
    score_reasons: list[str] = Field(default_factory=list)

    @field_validator("first_seen", "last_seen")
    @classmethod
    def timestamps_are_utc(cls, value: datetime) -> datetime:
        """Normalise finding times to UTC so report ordering is unambiguous."""
        return _as_utc(value)

    @field_validator("evidence")
    @classmethod
    def sanitise_evidence(cls, items: list[str]) -> list[str]:
        """Flatten control characters and bound each evidence string.

        WHY: domains, URLs and payload snippets are attacker-controlled. A
        newline could forge an extra line in a Markdown ticket or terminal, and
        an enormous string could bloat the report before escaping even runs.
        HTML escaping still happens at render time; this is defence in depth.
        """
        cleaned: list[str] = []
        for item in items:
            text = "".join(char if char.isprintable() else " " for char in item).strip()
            if text:
                cleaned.append(text[:MAX_EVIDENCE_CHARS])
        return cleaned

    @model_validator(mode="after")
    def last_seen_is_not_before_first_seen(self) -> Self:
        """Reject detector bugs that would produce a backwards timeline."""
        if self.last_seen < self.first_seen:
            raise ValueError("last_seen must not be before first_seen")
        return self


class TalkerStat(BaseModel):
    """One row in the report's "top talkers" summary."""

    model_config = ConfigDict(extra="forbid")

    ip: IPAddress
    packets: int = Field(ge=0)
    bytes: int = Field(ge=0)


class CaptureStats(BaseModel):
    """Cheap summary of the capture, independent of any detection."""

    model_config = ConfigDict(extra="forbid")

    packets_read: int = Field(ge=0)
    packets_analyzed: int = Field(ge=0)
    bytes_total: int = Field(ge=0)
    flows: int = Field(ge=0)
    first_packet_at: datetime | None = None
    last_packet_at: datetime | None = None
    duration_s: float = Field(ge=0)
    truncated: bool = False
    protocol_counts: dict[str, int] = Field(default_factory=dict)
    top_talkers: list[TalkerStat] = Field(default_factory=list)

    @field_validator("first_packet_at", "last_packet_at")
    @classmethod
    def capture_timestamps_are_utc(cls, value: datetime | None) -> datetime | None:
        """Normalise optional capture timestamps the same way as findings."""
        return None if value is None else _as_utc(value)

    @field_validator("protocol_counts")
    @classmethod
    def protocol_counts_are_non_negative(cls, counts: dict[str, int]) -> dict[str, int]:
        """Reject impossible counters from a parser bug."""
        if any(count < 0 for count in counts.values()):
            raise ValueError("protocol counts must not be negative")
        return counts

    @model_validator(mode="after")
    def capture_window_is_ordered(self) -> Self:
        """Keep the summary internally consistent when both ends are present."""
        if (
            self.first_packet_at is not None
            and self.last_packet_at is not None
            and self.last_packet_at < self.first_packet_at
        ):
            raise ValueError("last_packet_at must not be before first_packet_at")
        return self


class Ioc(BaseModel):
    """A deduplicatable indicator of compromise.

    Frozen so a set of IOCs can be used for cheap deduplication later.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    type: IocType
    value: str = Field(min_length=1, max_length=2048)

    @field_validator("value")
    @classmethod
    def value_is_printable(cls, value: str) -> str:
        """Trim whitespace and reject control characters in indicators."""
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("IOC value must not be blank")
        if any(not char.isprintable() for char in cleaned):
            raise ValueError("IOC value must not contain control characters")
        return cleaned


class TimelineEvent(BaseModel):
    """One human-readable event on the incident timeline."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime
    summary: str = Field(min_length=1, max_length=500)
    finding_id: str | None = None

    @field_validator("timestamp")
    @classmethod
    def timestamp_is_utc(cls, value: datetime) -> datetime:
        """Normalise timeline times to UTC."""
        return _as_utc(value)

    @field_validator("summary")
    @classmethod
    def summary_is_clean(cls, value: str) -> str:
        """Strip control characters from a summary that may quote a domain."""
        cleaned = "".join(char if char.isprintable() else " " for char in value).strip()
        if not cleaned:
            raise ValueError("summary must not be blank")
        return cleaned[:500]


class Report(BaseModel):
    """The complete, serialisable result of one analysis.

    ``filename`` is the analyst-supplied upload name and therefore untrusted:
    renderers must escape it like any other attacker-controlled string.
    """

    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: uuid4().hex)
    filename: str | None = Field(default=None, max_length=255)
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    verdict: Verdict
    verdict_reason: str = Field(min_length=1)
    stats: CaptureStats
    findings: list[Finding] = Field(default_factory=list)
    iocs: list[Ioc] = Field(default_factory=list)
    timeline: list[TimelineEvent] = Field(default_factory=list)
    next_steps: list[str] = Field(default_factory=list)
    enrichment_enabled: bool = False
    warnings: list[str] = Field(default_factory=list)
    analysis_seconds: float = Field(default=0.0, ge=0)

    @field_validator("generated_at")
    @classmethod
    def generated_at_is_utc(cls, value: datetime) -> datetime:
        """Normalise the report timestamp to UTC."""
        return _as_utc(value)

"""Tests for the shared data contract."""

from datetime import UTC, datetime, timedelta, timezone
from ipaddress import IPv4Address

import pytest
from pydantic import ValidationError

from triagenet.models import (
    MAX_EVIDENCE_CHARS,
    CaptureStats,
    Finding,
    Flow,
    Ioc,
    IocType,
    MitreRef,
    Packet,
    Protocol,
    Report,
    Severity,
    TalkerStat,
    TimelineEvent,
    Verdict,
)

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
MITRE = MitreRef(technique_id="T1046", technique_name="Network Service Discovery")


def make_finding(**overrides: object) -> Finding:
    """Build a valid finding, overriding only what a test cares about."""
    fields: dict[str, object] = {
        "title": "Port scan",
        "severity": Severity.MEDIUM,
        "confidence": 0.8,
        "src_ip": "10.0.0.5",
        "dst_ip": "10.0.0.9",
        "evidence": ["SYN to 20 ports"],
        "first_seen": NOW,
        "last_seen": NOW + timedelta(seconds=30),
        "mitre": MITRE,
        "recommended_actions": ["Check the source host"],
        "false_positive_notes": "Could be a vulnerability scanner.",
    }
    fields.update(overrides)
    return Finding(**fields)


def make_packet(**overrides: object) -> Packet:
    """Build a valid packet, overriding only what a test cares about."""
    fields: dict[str, object] = {
        "ts": 1_700_000_000.0,
        "src_ip": "10.0.0.5",
        "dst_ip": "10.0.0.9",
        "src_port": 50_000,
        "dst_port": 443,
        "protocol": Protocol.TCP,
        "length": 60,
        "tcp_flags": 0x02,
    }
    fields.update(overrides)
    return Packet(**fields)


def make_flow(**overrides: object) -> Flow:
    """Build a valid flow, overriding only what a test cares about."""
    fields: dict[str, object] = {
        "src_ip": "10.0.0.5",
        "dst_ip": "203.0.113.9",
        "src_port": 50_000,
        "dst_port": 443,
        "protocol": Protocol.TCP,
        "start_ts": 100.0,
        "last_ts": 160.0,
        "packets_out": 8,
        "packets_in": 8,
        "bytes_out": 12_000_000,
        "bytes_in": 500_000,
        "handshake_completed": True,
    }
    fields.update(overrides)
    return Flow(**fields)


def make_stats(**overrides: object) -> CaptureStats:
    """Build valid capture statistics, overriding only what a test cares about."""
    fields: dict[str, object] = {
        "packets_read": 10,
        "packets_analyzed": 10,
        "bytes_total": 1234,
        "flows": 1,
        "first_packet_at": NOW,
        "last_packet_at": NOW + timedelta(seconds=2),
        "duration_s": 2.0,
        "protocol_counts": {"tcp": 10},
        "top_talkers": [TalkerStat(ip="10.0.0.5", packets=10, bytes=1234)],
    }
    fields.update(overrides)
    return CaptureStats(**fields)


def make_report() -> Report:
    """Build a small but complete report for serialisation tests."""
    finding = make_finding()
    return Report(
        verdict=Verdict.INVESTIGATE,
        verdict_reason="A medium finding scored in the investigate band.",
        stats=make_stats(),
        findings=[finding],
        iocs=[Ioc(type=IocType.IP, value="10.0.0.5")],
        timeline=[TimelineEvent(timestamp=NOW, summary="Scan began", finding_id=finding.id)],
        next_steps=["Check host 10.0.0.5 for the scanning process"],
        enrichment_enabled=False,
    )


def test_enum_values_are_stable() -> None:
    assert Severity.CRITICAL == "critical"
    assert Verdict.ESCALATE.value == "escalate"
    assert Protocol.ARP.value == "arp"
    assert IocType.USER_AGENT.value == "user_agent"


def test_finding_defaults_are_safe() -> None:
    finding = make_finding()

    assert finding.risk_score == 0
    assert finding.score_reasons == []
    assert len(finding.id) == 32
    assert finding.src_ip == IPv4Address("10.0.0.5")


@pytest.mark.parametrize("confidence", [0.0, 0.5, 1.0])
def test_confidence_accepts_bounds(confidence: float) -> None:
    assert make_finding(confidence=confidence).confidence == confidence


@pytest.mark.parametrize("confidence", [-0.01, 1.01])
def test_confidence_rejects_out_of_range(confidence: float) -> None:
    with pytest.raises(ValidationError):
        make_finding(confidence=confidence)


@pytest.mark.parametrize("risk_score", [-1, 101])
def test_risk_score_rejects_out_of_range(risk_score: int) -> None:
    with pytest.raises(ValidationError):
        make_finding(risk_score=risk_score)


def test_evidence_is_capped_at_ten_items() -> None:
    make_finding(evidence=[str(index) for index in range(10)])

    with pytest.raises(ValidationError):
        make_finding(evidence=[str(index) for index in range(11)])


def test_evidence_is_sanitised_and_bounded() -> None:
    finding = make_finding(evidence=["bad\nline\ttab", "x" * 300, "   "])

    assert finding.evidence[0] == "bad line tab"
    assert finding.evidence[1] == "x" * MAX_EVIDENCE_CHARS
    assert len(finding.evidence) == 2


def test_naive_finding_timestamp_is_rejected() -> None:
    with pytest.raises(ValidationError):
        make_finding(first_seen=datetime(2026, 1, 1, 12, 0))


def test_finding_timestamps_are_converted_to_utc() -> None:
    plus_two = timezone(timedelta(hours=2))
    finding = make_finding(first_seen=datetime(2026, 1, 1, 14, 0, tzinfo=plus_two))

    assert finding.first_seen.hour == 12
    assert finding.first_seen.utcoffset() == timedelta(0)


def test_backwards_finding_timeline_is_rejected() -> None:
    with pytest.raises(ValidationError, match="last_seen"):
        make_finding(last_seen=NOW - timedelta(seconds=1))


def test_invalid_ip_is_rejected() -> None:
    with pytest.raises(ValidationError):
        make_finding(src_ip="999.1.1.1")


@pytest.mark.parametrize("technique_id", ["T1046", "T1557.002"])
def test_mitre_accepts_valid_ids(technique_id: str) -> None:
    technique = MitreRef(technique_id=technique_id, technique_name="Example")
    assert technique.technique_id == technique_id


@pytest.mark.parametrize("technique_id", ["T104", "1046", "TA0001", "T1046.2"])
def test_mitre_rejects_invalid_ids(technique_id: str) -> None:
    with pytest.raises(ValidationError):
        MitreRef(technique_id=technique_id, technique_name="Example")


def test_mitre_requires_a_name() -> None:
    with pytest.raises(ValidationError):
        MitreRef(technique_id="T1046", technique_name="")


def test_mitre_reference_is_frozen() -> None:
    with pytest.raises(ValidationError):
        MITRE.technique_name = "Changed"


def test_packet_is_frozen() -> None:
    packet = make_packet()

    with pytest.raises(ValidationError):
        packet.length = 100


@pytest.mark.parametrize("port", [0, 65_536])
def test_packet_rejects_invalid_ports(port: int) -> None:
    with pytest.raises(ValidationError):
        make_packet(dst_port=port)


def test_packet_allows_missing_ports_and_rejects_bad_flags() -> None:
    packet = make_packet(src_port=None, dst_port=None, protocol=Protocol.ICMP)
    assert packet.dst_port is None

    with pytest.raises(ValidationError):
        make_packet(tcp_flags=256)


def test_flow_helpers() -> None:
    flow = make_flow()

    assert flow.total_packets == 16
    assert flow.duration_s == 60.0


def test_flow_rejects_backwards_window_and_bad_port() -> None:
    with pytest.raises(ValidationError, match="last_ts"):
        make_flow(start_ts=100.0, last_ts=50.0)

    with pytest.raises(ValidationError):
        make_flow(dst_port=70_000)


def test_talker_stat_rejects_negative_counts() -> None:
    with pytest.raises(ValidationError):
        TalkerStat(ip="10.0.0.5", packets=-1, bytes=0)


def test_capture_stats_rejects_negative_protocol_count() -> None:
    with pytest.raises(ValidationError, match="protocol counts"):
        make_stats(protocol_counts={"tcp": -1})


def test_capture_stats_rejects_backwards_or_naive_window() -> None:
    with pytest.raises(ValidationError, match="last_packet_at"):
        make_stats(
            first_packet_at=NOW,
            last_packet_at=NOW - timedelta(seconds=1),
        )

    with pytest.raises(ValidationError):
        make_stats(first_packet_at=datetime(2026, 1, 1, 12, 0))


def test_capture_stats_allows_an_empty_window() -> None:
    stats = make_stats(first_packet_at=None, last_packet_at=None)

    assert stats.first_packet_at is None
    assert stats.last_packet_at is None


def test_ioc_trims_and_deduplicates() -> None:
    ioc = Ioc(type=IocType.DOMAIN, value="  evil.example  ")
    same_ioc = Ioc(type=IocType.DOMAIN, value="evil.example")

    assert ioc.value == "evil.example"
    assert len({ioc, same_ioc}) == 1


@pytest.mark.parametrize("value", ["", "   ", "bad\nvalue"])
def test_ioc_rejects_blank_or_control_character_values(value: str) -> None:
    with pytest.raises(ValidationError):
        Ioc(type=IocType.DOMAIN, value=value)


def test_timeline_event_sanitises_and_normalises() -> None:
    event = TimelineEvent(timestamp=NOW, summary="Beacon\nresolved")

    assert event.summary == "Beacon resolved"
    assert event.timestamp.utcoffset() == timedelta(0)

    with pytest.raises(ValidationError):
        TimelineEvent(timestamp=NOW, summary="   ")

    with pytest.raises(ValidationError):
        TimelineEvent(timestamp=datetime(2026, 1, 1, 12, 0), summary="Naive")


def test_report_defaults() -> None:
    report = make_report()

    assert len(report.id) == 32
    assert report.generated_at.utcoffset() == timedelta(0)
    assert report.findings[0].title == "Port scan"


def test_report_json_round_trip() -> None:
    report = make_report()

    data = report.model_dump(mode="json")
    restored = Report.model_validate_json(report.model_dump_json())

    assert data["findings"][0]["src_ip"] == "10.0.0.5"
    assert restored.id == report.id
    assert restored.generated_at == report.generated_at
    assert restored.verdict is Verdict.INVESTIGATE
    assert restored.findings[0].src_ip == IPv4Address("10.0.0.5")
    assert restored.timeline[0].finding_id == report.findings[0].id


def test_report_rejects_naive_generated_at() -> None:
    with pytest.raises(ValidationError):
        Report(
            generated_at=datetime(2026, 1, 1, 12, 0),
            verdict=Verdict.CLOSE,
            verdict_reason="No findings.",
            stats=make_stats(),
        )


def test_report_requires_a_reason_and_known_verdict() -> None:
    with pytest.raises(ValidationError):
        Report(verdict=Verdict.CLOSE, verdict_reason="", stats=make_stats())

    with pytest.raises(ValidationError):
        Report(verdict="maybe", verdict_reason="Unknown verdict", stats=make_stats())

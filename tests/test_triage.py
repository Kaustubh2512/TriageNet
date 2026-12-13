"""End-to-end tests for the post-parse pipeline.

These walk a synthetic capture through detection, enrichment, scoring, verdict
and IOC extraction, which is the same path the CLI and API will use.
"""

from pathlib import Path

from tests import make_pcaps
from triagenet.config import Settings
from triagenet.enrichment import EnrichmentOutcome, IpEnrichment
from triagenet.models import Verdict
from triagenet.parser.pcap_reader import ParsedCapture, parse_capture
from triagenet.triage import triage_capture


def make_settings(**overrides: object) -> Settings:
    """Build settings without reading a developer ``.env`` file."""
    return Settings(_env_file=None, **overrides)


def parse_synthetic(
    tmp_path: Path, packets: list[object], name: str = "capture.pcap"
) -> ParsedCapture:
    """Write a synthetic capture and parse it with a safe packet cap."""
    path = make_pcaps.write_pcap(tmp_path / name, packets)
    return parse_capture(path, max_packets=10_000)


def test_benign_capture_closes_without_findings(tmp_path: Path) -> None:
    capture = parse_synthetic(tmp_path, make_pcaps.build_benign_packets(), "benign.pcap")

    report = triage_capture(capture, make_settings(), filename="benign.pcap")

    assert report.verdict is Verdict.CLOSE
    assert report.findings == []
    assert report.iocs == []
    assert report.enrichment_enabled is False
    assert any("No threat-intel API keys" in warning for warning in report.warnings)


def test_exfiltration_capture_is_investigated(tmp_path: Path) -> None:
    capture = parse_synthetic(tmp_path, make_pcaps.build_exfiltration_packets())

    report = triage_capture(capture, make_settings(), filename="exfil.pcap")

    assert report.verdict is Verdict.INVESTIGATE
    assert report.findings
    finding = report.findings[0]
    assert finding.risk_score == 47
    assert finding.score_reasons
    assert finding.mitre.technique_id == "T1048"


def test_report_contains_iocs_and_next_steps(tmp_path: Path) -> None:
    capture = parse_synthetic(tmp_path, make_pcaps.build_exfiltration_packets())

    report = triage_capture(capture, make_settings())

    assert {ioc.value for ioc in report.iocs} >= {"10.0.0.5", "203.0.113.20"}
    assert report.next_steps
    assert report.timeline[0].finding_id == report.findings[0].id


def test_malicious_enrichment_can_escalate_a_report(tmp_path: Path) -> None:
    capture = parse_synthetic(tmp_path, make_pcaps.build_exfiltration_packets())
    flagged = IpEnrichment(
        ip="203.0.113.20",
        source="abuseipdb",
        malicious=True,
        score=95,
        reports=42,
        summary="AbuseIPDB score 95/100",
    )
    outcome = EnrichmentOutcome(
        enabled=True,
        results={flagged.ip: flagged},
        lookups=1,
    )

    report = triage_capture(
        capture,
        make_settings(enrichment_bonus=30),
        enrichment=outcome,
    )

    assert report.findings[0].risk_score == 77
    assert report.verdict is Verdict.ESCALATE


def test_analysis_seconds_and_filename_are_preserved(tmp_path: Path) -> None:
    capture = parse_synthetic(tmp_path, make_pcaps.build_beaconing_packets())

    report = triage_capture(
        capture,
        make_settings(),
        filename="beacon.pcap",
        analysis_seconds=1.25,
    )

    assert report.filename == "beacon.pcap"
    assert report.analysis_seconds == 1.25


def test_report_is_json_serialisable(tmp_path: Path) -> None:
    capture = parse_synthetic(tmp_path, make_pcaps.build_suspicious_services_packets())

    report = triage_capture(capture, make_settings())

    payload = report.model_dump_json()
    assert '"verdict"' in payload
    assert "T1595.002" in payload
    assert "sqlmap/1.7" in payload

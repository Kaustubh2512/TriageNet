"""Tests for risk scoring and verdict selection."""

from datetime import UTC, datetime
from ipaddress import ip_address

from triagenet.config import Settings
from triagenet.enrichment import EnrichmentOutcome, IpEnrichment
from triagenet.models import Finding, MitreRef, Severity, Verdict
from triagenet.scoring import score_findings
from triagenet.verdict import decide_verdict

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
MITRE = MitreRef(technique_id="T1046", technique_name="Network Service Discovery")


def make_settings(**overrides: object) -> Settings:
    """Build settings without reading a developer ``.env`` file."""
    return Settings(_env_file=None, **overrides)


def make_finding(**overrides: object) -> Finding:
    """Build a valid finding, overriding only what a test cares about."""
    fields: dict[str, object] = {
        "title": "Port scan",
        "severity": Severity.HIGH,
        "confidence": 0.8,
        "src_ip": "10.0.0.5",
        "dst_ip": "10.0.0.9",
        "evidence": ["SYN to 20 ports"],
        "first_seen": NOW,
        "last_seen": NOW,
        "mitre": MITRE,
    }
    fields.update(overrides)
    return Finding(**fields)


def malicious_outcome(ip: str = "10.0.0.9") -> EnrichmentOutcome:
    """Build an enrichment outcome that flags one address."""
    result = IpEnrichment(
        ip=ip_address(ip),
        source="abuseipdb",
        malicious=True,
        score=95,
        reports=42,
        summary="AbuseIPDB score 95/100",
    )
    return EnrichmentOutcome(enabled=True, results={ip_address(ip): result}, lookups=1)


def test_base_score_is_weight_times_confidence() -> None:
    scored = score_findings([make_finding()], make_settings())

    assert scored[0].risk_score == 44
    assert "55" in scored[0].score_reasons[0]


def test_score_rounds_half_up() -> None:
    scored = score_findings(
        [make_finding(severity=Severity.MEDIUM, confidence=0.5)],
        make_settings(),
    )

    assert scored[0].risk_score == 18


def test_malicious_destination_adds_the_bonus() -> None:
    scored = score_findings([make_finding()], make_settings(), malicious_outcome())

    assert scored[0].risk_score == 59
    assert any("AbuseIPDB score 95/100" in reason for reason in scored[0].score_reasons)


def test_malicious_source_is_checked_too() -> None:
    scored = score_findings(
        [make_finding(src_ip="8.8.8.8", dst_ip="10.0.0.9")],
        make_settings(),
        malicious_outcome("8.8.8.8"),
    )

    assert scored[0].risk_score == 59


def test_non_malicious_enrichment_adds_nothing() -> None:
    result = IpEnrichment(
        ip=ip_address("10.0.0.9"),
        source="local",
        malicious=False,
        summary="private address",
    )
    outcome = EnrichmentOutcome(
        enabled=True,
        results={ip_address("10.0.0.9"): result},
    )

    scored = score_findings([make_finding()], make_settings(), outcome)

    assert scored[0].risk_score == 44


def test_repeat_source_adds_the_repeat_bonus() -> None:
    findings = [make_finding(title="First"), make_finding(title="Second")]

    scored = score_findings(findings, make_settings())

    assert [finding.risk_score for finding in scored] == [54, 54]
    assert any("appears in 2 findings" in reason for reason in scored[0].score_reasons)


def test_score_is_capped_at_one_hundred() -> None:
    finding = make_finding(severity=Severity.CRITICAL, confidence=1.0)
    enrichment = malicious_outcome()

    scored = score_findings([finding, finding], make_settings(), enrichment)

    assert scored[0].risk_score == 100


def test_scoring_does_not_mutate_the_input_finding() -> None:
    finding = make_finding()

    score_findings([finding], make_settings())

    assert finding.risk_score == 0


def test_no_findings_means_close() -> None:
    decision = decide_verdict([], make_settings())

    assert decision.verdict is Verdict.CLOSE
    assert "No findings" in decision.reason


def test_score_at_the_escalation_boundary_escalates() -> None:
    decision = decide_verdict([make_finding(risk_score=70)], make_settings())

    assert decision.verdict is Verdict.ESCALATE


def test_score_just_below_escalation_investigates() -> None:
    decision = decide_verdict([make_finding(risk_score=69)], make_settings())

    assert decision.verdict is Verdict.INVESTIGATE


def test_investigate_boundary_is_inclusive() -> None:
    assert decide_verdict([make_finding(risk_score=40)], make_settings()).verdict is (
        Verdict.INVESTIGATE
    )


def test_below_investigate_boundary_closes() -> None:
    decision = decide_verdict([make_finding(risk_score=39)], make_settings())

    assert decision.verdict is Verdict.CLOSE


def test_a_critical_finding_always_escalates() -> None:
    finding = make_finding(severity=Severity.CRITICAL, confidence=0.1, risk_score=8)

    decision = decide_verdict([finding], make_settings())

    assert decision.verdict is Verdict.ESCALATE
    assert "Critical finding" in decision.reason


def test_the_highest_score_drives_the_reason() -> None:
    low = make_finding(title="Low", risk_score=10)
    high = make_finding(title="High", risk_score=50)

    decision = decide_verdict([low, high], make_settings())

    assert decision.verdict is Verdict.INVESTIGATE
    assert "High" in decision.reason

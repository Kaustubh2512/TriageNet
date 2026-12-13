"""Tests for the JSON, Markdown and HTML report builders.

The shared theme is escaping: titles, filenames, evidence, domains and warnings
are all attacker-controlled, so each renderer is checked with hostile strings.
"""

import json
from datetime import UTC, datetime

import pytest

from triagenet.models import (
    CaptureStats,
    Finding,
    Ioc,
    IocType,
    MitreRef,
    Report,
    Severity,
    TimelineEvent,
    Verdict,
)
from triagenet.report import (
    ReportFormat,
    render_html,
    render_json,
    render_markdown,
    render_report,
)
from triagenet.report.markdown_report import escape

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
MITRE = MitreRef(technique_id="T1048", technique_name="Exfiltration Over Alternative Protocol")
HOSTILE = "<script>alert('x')</script>"


def make_finding(**overrides: object) -> Finding:
    """Build a finding full of hostile strings unless a test overrides them."""
    fields: dict[str, object] = {
        "title": f"Hostile finding {HOSTILE}",
        "severity": Severity.HIGH,
        "confidence": 0.85,
        "src_ip": "10.0.0.5",
        "dst_ip": "203.0.113.20",
        "evidence": [f"Payload marker {HOSTILE}", "A | B"],
        "first_seen": NOW,
        "last_seen": NOW,
        "mitre": MITRE,
        "recommended_actions": ["[click](javascript:alert(1))"],
        "false_positive_notes": "<b>could be benign</b>",
        "risk_score": 47,
        "score_reasons": ["<svg onload=alert(1)>"],
    }
    fields.update(overrides)
    return Finding(**fields)


def make_report(**overrides: object) -> Report:
    """Build a complete report with hostile content in every text field."""
    fields: dict[str, object] = {
        "filename": f"capture{HOSTILE}.pcap",
        "verdict": Verdict.INVESTIGATE,
        "verdict_reason": f"Suspicious transfer {HOSTILE}",
        "stats": CaptureStats(
            packets_read=120,
            packets_analyzed=118,
            bytes_total=12_345_678,
            flows=4,
            duration_s=61.5,
            protocol_counts={"tcp": 100, "udp": 18},
        ),
        "findings": [make_finding()],
        "iocs": [
            Ioc(type=IocType.DOMAIN, value=f"evil{HOSTILE}.example"),
            Ioc(type=IocType.URL, value="http://evil.example/a|b"),
            Ioc(type=IocType.USER_AGENT, value=f"sqlmap/1.7 {HOSTILE}"),
        ],
        "timeline": [TimelineEvent(timestamp=NOW, summary=f"Event {HOSTILE}")],
        "next_steps": [f"Investigate {HOSTILE}"],
        "warnings": [f"Parser warning {HOSTILE}"],
        "enrichment_enabled": False,
    }
    fields.update(overrides)
    return Report(**fields)


def test_json_round_trips_and_preserves_hostile_text() -> None:
    report = make_report()

    payload = render_json(report)
    parsed = json.loads(payload)

    assert parsed["findings"][0]["title"] == f"Hostile finding {HOSTILE}"
    assert parsed["verdict"] == "investigate"
    assert parsed["iocs"][0]["value"] == f"evil{HOSTILE}.example"
    # JSON needs no HTML escaping; it needs valid JSON escaping, which this proves.
    assert "\\u003c" not in payload


def test_json_ranks_findings_by_risk() -> None:
    report = make_report(
        findings=[
            make_finding(title="Low", risk_score=10),
            make_finding(title="High", risk_score=90),
        ]
    )

    parsed = json.loads(render_json(report))

    assert [item["title"] for item in parsed["findings"]] == ["High", "Low"]


def test_json_is_indented() -> None:
    assert '\n  "verdict"' in render_json(make_report())


def test_markdown_neutralises_html_and_markdown_syntax() -> None:
    rendered = render_markdown(make_report())

    assert HOSTILE not in rendered
    assert "&lt;script&gt;alert\\('x'\\)&lt;/script&gt;" in rendered
    assert "evil&lt;script&gt;" in rendered
    assert "a\\|b" in rendered
    assert "[click](javascript:alert(1))" not in rendered
    assert "\\[click\\]\\(javascript:alert\\(1\\)\\)" in rendered


def test_markdown_contains_the_expected_sections() -> None:
    rendered = render_markdown(make_report())

    assert "# TriageNet report:" in rendered
    assert "**Verdict: INVESTIGATE**" in rendered
    assert "## Capture summary" in rendered
    assert "## Findings (1)" in rendered
    assert "## Indicators of compromise (3)" in rendered
    assert "## Timeline" in rendered
    assert "## Next steps" in rendered
    assert "## Warnings" in rendered
    assert "T1048" in rendered
    assert "**Risk score:** 47/100" in rendered
    assert "Use only on PCAPs you own or have permission to analyze." in rendered


def test_markdown_orders_findings_by_risk() -> None:
    report = make_report(
        findings=[
            make_finding(title="Low finding", risk_score=10),
            make_finding(title="High finding", risk_score=90),
        ]
    )

    rendered = render_markdown(report)

    assert rendered.index("High finding") < rendered.index("Low finding")


def test_markdown_handles_an_empty_report() -> None:
    report = make_report(
        findings=[],
        iocs=[],
        timeline=[],
        next_steps=[],
        warnings=[],
    )

    rendered = render_markdown(report)

    assert "No findings met the detection thresholds." in rendered
    assert "No indicators were extracted." in rendered
    assert "## Timeline" not in rendered
    assert "## Next steps" not in rendered
    assert "## Warnings" not in rendered


def test_markdown_escape_handles_control_and_entity_input() -> None:
    assert escape("a\nb\rc") == "a b c"
    assert escape("&<>") == "&amp;&lt;&gt;"
    assert escape("a|b") == "a\\|b"
    assert escape("`code`") == "\\`code\\`"


def test_html_autoescapes_all_hostile_fields() -> None:
    rendered = render_html(make_report())

    assert HOSTILE not in rendered
    assert "&lt;script&gt;alert" in rendered
    assert "&lt;img" not in rendered or "onerror" not in rendered
    assert "&lt;b&gt;could be benign&lt;/b&gt;" in rendered
    assert "javascript:alert" in rendered  # present as inert escaped text
    assert 'href="javascript:' not in rendered


def test_html_has_accessibility_and_security_headers() -> None:
    rendered = render_html(make_report())

    assert rendered.startswith("<!DOCTYPE html>")
    assert '<html lang="en">' in rendered
    assert "Skip to main content" in rendered
    assert 'id="main"' in rendered
    assert "default-src 'none'" in rendered
    assert "style-src 'unsafe-inline'" in rendered
    assert "color-scheme: dark" in rendered
    assert "<script" not in rendered.lower()


def test_html_contains_findings_iocs_and_disclaimer() -> None:
    rendered = render_html(make_report())

    assert "T1048" in rendered
    assert "Risk 47/100" in rendered
    assert "<caption>Observables promoted from finding-linked traffic.</caption>" in rendered
    assert 'scope="col"' in rendered
    assert "Use only on PCAPs you own or have permission to analyze." in rendered


def test_html_orders_findings_by_risk() -> None:
    report = make_report(
        findings=[
            make_finding(title="Low finding", risk_score=10),
            make_finding(title="High finding", risk_score=90),
        ]
    )

    rendered = render_html(report)

    assert rendered.index("High finding") < rendered.index("Low finding")


def test_html_handles_an_empty_report() -> None:
    report = make_report(
        findings=[],
        iocs=[],
        timeline=[],
        next_steps=[],
        warnings=[],
    )

    rendered = render_html(report)

    assert "No findings met the detection thresholds." in rendered
    assert "No indicators were extracted." in rendered
    assert '<section class="panel" aria-labelledby="timeline-heading">' not in rendered


def test_render_report_dispatches_each_format() -> None:
    report = make_report()

    assert render_report(report, "json") == render_json(report)
    assert render_report(report, ReportFormat.MARKDOWN) == render_markdown(report)
    assert render_report(report, "html") == render_html(report)


def test_render_report_rejects_unknown_formats() -> None:
    with pytest.raises(ValueError, match="unsupported report format"):
        render_report(make_report(), "pdf")

"""Markdown report builder.

Markdown is rendered by browsers, ticket systems and terminals, so every
attacker-controlled value is escaped. Escaping the punctuation that starts
links, images, headings and tables keeps a captured filename or domain from
changing the document structure.
"""

from triagenet.models import Finding, Report
from triagenet.report.formatting import (
    format_bytes,
    format_datetime,
    format_duration,
    rank_findings,
)

# Backslash is handled first so the escapes added below are not doubled.
_MARKDOWN_CHARS = "`*_{}[]()#+-.!|>~"


def render_markdown(report: Report) -> str:
    """Render a report as a self-contained Markdown document."""
    findings = rank_findings(report.findings)
    lines: list[str] = [
        f"# TriageNet report: {escape(report.filename or 'Unnamed capture')}",
        "",
        f"**Verdict: {report.verdict.value.upper()}**",
        "",
        escape(report.verdict_reason),
        "",
        f"- **Generated:** {format_datetime(report.generated_at)}",
        f"- **Analysis time:** {format_duration(report.analysis_seconds)}",
        f"- **External enrichment:** {'enabled' if report.enrichment_enabled else 'disabled'}",
        "",
        "## Capture summary",
        "",
        f"- **Packets read:** {report.stats.packets_read:,}",
        f"- **Packets analysed:** {report.stats.packets_analyzed:,}",
        f"- **Bytes:** {format_bytes(report.stats.bytes_total)}",
        f"- **Flows:** {report.stats.flows:,}",
        f"- **Capture duration:** {format_duration(report.stats.duration_s)}",
        f"- **Truncated:** {'yes' if report.stats.truncated else 'no'}",
    ]

    if report.stats.protocol_counts:
        protocols = ", ".join(
            f"{escape(name)}={count}"
            for name, count in sorted(report.stats.protocol_counts.items())
        )
        lines.append(f"- **Protocols:** {protocols}")

    lines.extend(["", f"## Findings ({len(findings)})", ""])
    if findings:
        for index, finding in enumerate(findings, start=1):
            lines.extend(_finding_lines(finding, index))
    else:
        lines.append("No findings met the detection thresholds.")

    lines.extend(["", f"## Indicators of compromise ({len(report.iocs)})", ""])
    if report.iocs:
        lines.extend(["| Type | Value |", "| --- | --- |"])
        lines.extend(
            f"| {escape(ioc.type.value)} | {escape(ioc.value)} |" for ioc in report.iocs
        )
    else:
        lines.append("No indicators were extracted.")

    if report.timeline:
        lines.extend(["", "## Timeline", ""])
        for event in report.timeline:
            lines.append(f"- {format_datetime(event.timestamp)} — {escape(event.summary)}")

    if report.next_steps:
        lines.extend(["", "## Next steps", ""])
        lines.extend(
            f"{index}. {escape(step)}" for index, step in enumerate(report.next_steps, start=1)
        )

    if report.warnings:
        lines.extend(["", "## Warnings", ""])
        lines.extend(f"- {escape(warning)}" for warning in report.warnings)

    lines.extend(
        [
            "",
            "---",
            "",
            "Use only on PCAPs you own or have permission to analyze. "
            "TriageNet is a defensive triage aid: every finding is a lead for a "
            "human to verify, never a verdict on its own.",
            "",
        ]
    )
    return "\n".join(lines)


def _finding_lines(finding: Finding, index: int) -> list[str]:
    """Render one finding as a Markdown subsection."""
    confidence = round(finding.confidence * 100)
    lines = [
        f"### {index}. {escape(finding.title)}",
        "",
        f"- **Severity:** {escape(finding.severity.value.capitalize())}",
        f"- **Risk score:** {finding.risk_score}/100",
        f"- **Confidence:** {confidence}%",
        f"- **Source:** {escape(str(finding.src_ip))}",
        f"- **Destination:** {escape(str(finding.dst_ip))}",
        (
            f"- **MITRE ATT&CK:** {escape(finding.mitre.technique_id)} "
            f"({escape(finding.mitre.technique_name)})"
        ),
        f"- **First seen:** {format_datetime(finding.first_seen)}",
        f"- **Last seen:** {format_datetime(finding.last_seen)}",
    ]

    if finding.evidence:
        lines.extend(["", "**Evidence**", ""])
        lines.extend(f"- {escape(item)}" for item in finding.evidence)

    if finding.score_reasons:
        lines.extend(["", "**Why this score**", ""])
        lines.extend(f"- {escape(reason)}" for reason in finding.score_reasons)

    if finding.recommended_actions:
        lines.extend(["", "**Recommended actions**", ""])
        lines.extend(f"- {escape(action)}" for action in finding.recommended_actions)

    if finding.false_positive_notes:
        lines.extend(["", f"**False positives:** {escape(finding.false_positive_notes)}"])

    lines.append("")
    return lines


def escape(value: str) -> str:
    """Neutralise Markdown/HTML punctuation in an attacker-controlled string."""
    text = value.replace("\r", " ").replace("\n", " ")
    text = text.replace("\\", "\\\\")
    text = text.replace("&", "&amp;")
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    for char in _MARKDOWN_CHARS:
        text = text.replace(char, "\\" + char)
    return text

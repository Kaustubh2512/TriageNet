"""Formatting helpers shared by the Markdown and HTML report builders.

Both renderers present the same numbers, so the formatting lives here once. The
helpers only touch trusted values (counts, sizes, datetimes); attacker-controlled
text is escaped by each renderer.
"""

from datetime import datetime

from triagenet.models import Finding


def format_bytes(value: int) -> str:
    """Render a byte count as a short human-readable size."""
    size = float(value)
    for unit in ("B", "KiB", "MiB"):
        if size < 1024:
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GiB"


def format_duration(seconds: float) -> str:
    """Render a duration without implying more precision than a capture has."""
    if seconds < 1:
        return f"{seconds:.3f}s"
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, remainder = divmod(seconds, 60)
    return f"{int(minutes)}m {remainder:.0f}s"


def format_datetime(value: datetime | None) -> str:
    """Render an optional UTC timestamp for humans; missing values use an em dash."""
    if value is None:
        return "—"
    return value.strftime("%Y-%m-%d %H:%M:%S UTC")


def rank_findings(findings: list[Finding]) -> list[Finding]:
    """Sort findings by risk, then by when they were first seen.

    The detectors return findings in discovery order so their output is easy to
    debug. A report is read top-down, so it must be risk-ranked; ties fall back to
    the timeline, which keeps the output stable across runs.
    """
    return sorted(
        findings,
        key=lambda finding: (-finding.risk_score, finding.first_seen, finding.title),
    )

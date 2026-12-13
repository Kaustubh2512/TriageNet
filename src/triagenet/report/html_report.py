"""HTML report builder.

Jinja2 autoescaping is the core safety control here: findings, filenames,
warnings and IOCs are all attacker-controlled. The template uses no JavaScript
and no external assets, and ships a strict Content-Security-Policy so even a
malformed captured value cannot turn the report into an active document.
"""

from collections import Counter
from functools import lru_cache

from jinja2 import Environment, PackageLoader

from triagenet.models import Report
from triagenet.report.formatting import (
    format_bytes,
    format_datetime,
    format_duration,
    rank_findings,
)

_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


@lru_cache(maxsize=1)
def _environment() -> Environment:
    """Return the cached template environment.

    ``autoescape=True`` applies to every variable in the template, not just the
    ones we remember to mark. That is deliberate: an analyst pastes these values
    into tickets, so the report itself must never render captured text as HTML.
    """
    environment = Environment(
        loader=PackageLoader("triagenet.report", "templates"),
        autoescape=True,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    environment.filters["format_bytes"] = format_bytes
    environment.filters["format_duration"] = format_duration
    environment.filters["format_datetime"] = format_datetime
    return environment


def render_html(report: Report) -> str:
    """Render a report as a self-contained, accessible HTML document."""
    findings = rank_findings(report.findings)
    counts = Counter(finding.severity.value for finding in findings)
    template = _environment().get_template("report.html.j2")
    return template.render(
        report=report,
        findings=findings,
        severity_counts=counts,
        severity_order=_SEVERITY_ORDER,
    )

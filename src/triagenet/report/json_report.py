"""JSON report builder.

``model_dump_json`` is the safe path: Pydantic escapes strings, so a finding
title containing quotes or ``</script>`` cannot break out of the payload. The
only policy decision here is ranking findings by risk before serialising.
"""

from triagenet.models import Report
from triagenet.report.formatting import rank_findings


def render_json(report: Report, *, indent: int = 2) -> str:
    """Serialise a report as indented JSON with findings risk-ranked."""
    ranked = rank_findings(report.findings)
    if ranked != report.findings:
        report = report.model_copy(update={"findings": ranked})
    return report.model_dump_json(indent=indent)

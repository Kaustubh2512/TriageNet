"""Report renderers: the same ``Report`` as JSON, Markdown or HTML.

Renderers are pure functions over the model, so the CLI and API can choose a
format without touching the pipeline. Each format has its own escaping rules;
the shared rule is that no captured string is ever treated as trusted markup.
"""

from enum import StrEnum

from triagenet.models import Report
from triagenet.report.html_report import render_html
from triagenet.report.json_report import render_json
from triagenet.report.markdown_report import render_markdown

__all__ = [
    "ReportFormat",
    "render_html",
    "render_json",
    "render_markdown",
    "render_report",
]


class ReportFormat(StrEnum):
    """Supported output formats."""

    JSON = "json"
    MARKDOWN = "markdown"
    HTML = "html"


def render_report(report: Report, report_format: ReportFormat | str) -> str:
    """Render ``report`` in the requested format.

    Accepting the raw string keeps the CLI/API boundary simple while still
    rejecting typos with a clear error instead of silently choosing a default.
    """
    try:
        selected = ReportFormat(report_format)
    except ValueError as exc:
        supported = ", ".join(item.value for item in ReportFormat)
        raise ValueError(f"unsupported report format: {report_format!r} ({supported})") from exc

    match selected:
        case ReportFormat.JSON:
            return render_json(report)
        case ReportFormat.MARKDOWN:
            return render_markdown(report)
        case ReportFormat.HTML:
            return render_html(report)

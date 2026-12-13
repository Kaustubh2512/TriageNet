"""Compose parse output into a scored, human-triageable report.

This is the seam between the detection pipeline and the renderers added in the
next phase. Keeping the composition here means the CLI and the API share exactly
one code path.
"""

from triagenet.config import Settings
from triagenet.detectors import DetectionContext, run_detectors
from triagenet.enrichment import EnrichmentOutcome, enrich_findings
from triagenet.iocs import extract_iocs
from triagenet.models import Finding, Report, TimelineEvent
from triagenet.parser.pcap_reader import ParsedCapture
from triagenet.scoring import score_findings
from triagenet.verdict import decide_verdict

_MAX_TIMELINE_EVENTS = 50
_MAX_NEXT_STEPS = 6


def triage_capture(
    capture: ParsedCapture,
    settings: Settings,
    *,
    filename: str | None = None,
    enrichment: EnrichmentOutcome | None = None,
    analysis_seconds: float = 0.0,
) -> Report:
    """Run detect -> enrich -> score -> verdict -> IOCs over a parsed capture.

    ``enrichment`` can be supplied when a caller already has a result (the API
    will reuse it across reports); otherwise it is computed here.
    """
    findings = run_detectors(DetectionContext(capture=capture, settings=settings))
    outcome = enrichment if enrichment is not None else enrich_findings(findings, settings)
    # Rank here so every consumer (JSON, Markdown, HTML, API) sees the same order.
    scored = sorted(
        score_findings(findings, settings, outcome),
        key=lambda finding: (-finding.risk_score, finding.first_seen, finding.title),
    )
    decision = decide_verdict(scored, settings)

    return Report(
        filename=filename,
        verdict=decision.verdict,
        verdict_reason=decision.reason,
        stats=capture.stats,
        findings=scored,
        iocs=extract_iocs(capture, scored, settings),
        timeline=_timeline(scored),
        next_steps=_next_steps(scored),
        enrichment_enabled=outcome.enabled,
        warnings=[*capture.warnings, *outcome.warnings],
        analysis_seconds=analysis_seconds,
    )


def _timeline(findings: list[Finding]) -> list[TimelineEvent]:
    """Turn findings into chronological events for the report timeline."""
    ordered = sorted(findings, key=lambda finding: (finding.first_seen, finding.title))
    return [
        TimelineEvent(
            timestamp=finding.first_seen,
            summary=finding.title,
            finding_id=finding.id,
        )
        for finding in ordered[:_MAX_TIMELINE_EVENTS]
    ]


def _next_steps(findings: list[Finding]) -> list[str]:
    """Collect recommended actions from the highest-scoring findings."""
    steps: list[str] = []
    seen: set[str] = set()
    for finding in sorted(findings, key=lambda item: item.risk_score, reverse=True):
        for action in finding.recommended_actions:
            if action in seen:
                continue
            seen.add(action)
            steps.append(action)
            if len(steps) >= _MAX_NEXT_STEPS:
                return steps
    return steps

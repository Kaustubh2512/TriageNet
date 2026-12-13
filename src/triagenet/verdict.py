"""Verdict selection for a completed analysis.

The highest finding score drives the verdict, because one confirmed incident is
enough to escalate even when everything else is quiet. A critical finding always
escalates regardless of its numeric score, so severity cannot be diluted by a
low confidence value.
"""

from dataclasses import dataclass

from triagenet.config import Settings
from triagenet.models import Finding, Severity, Verdict


@dataclass(frozen=True)
class VerdictDecision:
    """A verdict plus the sentence an analyst sees next to it."""

    verdict: Verdict
    reason: str


def decide_verdict(findings: list[Finding], settings: Settings) -> VerdictDecision:
    """Choose ESCALATE, INVESTIGATE or CLOSE from the scored findings."""
    if not findings:
        return VerdictDecision(
            verdict=Verdict.CLOSE,
            reason="No findings met the detection thresholds.",
        )

    top = max(findings, key=lambda finding: (finding.risk_score, finding.title))
    critical = next(
        (finding for finding in findings if finding.severity is Severity.CRITICAL),
        None,
    )
    if critical is not None:
        return VerdictDecision(
            verdict=Verdict.ESCALATE,
            reason=f"Critical finding '{critical.title}' requires immediate escalation.",
        )
    if top.risk_score >= settings.verdict_escalate_score:
        return VerdictDecision(
            verdict=Verdict.ESCALATE,
            reason=(
                f"Highest risk score {top.risk_score} is at or above the "
                f"{settings.verdict_escalate_score} escalation threshold "
                f"('{top.title}')."
            ),
        )
    if top.risk_score >= settings.verdict_investigate_score:
        return VerdictDecision(
            verdict=Verdict.INVESTIGATE,
            reason=(
                f"Highest risk score {top.risk_score} falls in the "
                f"{settings.verdict_investigate_score}-"
                f"{settings.verdict_escalate_score - 1} investigate band "
                f"('{top.title}')."
            ),
        )
    return VerdictDecision(
        verdict=Verdict.CLOSE,
        reason=(
            f"Highest risk score {top.risk_score} is below the "
            f"{settings.verdict_investigate_score} investigate threshold."
        ),
    )

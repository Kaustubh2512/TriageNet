"""Risk scoring.

The score is deliberately simple so an analyst can reproduce it by hand:

    severity weight x confidence  (+15 malicious intel, +10 repeat source)

Confidence scales the severity weight because a weak signal should not outrank
a strong one. Bonuses are flat because they are corroboration, not new evidence.
"""

from collections import Counter
from math import floor

from triagenet.config import Settings
from triagenet.enrichment import EnrichmentOutcome, IpEnrichment
from triagenet.models import Finding


def score_findings(
    findings: list[Finding],
    settings: Settings,
    enrichment: EnrichmentOutcome | None = None,
) -> list[Finding]:
    """Return copies of ``findings`` with ``risk_score`` and reasons filled in.

    Copies keep the detector output immutable, which makes it easy to compare a
    raw finding with its scored version in tests or a debugger.
    """
    outcome = enrichment or EnrichmentOutcome(enabled=False)
    source_counts = Counter(finding.src_ip for finding in findings)
    return [
        _score_one(finding, settings, outcome, source_counts[finding.src_ip])
        for finding in findings
    ]


def _score_one(
    finding: Finding,
    settings: Settings,
    enrichment: EnrichmentOutcome,
    source_count: int,
) -> Finding:
    """Compute one finding's score and the human-readable reasons behind it."""
    weight = settings.severity_weights[finding.severity.value]
    # Half-up rounding avoids Python's banker's rounding producing surprising
    # one-point differences between otherwise identical findings.
    base = floor(weight * finding.confidence + 0.5)
    score = base
    reasons = [
        f"{finding.severity.value} weight {weight} x {finding.confidence:.2f} confidence = {base}"
    ]

    flagged = _malicious_endpoint(finding, enrichment)
    if flagged is not None:
        score += settings.enrichment_bonus
        reasons.append(f"{flagged.summary} (+{settings.enrichment_bonus})")

    if source_count > 1:
        score += settings.repeat_ip_bonus
        reasons.append(
            f"Source {finding.src_ip} appears in {source_count} findings "
            f"(+{settings.repeat_ip_bonus})"
        )

    return finding.model_copy(
        update={"risk_score": min(100, max(0, score)), "score_reasons": reasons}
    )


def _malicious_endpoint(
    finding: Finding,
    enrichment: EnrichmentOutcome,
) -> IpEnrichment | None:
    """Return the first malicious enrichment verdict for the finding's endpoints."""
    for ip in (finding.dst_ip, finding.src_ip):
        result = enrichment.results.get(ip)
        if result is not None and result.malicious:
            return result
    return None

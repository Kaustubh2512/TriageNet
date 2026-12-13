"""Shared enrichment models.

An enrichment result is deliberately provider-agnostic: the scoring stage only
needs to know whether an address was flagged, how strongly, and why. Keeping the
provider's raw JSON out of this model means a vendor schema change can never
leak into the report or the scoring maths.
"""

from pydantic import BaseModel, ConfigDict, Field

from triagenet.models import IPAddress


class EnrichmentError(Exception):
    """Raised when a provider cannot return a usable answer."""


class IpEnrichment(BaseModel):
    """The combined verdict for one IP address from all enrichment sources."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ip: IPAddress
    # Comma-joined source names, e.g. ``"local,abuseipdb"``.
    source: str = Field(min_length=1, max_length=64)
    malicious: bool = False
    score: int = Field(default=0, ge=0, le=100)
    reports: int = Field(default=0, ge=0)
    summary: str = Field(min_length=1, max_length=400)


def merge_enrichment(ip: IPAddress, results: list[IpEnrichment]) -> IpEnrichment:
    """Combine per-provider results into one verdict for an address.

    A single malicious provider is enough to flag the address; the highest score
    wins because vendors disagree and the analyst should see the strongest
    evidence. Reports are not summed: one vendor saying "12 reports" and another
    saying "4 engines" are different units.
    """
    if not results:
        raise ValueError("merge_enrichment requires at least one result")

    sources = ", ".join(dict.fromkeys(result.source for result in results))
    summaries = "; ".join(result.summary for result in results)
    return IpEnrichment(
        ip=ip,
        source=sources,
        malicious=any(result.malicious for result in results),
        score=max(result.score for result in results),
        reports=max(result.reports for result in results),
        summary=summaries[:400],
    )

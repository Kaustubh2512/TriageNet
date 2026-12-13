"""Enrichment orchestration.

The orchestrator decides *which* addresses may be looked up, enforces the
per-report budget, reuses cached answers, and merges provider verdicts. Private
addresses are answered by local rules and never leave the machine.
"""

from dataclasses import dataclass, field

from triagenet.config import Settings
from triagenet.enrichment.abuseipdb import AbuseIpdbClient
from triagenet.enrichment.base import EnrichmentError, IpEnrichment, merge_enrichment
from triagenet.enrichment.cache import TtlCache
from triagenet.enrichment.http import JsonApiClient
from triagenet.enrichment.local_rules import evaluate_local
from triagenet.enrichment.virustotal import VirusTotalClient
from triagenet.models import Finding, IPAddress

__all__ = [
    "AbuseIpdbClient",
    "EnrichmentError",
    "EnrichmentOutcome",
    "IpEnrichment",
    "TtlCache",
    "VirusTotalClient",
    "clear_cache",
    "enrich_findings",
]

# Shared across analyses in one process so a repeated upload is cheap. Tests
# clear it explicitly when they need a cold cache.
_DEFAULT_CACHE = TtlCache()


def clear_cache() -> None:
    """Drop process-local enrichment entries; used by tests and settings reloads."""
    _DEFAULT_CACHE.clear()


@dataclass(frozen=True)
class EnrichmentOutcome:
    """Everything the scoring and report stages need from enrichment."""

    enabled: bool
    results: dict[IPAddress, IpEnrichment] = field(default_factory=dict)
    lookups: int = 0
    warnings: list[str] = field(default_factory=list)


def enrich_findings(
    findings: list[Finding],
    settings: Settings,
    *,
    abuseipdb: AbuseIpdbClient | None = None,
    virustotal: VirusTotalClient | None = None,
    cache: TtlCache | None = None,
) -> EnrichmentOutcome:
    """Enrich the addresses referenced by ``findings``.

    Injected clients are used as-is and stay owned by the caller; clients built
    here are closed before returning. That makes production calls self-cleaning
    while tests can share a mocked transport.
    """
    if not settings.enrichment_enabled:
        return EnrichmentOutcome(
            enabled=False,
            warnings=["Enrichment disabled by configuration."],
        )

    warnings: list[str] = []
    owned: list[JsonApiClient] = []
    providers: list[tuple[str, AbuseIpdbClient | VirusTotalClient]] = []
    try:
        if abuseipdb is None:
            abuseipdb = _build_abuseipdb(settings, warnings, owned)
        if virustotal is None:
            virustotal = _build_virustotal(settings, warnings, owned)
        if abuseipdb is not None:
            providers.append(("abuseipdb", abuseipdb))
        if virustotal is not None:
            providers.append(("virustotal", virustotal))
        if not providers:
            warnings.append("No threat-intel API keys configured; external enrichment skipped.")

        return _run_lookups(findings, settings, providers, cache or _DEFAULT_CACHE, warnings)
    finally:
        for client in owned:
            client.close()


def _build_abuseipdb(
    settings: Settings,
    warnings: list[str],
    owned: list[JsonApiClient],
) -> AbuseIpdbClient | None:
    """Create the AbuseIPDB client when it is configured and rate-limited."""
    if settings.abuseipdb_key is None:
        return None
    if settings.abuseipdb_requests_per_minute <= 0:
        warnings.append("AbuseIPDB key is set but its rate limit is 0; skipping AbuseIPDB.")
        return None
    client = AbuseIpdbClient(
        settings.abuseipdb_key.get_secret_value(),
        requests_per_minute=settings.abuseipdb_requests_per_minute,
        malicious_threshold=settings.enrichment_malicious_threshold,
        timeout_s=settings.enrichment_timeout_s,
    )
    owned.append(client)
    return client


def _build_virustotal(
    settings: Settings,
    warnings: list[str],
    owned: list[JsonApiClient],
) -> VirusTotalClient | None:
    """Create the VirusTotal client when it is configured and rate-limited."""
    if settings.vt_key is None:
        return None
    if settings.vt_requests_per_minute <= 0:
        warnings.append("VirusTotal key is set but its rate limit is 0; skipping VirusTotal.")
        return None
    client = VirusTotalClient(
        settings.vt_key.get_secret_value(),
        requests_per_minute=settings.vt_requests_per_minute,
        malicious_min_engines=settings.vt_malicious_min_engines,
        timeout_s=settings.enrichment_timeout_s,
    )
    owned.append(client)
    return client


def _run_lookups(
    findings: list[Finding],
    settings: Settings,
    providers: list[tuple[str, AbuseIpdbClient | VirusTotalClient]],
    cache: TtlCache,
    warnings: list[str],
) -> EnrichmentOutcome:
    """Walk the candidate addresses, honouring the budget and the cache."""
    results: dict[IPAddress, IpEnrichment] = {}
    lookups = 0
    budget_hit = False
    for ip in _candidate_ips(findings):
        local = evaluate_local(ip, settings)
        if local is not None and not ip.is_global:
            results[ip] = local
            continue

        parts = [local] if local is not None else []
        for name, client in providers:
            cached = cache.get(name, ip)
            if cached is not None:
                parts.append(cached)
                continue
            if lookups >= settings.enrichment_max_lookups:
                budget_hit = True
                continue
            lookups += 1
            try:
                value = client.lookup(ip)
            except EnrichmentError as exc:
                warnings.append(f"{name} lookup for {ip} failed: {exc}")
                continue
            cache.put(name, ip, value, settings.enrichment_cache_ttl_s)
            parts.append(value)

        if parts:
            results[ip] = merge_enrichment(ip, parts)

    if budget_hit:
        warnings.append(
            f"Enrichment lookup limit ({settings.enrichment_max_lookups}) reached; "
            "some addresses were not checked."
        )
    return EnrichmentOutcome(
        enabled=bool(providers),
        results=results,
        lookups=lookups,
        warnings=warnings,
    )


def _candidate_ips(findings: list[Finding]) -> list[IPAddress]:
    """Return unique finding endpoints, destinations first.

    Destinations are usually the external service an analyst wants intel on, so
    they should win when the per-report budget runs out.
    """
    ordered: list[IPAddress] = []
    seen: set[IPAddress] = set()
    for finding in findings:
        for ip in (finding.dst_ip, finding.src_ip):
            if ip not in seen:
                seen.add(ip)
                ordered.append(ip)
    return ordered

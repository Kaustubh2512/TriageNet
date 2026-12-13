"""Tests for threat-intel enrichment.

Providers are exercised through ``httpx.MockTransport`` so the suite never makes
a network call. The orchestrator tests cover the safety rules: private addresses
stay local, the budget is enforced, and a vendor failure is a warning.
"""

from datetime import UTC, datetime
from ipaddress import ip_address

import httpx
import pytest

from triagenet.config import Settings
from triagenet.enrichment import (
    AbuseIpdbClient,
    EnrichmentError,
    IpEnrichment,
    TtlCache,
    VirusTotalClient,
    clear_cache,
    enrich_findings,
)
from triagenet.enrichment.base import merge_enrichment
from triagenet.enrichment.http import RateLimiter
from triagenet.models import Finding, MitreRef, Severity

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
MITRE = MitreRef(technique_id="T1046", technique_name="Network Service Discovery")
PUBLIC_IP = ip_address("8.8.8.8")
SECOND_PUBLIC_IP = ip_address("1.1.1.1")


@pytest.fixture(autouse=True)
def clean_cache() -> None:
    """Keep the process-local cache from leaking between tests."""
    clear_cache()


def make_settings(**overrides: object) -> Settings:
    """Build settings without reading a developer ``.env`` file."""
    return Settings(_env_file=None, **overrides)


def make_finding(**overrides: object) -> Finding:
    """Build a valid finding, overriding only what a test cares about."""
    fields: dict[str, object] = {
        "title": "Port scan",
        "severity": Severity.MEDIUM,
        "confidence": 0.8,
        "src_ip": "10.0.0.5",
        "dst_ip": "10.0.0.9",
        "evidence": ["SYN to 20 ports"],
        "first_seen": NOW,
        "last_seen": NOW,
        "mitre": MITRE,
    }
    fields.update(overrides)
    return Finding(**fields)


def abuseipdb_transport(
    score: int = 95,
    reports: int = 42,
    calls: list[str] | None = None,
) -> httpx.MockTransport:
    """Build a mock AbuseIPDB endpoint that records requested addresses."""

    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(request.url.params["ipAddress"])
        assert request.url.path == "/api/v2/check"
        assert request.headers["Key"] == "test-key"
        return httpx.Response(
            200,
            json={"data": {"abuseConfidenceScore": score, "totalReports": reports}},
        )

    return httpx.MockTransport(handler)


def virustotal_transport(
    malicious: int = 5,
    suspicious: int = 1,
) -> httpx.MockTransport:
    """Build a mock VirusTotal endpoint with a full analysis-stats block."""

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["x-apikey"] == "vt-key"
        assert request.url.path.startswith("/api/v3/ip_addresses/")
        stats = {
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": 60,
            "undetected": 4,
            "timeout": 0,
        }
        return httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": stats}}})

    return httpx.MockTransport(handler)


def test_abuseipdb_parses_score_and_reports() -> None:
    calls: list[str] = []
    client = AbuseIpdbClient(
        "test-key",
        requests_per_minute=6_000,
        transport=abuseipdb_transport(calls=calls),
    )

    result = client.lookup(PUBLIC_IP)
    client.close()

    assert calls == ["8.8.8.8"]
    assert result.source == "abuseipdb"
    assert result.malicious is True
    assert result.score == 95
    assert result.reports == 42


def test_virustotal_counts_flagged_engines() -> None:
    client = VirusTotalClient(
        "vt-key",
        requests_per_minute=6_000,
        transport=virustotal_transport(),
    )

    result = client.lookup(PUBLIC_IP)
    client.close()

    assert result.source == "virustotal"
    assert result.reports == 6
    assert result.malicious is True
    # 6 flagged out of 70 engines.
    assert result.score == 9


def test_provider_http_errors_become_enrichment_errors() -> None:
    transport = httpx.MockTransport(lambda request: httpx.Response(500))
    client = AbuseIpdbClient("test-key", requests_per_minute=6_000, transport=transport)

    with pytest.raises(EnrichmentError, match="request failed"):
        client.lookup(PUBLIC_IP)
    client.close()


def test_provider_missing_fields_become_enrichment_errors() -> None:
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json={"data": {}}))
    client = VirusTotalClient("vt-key", requests_per_minute=6_000, transport=transport)

    with pytest.raises(EnrichmentError, match="last_analysis_stats"):
        client.lookup(PUBLIC_IP)
    client.close()


def test_rate_limiter_sleeps_for_the_remaining_interval() -> None:
    now = [0.0]
    sleeps: list[float] = []

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        now[0] += seconds

    limiter = RateLimiter(2, clock=lambda: now[0], sleep=fake_sleep)
    limiter.wait()
    now[0] = 1.0
    limiter.wait()

    assert sleeps == [29.0]


def test_rate_limiter_rejects_zero() -> None:
    with pytest.raises(EnrichmentError):
        RateLimiter(0)


def test_cache_expires_entries() -> None:
    now = [0.0]
    cache = TtlCache(clock=lambda: now[0])
    value = IpEnrichment(ip=PUBLIC_IP, source="test", summary="ok")

    cache.put("abuseipdb", PUBLIC_IP, value, ttl_s=10)
    assert cache.get("abuseipdb", PUBLIC_IP) == value

    now[0] = 10.0
    assert cache.get("abuseipdb", PUBLIC_IP) is None


def test_merge_takes_the_strongest_verdict() -> None:
    first = IpEnrichment(
        ip=PUBLIC_IP,
        source="abuseipdb",
        malicious=False,
        score=20,
        reports=2,
        summary="low",
    )
    second = IpEnrichment(
        ip=PUBLIC_IP,
        source="virustotal",
        malicious=True,
        score=80,
        reports=7,
        summary="high",
    )

    merged = merge_enrichment(PUBLIC_IP, [first, second])

    assert merged.malicious is True
    assert merged.score == 80
    assert merged.source == "abuseipdb, virustotal"


def test_private_addresses_never_reach_a_provider() -> None:
    def fail_on_call(request: httpx.Request) -> httpx.Response:
        raise AssertionError("private addresses must not be sent to a provider")

    client = AbuseIpdbClient(
        "test-key",
        requests_per_minute=6_000,
        transport=httpx.MockTransport(fail_on_call),
    )

    outcome = enrich_findings([make_finding()], make_settings(), abuseipdb=client)
    client.close()

    assert outcome.lookups == 0
    assert outcome.results[ip_address("10.0.0.5")].malicious is False
    assert "private or reserved" in outcome.results[ip_address("10.0.0.5")].summary


def test_local_deny_list_marks_an_address_malicious() -> None:
    outcome = enrich_findings(
        [make_finding()],
        make_settings(local_bad_ips=("10.0.0.5",)),
    )

    result = outcome.results[ip_address("10.0.0.5")]
    assert result.malicious is True
    assert result.source == "local"


def test_public_address_uses_the_injected_provider() -> None:
    finding = make_finding(dst_ip="8.8.8.8", src_ip="10.0.0.5")
    client = AbuseIpdbClient(
        "test-key",
        requests_per_minute=6_000,
        transport=abuseipdb_transport(),
    )

    outcome = enrich_findings([finding], make_settings(), abuseipdb=client)
    client.close()

    result = outcome.results[PUBLIC_IP]
    assert outcome.lookups == 1
    assert result.malicious is True
    assert result.score == 95


def test_missing_keys_disable_external_lookups() -> None:
    outcome = enrich_findings([make_finding(dst_ip="8.8.8.8")], make_settings())

    assert outcome.enabled is False
    assert outcome.lookups == 0
    assert any("No threat-intel API keys" in warning for warning in outcome.warnings)


def test_enrichment_can_be_disabled_entirely() -> None:
    outcome = enrich_findings([make_finding()], make_settings(enrichment_enabled=False))

    assert outcome.enabled is False
    assert outcome.results == {}
    assert any("disabled" in warning for warning in outcome.warnings)


def test_lookup_budget_stops_extra_requests() -> None:
    calls: list[str] = []
    client = AbuseIpdbClient(
        "test-key",
        requests_per_minute=6_000,
        transport=abuseipdb_transport(score=10, calls=calls),
    )
    findings = [
        make_finding(title="First", dst_ip="8.8.8.8"),
        make_finding(title="Second", dst_ip="1.1.1.1"),
    ]

    outcome = enrich_findings(
        findings,
        make_settings(enrichment_max_lookups=1),
        abuseipdb=client,
    )
    client.close()

    assert outcome.lookups == 1
    assert calls == ["8.8.8.8"]
    assert SECOND_PUBLIC_IP not in outcome.results
    assert any("lookup limit" in warning for warning in outcome.warnings)


def test_cache_prevents_a_repeated_lookup() -> None:
    calls: list[str] = []
    client = AbuseIpdbClient(
        "test-key",
        requests_per_minute=6_000,
        transport=abuseipdb_transport(score=10, calls=calls),
    )
    settings = make_settings()
    cache = TtlCache()
    finding = [make_finding(dst_ip="8.8.8.8")]

    first = enrich_findings(finding, settings, abuseipdb=client, cache=cache)
    second = enrich_findings(finding, settings, abuseipdb=client, cache=cache)
    client.close()

    assert first.lookups == 1
    assert second.lookups == 0
    assert calls == ["8.8.8.8"]
    assert second.results[PUBLIC_IP].score == 10


def test_provider_failures_are_reported_as_warnings() -> None:
    transport = httpx.MockTransport(lambda request: httpx.Response(503))
    client = AbuseIpdbClient("test-key", requests_per_minute=6_000, transport=transport)

    outcome = enrich_findings([make_finding(dst_ip="8.8.8.8")], make_settings(), abuseipdb=client)
    client.close()

    assert outcome.lookups == 1
    assert PUBLIC_IP not in outcome.results
    assert any("abuseipdb lookup for 8.8.8.8 failed" in warning for warning in outcome.warnings)


def test_key_with_zero_rate_limit_is_skipped() -> None:
    settings = Settings(
        _env_file=None,
        ABUSEIPDB_KEY="secret",
        abuseipdb_requests_per_minute=0,
    )

    outcome = enrich_findings([make_finding(dst_ip="8.8.8.8")], settings)

    assert outcome.enabled is False
    assert any("rate limit is 0" in warning for warning in outcome.warnings)


def test_both_providers_are_merged() -> None:
    abuse = AbuseIpdbClient(
        "test-key",
        requests_per_minute=6_000,
        transport=abuseipdb_transport(score=20),
    )
    vt = VirusTotalClient(
        "vt-key",
        requests_per_minute=6_000,
        transport=virustotal_transport(malicious=0, suspicious=0),
    )

    outcome = enrich_findings(
        [make_finding(dst_ip="8.8.8.8")],
        make_settings(),
        abuseipdb=abuse,
        virustotal=vt,
    )
    abuse.close()
    vt.close()

    result = outcome.results[PUBLIC_IP]
    assert result.source == "abuseipdb, virustotal"
    assert result.malicious is False
    assert outcome.lookups == 2

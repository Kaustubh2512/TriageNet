"""Tests for IOC extraction."""

from datetime import UTC, datetime

from triagenet.config import Settings
from triagenet.iocs import extract_iocs
from triagenet.models import CaptureStats, Finding, Ioc, IocType, MitreRef, Severity
from triagenet.parser.pcap_reader import ParsedCapture
from triagenet.parser.protocols import DnsObservation, HttpRequest, TlsClientHello

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
MITRE = MitreRef(technique_id="T1048", technique_name="Exfiltration Over Alternative Protocol")
CLIENT = "10.0.0.5"
TARGET = "203.0.113.20"
RESOLVER = "10.0.0.53"


def make_settings(**overrides: object) -> Settings:
    """Build settings without reading a developer ``.env`` file."""
    return Settings(_env_file=None, **overrides)


def make_finding(**overrides: object) -> Finding:
    """Build a valid finding whose endpoints link observations."""
    fields: dict[str, object] = {
        "title": "Large outbound transfer",
        "severity": Severity.HIGH,
        "confidence": 0.8,
        "src_ip": CLIENT,
        "dst_ip": TARGET,
        "evidence": ["12 MiB uploaded"],
        "first_seen": NOW,
        "last_seen": NOW,
        "mitre": MITRE,
    }
    fields.update(overrides)
    return Finding(**fields)


def make_capture(**overrides: object) -> ParsedCapture:
    """Build an empty capture, overriding only the observation lists."""
    fields: dict[str, object] = {
        "stats": CaptureStats(
            packets_read=0,
            packets_analyzed=0,
            bytes_total=0,
            flows=0,
            duration_s=0.0,
        ),
    }
    fields.update(overrides)
    return ParsedCapture(**fields)


def values(iocs: list[Ioc], ioc_type: IocType) -> set[str]:
    """Return the values of one IOC type."""
    return {ioc.value for ioc in iocs if ioc.type is ioc_type}


def test_iocs_cover_finding_endpoints_and_linked_traffic() -> None:
    capture = make_capture(
        dns=[
            DnsObservation(
                ts=1.0,
                src_ip=CLIENT,
                dst_ip=RESOLVER,
                query_name="evil.example",
                query_type="A",
            ),
            DnsObservation(
                ts=1.1,
                src_ip=RESOLVER,
                dst_ip=CLIENT,
                query_name="ignored-response.example",
                query_type="A",
                is_response=True,
                response_code=3,
            ),
        ],
        tls=[
            TlsClientHello(
                ts=2.0,
                src_ip=CLIENT,
                dst_ip=TARGET,
                dst_port=443,
                sni="tls.example",
            )
        ],
        http=[
            HttpRequest(
                ts=3.0,
                src_ip=CLIENT,
                dst_ip=TARGET,
                dst_port=80,
                method="POST",
                host="web.example",
                uri="/login",
                user_agent="sqlmap/1.7",
            )
        ],
    )

    iocs = extract_iocs(capture, [make_finding()], make_settings())

    assert values(iocs, IocType.IP) == {CLIENT, TARGET}
    assert values(iocs, IocType.DOMAIN) == {"evil.example", "tls.example", "web.example"}
    assert values(iocs, IocType.URL) == {"http://web.example/login"}
    assert values(iocs, IocType.USER_AGENT) == {"sqlmap/1.7"}


def test_unrelated_traffic_is_not_promoted() -> None:
    capture = make_capture(
        dns=[
            DnsObservation(
                ts=1.0,
                src_ip="192.168.1.50",
                dst_ip="192.168.1.53",
                query_name="boring.example",
                query_type="A",
            )
        ],
        http=[
            HttpRequest(
                ts=2.0,
                src_ip="192.168.1.50",
                dst_ip="192.168.1.80",
                method="GET",
                host="boring.example",
                uri="/",
                user_agent="Mozilla/5.0",
            )
        ],
    )

    iocs = extract_iocs(capture, [make_finding()], make_settings())

    assert values(iocs, IocType.DOMAIN) == set()
    assert values(iocs, IocType.URL) == set()
    assert values(iocs, IocType.USER_AGENT) == set()


def test_iocs_are_deduplicated() -> None:
    capture = make_capture(
        dns=[
            DnsObservation(
                ts=1.0,
                src_ip=CLIENT,
                dst_ip=RESOLVER,
                query_name="evil.example",
                query_type="A",
            ),
            DnsObservation(
                ts=1.1,
                src_ip=CLIENT,
                dst_ip=RESOLVER,
                query_name="evil.example",
                query_type="AAAA",
            ),
        ]
    )

    iocs = extract_iocs(capture, [make_finding()], make_settings())

    assert len([ioc for ioc in iocs if ioc.value == "evil.example"]) == 1


def test_ioc_cap_is_enforced() -> None:
    capture = make_capture(
        dns=[
            DnsObservation(
                ts=float(index),
                src_ip=CLIENT,
                dst_ip=RESOLVER,
                query_name=f"host{index}.example",
                query_type="A",
            )
            for index in range(10)
        ]
    )

    iocs = extract_iocs(capture, [make_finding()], make_settings(max_iocs=3))

    assert len(iocs) == 3


def test_https_url_is_used_for_port_443() -> None:
    capture = make_capture(
        http=[
            HttpRequest(
                ts=1.0,
                src_ip=CLIENT,
                dst_ip=TARGET,
                dst_port=443,
                method="GET",
                host="secure.example",
                uri="/path?q=1",
            )
        ]
    )

    iocs = extract_iocs(capture, [make_finding()], make_settings())

    assert values(iocs, IocType.URL) == {"https://secure.example/path?q=1"}


def test_absolute_request_uri_is_preserved() -> None:
    capture = make_capture(
        http=[
            HttpRequest(
                ts=1.0,
                src_ip=CLIENT,
                dst_ip=TARGET,
                method="GET",
                host="",
                uri="http://proxy.example/absolute",
            )
        ]
    )

    iocs = extract_iocs(capture, [make_finding()], make_settings())

    assert values(iocs, IocType.URL) == {"http://proxy.example/absolute"}


def test_plain_browser_user_agent_is_not_an_ioc() -> None:
    capture = make_capture(
        http=[
            HttpRequest(
                ts=1.0,
                src_ip=CLIENT,
                dst_ip=TARGET,
                method="GET",
                host="web.example",
                uri="/",
                user_agent="Mozilla/5.0",
            )
        ]
    )

    iocs = extract_iocs(capture, [make_finding()], make_settings())

    assert values(iocs, IocType.USER_AGENT) == set()


def test_no_findings_means_no_iocs() -> None:
    capture = make_capture(
        dns=[
            DnsObservation(
                ts=1.0,
                src_ip=CLIENT,
                dst_ip=RESOLVER,
                query_name="evil.example",
                query_type="A",
            )
        ]
    )

    assert extract_iocs(capture, [], make_settings()) == []

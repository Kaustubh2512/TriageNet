"""Unit tests for the nine detectors.

Each detector gets at least one positive case and one near-miss negative case, so
a regression that removes a threshold shows up as a newly firing finding.
"""

from triagenet.config import Settings
from triagenet.detectors.arp_spoofing import ArpSpoofingDetector
from triagenet.detectors.base import DetectionContext, build_finding, clamp_confidence
from triagenet.detectors.beaconing import BeaconingDetector
from triagenet.detectors.brute_force import BruteForceDetector
from triagenet.detectors.cleartext_credentials import CleartextCredentialsDetector
from triagenet.detectors.data_exfiltration import DataExfiltrationDetector
from triagenet.detectors.dns_anomaly import DnsAnomalyDetector
from triagenet.detectors.icmp_sweep import IcmpSweepDetector
from triagenet.detectors.mitre import DGA
from triagenet.detectors.port_scan import PortScanDetector
from triagenet.detectors.suspicious_services import SuspiciousServicesDetector
from triagenet.models import (
    CaptureStats,
    Flow,
    Protocol,
    Severity,
)
from triagenet.parser.pcap_reader import ParsedCapture
from triagenet.parser.protocols import (
    ArpEvent,
    DnsObservation,
    FtpCommand,
    HttpFormSecret,
    HttpRequest,
    IcmpEcho,
)

CLIENT = "10.0.0.5"
TARGET = "10.0.0.9"
RESOLVER = "10.0.0.53"
START = 1_700_000_000.0


def make_settings(**overrides: object) -> Settings:
    """Build settings without reading a developer ``.env`` file."""
    return Settings(_env_file=None, **overrides)


def make_context(
    *, settings: Settings | None = None, **capture_overrides: object
) -> DetectionContext:
    """Build a detection context around optional flow/observation lists."""
    fields: dict[str, object] = {
        "stats": CaptureStats(
            packets_read=0,
            packets_analyzed=0,
            bytes_total=0,
            flows=0,
            duration_s=0.0,
        ),
        "flows": [],
        "dns": [],
        "http": [],
        "ftp": [],
        "icmp_echoes": [],
        "arp": [],
    }
    fields.update(capture_overrides)
    capture = ParsedCapture(**fields)
    return DetectionContext(capture=capture, settings=settings or make_settings())


def make_flow(**overrides: object) -> Flow:
    """Build a valid TCP flow, overriding only what a test cares about."""
    fields: dict[str, object] = {
        "src_ip": CLIENT,
        "dst_ip": TARGET,
        "src_port": 45_000,
        "dst_port": 443,
        "protocol": Protocol.TCP,
        "start_ts": START,
        "last_ts": START + 1.0,
        "packets_out": 1,
        "packets_in": 0,
        "bytes_out": 100,
        "bytes_in": 0,
        "syn_count": 1,
        "handshake_completed": False,
    }
    fields.update(overrides)
    if "last_ts" not in overrides:
        fields["last_ts"] = float(fields["start_ts"]) + 1.0
    return Flow(**fields)


def make_dns(**overrides: object) -> DnsObservation:
    """Build a valid DNS observation."""
    fields: dict[str, object] = {
        "ts": START,
        "src_ip": CLIENT,
        "dst_ip": RESOLVER,
        "query_name": "example.com",
        "query_type": "A",
        "is_response": False,
    }
    fields.update(overrides)
    return DnsObservation(**fields)


# --- Port scan -------------------------------------------------------------


def test_port_scan_detects_many_incomplete_ports() -> None:
    flows = [
        make_flow(dst_port=1_000 + index, src_port=40_000 + index, start_ts=START + index * 0.1)
        for index in range(25)
    ]

    findings = PortScanDetector().run(make_context(flows=flows))

    assert len(findings) == 1
    assert "port scan" in findings[0].title.lower()
    assert findings[0].mitre.technique_id == "T1046"


def test_port_scan_ignores_completed_connections() -> None:
    flows = [
        make_flow(
            dst_port=1_000 + index,
            src_port=40_000 + index,
            start_ts=START + index * 0.1,
            handshake_completed=True,
        )
        for index in range(25)
    ]

    assert PortScanDetector().run(make_context(flows=flows)) == []


def test_port_scan_ignores_attempts_spread_beyond_the_window() -> None:
    flows = [
        make_flow(dst_port=1_000 + index, src_port=40_000 + index, start_ts=START + index * 10)
        for index in range(25)
    ]

    assert PortScanDetector().run(make_context(flows=flows)) == []


def test_port_scan_detects_horizontal_scan() -> None:
    flows = [
        make_flow(
            dst_ip=f"10.0.1.{index + 1}",
            dst_port=445,
            src_port=40_000 + index,
            start_ts=START + index * 0.1,
        )
        for index in range(20)
    ]

    findings = PortScanDetector().run(make_context(flows=flows))

    assert len(findings) == 1
    assert any("distinct destination hosts" in item for item in findings[0].evidence)


# --- Brute force -----------------------------------------------------------


def test_brute_force_detects_short_repeated_logins() -> None:
    flows = [
        make_flow(
            src_port=42_000 + index,
            dst_port=22,
            start_ts=START + index * 5,
            last_ts=START + index * 5 + 0.5,
        )
        for index in range(10)
    ]

    findings = BruteForceDetector().run(make_context(flows=flows))

    assert len(findings) == 1
    assert findings[0].mitre.technique_id == "T1110.001"


def test_brute_force_ignores_long_sessions() -> None:
    flows = [
        make_flow(
            src_port=42_000 + index,
            dst_port=22,
            start_ts=START + index * 5,
            last_ts=START + index * 5 + 30,
        )
        for index in range(10)
    ]

    assert BruteForceDetector().run(make_context(flows=flows)) == []


def test_brute_force_ignores_non_auth_ports() -> None:
    flows = [
        make_flow(src_port=42_000 + index, dst_port=443, start_ts=START + index * 5)
        for index in range(12)
    ]

    assert BruteForceDetector().run(make_context(flows=flows)) == []


# --- Beaconing -------------------------------------------------------------


def test_beaconing_detects_regular_callbacks() -> None:
    flows = [
        make_flow(
            dst_ip="203.0.113.10",
            dst_port=8443,
            src_port=44_000 + index,
            start_ts=START + index * 30,
        )
        for index in range(10)
    ]

    findings = BeaconingDetector().run(make_context(flows=flows))

    assert len(findings) == 1
    assert findings[0].mitre.technique_id == "T1071"


def test_beaconing_ignores_irregular_traffic() -> None:
    offsets = [0, 2, 40, 45, 120, 121, 400, 900]
    flows = [
        make_flow(dst_port=8443, src_port=44_000 + index, start_ts=START + offset)
        for index, offset in enumerate(offsets)
    ]

    assert BeaconingDetector().run(make_context(flows=flows)) == []


def test_beaconing_ignores_too_few_connections() -> None:
    flows = [
        make_flow(dst_port=8443, src_port=44_000 + index, start_ts=START + index * 30)
        for index in range(7)
    ]

    assert BeaconingDetector().run(make_context(flows=flows)) == []


# --- DNS anomalies ---------------------------------------------------------


def test_dns_detector_finds_dga_like_names() -> None:
    names = [
        "xj3kq9z2m4p7v8n1.com",
        "q7w2e9r4t6y8u1i3.com",
        "a9s8d7f6g5h4j3k2.com",
    ]
    observations = [make_dns(query_name=name, ts=START + index) for index, name in enumerate(names)]

    findings = DnsAnomalyDetector().run(make_context(dns=observations))

    assert len(findings) == 1
    assert findings[0].mitre == DGA


def test_dns_detector_ignores_long_but_repetitive_names() -> None:
    observations = [
        make_dns(query_name=f"{'a' * 20}{index}.example.com", ts=START + index)
        for index in range(5)
    ]

    assert DnsAnomalyDetector().run(make_context(dns=observations)) == []


def test_dns_detector_finds_long_label_tunnelling() -> None:
    observation = make_dns(query_name=("a" * 60) + ".tunnel.example.com")

    findings = DnsAnomalyDetector().run(make_context(dns=[observation]))

    assert len(findings) == 1
    assert findings[0].mitre.technique_id == "T1071.004"


def test_dns_detector_finds_txt_query_bursts() -> None:
    observations = [
        make_dns(query_name=f"q{index}.example.com", query_type="TXT", ts=START + index)
        for index in range(10)
    ]

    findings = DnsAnomalyDetector().run(make_context(dns=observations))

    assert len(findings) == 1


def test_dns_detector_ignores_normal_a_queries() -> None:
    observations = [
        make_dns(query_name=f"host{index}.example.com", ts=START + index) for index in range(20)
    ]

    assert DnsAnomalyDetector().run(make_context(dns=observations)) == []


def test_dns_detector_finds_nxdomain_burst() -> None:
    observations = [
        make_dns(
            src_ip=RESOLVER,
            dst_ip=CLIENT,
            is_response=True,
            response_code=3,
            ts=START + index,
        )
        for index in range(20)
    ]

    findings = DnsAnomalyDetector().run(make_context(dns=observations))

    assert len(findings) == 1
    assert "NXDOMAIN" in findings[0].title


def test_dns_detector_ignores_spread_out_nxdomains() -> None:
    observations = [
        make_dns(
            src_ip=RESOLVER,
            dst_ip=CLIENT,
            is_response=True,
            response_code=3,
            ts=START + index * 10,
        )
        for index in range(20)
    ]

    assert DnsAnomalyDetector().run(make_context(dns=observations)) == []


# --- Cleartext credentials -------------------------------------------------


def test_cleartext_detector_masks_ftp_passwords() -> None:
    commands = [
        FtpCommand(ts=START, src_ip=CLIENT, dst_ip=TARGET, command="USER", argument="alice"),
        FtpCommand(
            ts=START + 0.1,
            src_ip=CLIENT,
            dst_ip=TARGET,
            command="PASS",
            argument="SuperSecret123",
        ),
    ]

    findings = CleartextCredentialsDetector().run(make_context(ftp=commands))

    assert len(findings) == 1
    assert findings[0].mitre.technique_id == "T1040"
    assert not any("SuperSecret123" in item for item in findings[0].evidence)
    assert any("Su***" in item for item in findings[0].evidence)


def test_cleartext_detector_finds_http_form_and_basic_auth() -> None:
    request = HttpRequest(
        ts=START,
        src_ip=CLIENT,
        dst_ip="93.184.216.34",
        method="POST",
        host="example.com",
        uri="/login",
        authorization="Basic dXNlcjpwYXNz",
        form_secrets=[
            HttpFormSecret(field_name="password", value="SuperSecret123"),
        ],
    )

    findings = CleartextCredentialsDetector().run(make_context(http=[request]))

    assert len(findings) == 1
    assert any("Basic" in item for item in findings[0].evidence)


def test_cleartext_detector_ignores_user_only_and_plain_requests() -> None:
    commands = [
        FtpCommand(ts=START, src_ip=CLIENT, dst_ip=TARGET, command="USER", argument="alice")
    ]
    request = HttpRequest(
        ts=START,
        src_ip=CLIENT,
        dst_ip="93.184.216.34",
        method="GET",
        host="example.com",
        uri="/",
    )

    assert CleartextCredentialsDetector().run(make_context(ftp=commands, http=[request])) == []


# --- Data exfiltration -----------------------------------------------------


def test_exfiltration_detects_large_lopsided_upload() -> None:
    flow = make_flow(
        dst_ip="203.0.113.20",
        dst_port=8888,
        bytes_out=12 * 1024 * 1024,
        bytes_in=1024 * 1024,
    )

    findings = DataExfiltrationDetector().run(make_context(flows=[flow]))

    assert len(findings) == 1
    assert findings[0].mitre.technique_id == "T1048"


def test_exfiltration_ignores_normal_ports_and_small_uploads() -> None:
    normal_port = make_flow(dst_port=443, bytes_out=50 * 1024 * 1024, bytes_in=1024)
    small = make_flow(dst_port=8888, bytes_out=1024, bytes_in=1)

    assert DataExfiltrationDetector().run(make_context(flows=[normal_port, small])) == []


def test_exfiltration_ignores_balanced_transfers() -> None:
    flow = make_flow(
        dst_port=8888,
        bytes_out=12 * 1024 * 1024,
        bytes_in=6 * 1024 * 1024,
    )

    assert DataExfiltrationDetector().run(make_context(flows=[flow])) == []


# --- ICMP sweep ------------------------------------------------------------


def test_icmp_sweep_detects_many_hosts() -> None:
    echoes = [
        IcmpEcho(ts=START + index, src_ip=CLIENT, dst_ip=f"10.0.0.{index + 10}", kind="request")
        for index in range(15)
    ]

    findings = IcmpSweepDetector().run(make_context(icmp_echoes=echoes))

    assert len(findings) == 1
    assert findings[0].mitre.technique_id == "T1018"


def test_icmp_sweep_ignores_replies_and_small_pings() -> None:
    replies = [
        IcmpEcho(ts=START + index, src_ip=CLIENT, dst_ip=f"10.0.0.{index + 10}", kind="reply")
        for index in range(20)
    ]
    requests = [
        IcmpEcho(ts=START + index, src_ip=CLIENT, dst_ip=f"10.0.0.{index + 10}", kind="request")
        for index in range(14)
    ]

    assert IcmpSweepDetector().run(make_context(icmp_echoes=replies)) == []
    assert IcmpSweepDetector().run(make_context(icmp_echoes=requests)) == []


# --- ARP spoofing ----------------------------------------------------------


def test_arp_detector_finds_conflicting_mac_claims() -> None:
    events = [
        ArpEvent(
            ts=START,
            sender_ip="10.0.0.1",
            target_ip=CLIENT,
            sender_mac="02:00:00:00:00:01",
            target_mac="02:00:00:00:00:05",
            op="is-at",
        ),
        ArpEvent(
            ts=START + 1,
            sender_ip="10.0.0.1",
            target_ip=CLIENT,
            sender_mac="02:00:00:00:00:66",
            target_mac="02:00:00:00:00:05",
            op="is-at",
        ),
    ]

    findings = ArpSpoofingDetector().run(make_context(arp=events))

    assert len(findings) == 1
    assert findings[0].mitre.technique_id == "T1557.002"


def test_arp_detector_finds_floods() -> None:
    events = [
        ArpEvent(
            ts=START + index,
            sender_ip="10.0.0.1",
            target_ip=CLIENT,
            sender_mac="02:00:00:00:00:01",
            target_mac="02:00:00:00:00:05",
            op="is-at",
        )
        for index in range(20)
    ]

    findings = ArpSpoofingDetector().run(make_context(arp=events))

    assert len(findings) == 1
    assert "flood" in findings[0].title.lower()


def test_arp_detector_ignores_single_mac_and_small_bursts() -> None:
    events = [
        ArpEvent(
            ts=START + index,
            sender_ip="10.0.0.1",
            target_ip=CLIENT,
            sender_mac="02:00:00:00:00:01",
            target_mac="02:00:00:00:00:05",
            op="is-at",
        )
        for index in range(5)
    ]

    assert ArpSpoofingDetector().run(make_context(arp=events)) == []


# --- Suspicious services ---------------------------------------------------


def test_suspicious_services_detects_ports_and_tools() -> None:
    flow = make_flow(dst_ip="203.0.113.30", dst_port=4444)
    request = HttpRequest(
        ts=START,
        src_ip=CLIENT,
        dst_ip="93.184.216.34",
        method="GET",
        host="example.com",
        uri="/?id=1",
        user_agent="sqlmap/1.7",
    )

    findings = SuspiciousServicesDetector().run(make_context(flows=[flow], http=[request]))

    assert len(findings) == 2
    assert {finding.mitre.technique_id for finding in findings} == {"T1571", "T1595.002"}


def test_suspicious_services_ignores_normal_traffic() -> None:
    flow = make_flow(dst_port=443)
    request = HttpRequest(
        ts=START,
        src_ip=CLIENT,
        dst_ip="93.184.216.34",
        method="GET",
        host="example.com",
        uri="/",
        user_agent="Mozilla/5.0",
    )

    assert SuspiciousServicesDetector().run(make_context(flows=[flow], http=[request])) == []


# --- Shared helpers --------------------------------------------------------


def test_confidence_is_clamped() -> None:
    assert clamp_confidence(-1.0) == 0.0
    assert clamp_confidence(2.0) == 1.0


def test_building_a_finding_caps_evidence_and_normalises_time() -> None:
    finding = build_finding(
        title="Example",
        severity=Severity.INFO,
        confidence=0.5,
        src_ip=CLIENT,
        dst_ip=TARGET,
        evidence=[f"item {index}" for index in range(20)],
        first_seen=START,
        last_seen=START + 1,
        mitre=DGA,
        recommended_actions=[],
        false_positive_notes="test",
    )

    assert len(finding.evidence) == 10
    assert finding.first_seen.tzinfo is not None

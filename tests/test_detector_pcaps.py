"""End-to-end detector tests over synthetic PCAP captures.

These prove the wire-to-finding path works, not just the detector logic: each
capture is written with Scapy, parsed by the streaming reader, and handed to the
expected detector.
"""

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from tests import make_pcaps
from triagenet.config import Settings
from triagenet.detectors import DETECTOR_CLASSES, DetectionContext, run_detectors
from triagenet.detectors.arp_spoofing import ArpSpoofingDetector
from triagenet.detectors.base import Detector
from triagenet.detectors.beaconing import BeaconingDetector
from triagenet.detectors.brute_force import BruteForceDetector
from triagenet.detectors.cleartext_credentials import CleartextCredentialsDetector
from triagenet.detectors.data_exfiltration import DataExfiltrationDetector
from triagenet.detectors.dns_anomaly import DnsAnomalyDetector
from triagenet.detectors.icmp_sweep import IcmpSweepDetector
from triagenet.detectors.port_scan import PortScanDetector
from triagenet.detectors.suspicious_services import SuspiciousServicesDetector
from triagenet.parser.pcap_reader import parse_capture

Builder = Callable[[], list[Any]]


@pytest.fixture(scope="module")
def settings() -> Settings:
    """Detection defaults, independent of any developer ``.env`` file."""
    return Settings(_env_file=None)


def run_single_capture(
    tmp_path: Path,
    builder: Builder,
    detector: Detector,
    settings: Settings,
) -> list[Any]:
    """Write a synthetic capture, parse it, and run one detector."""
    path = make_pcaps.write_pcap(tmp_path / "capture.pcap", builder())
    capture = parse_capture(path, max_packets=10_000)
    return detector.run(DetectionContext(capture=capture, settings=settings))


@pytest.mark.parametrize(
    ("builder", "detector", "expected_title"),
    [
        (make_pcaps.build_port_scan_packets, PortScanDetector(), "port scan"),
        (make_pcaps.build_brute_force_packets, BruteForceDetector(), "brute force"),
        (make_pcaps.build_beaconing_packets, BeaconingDetector(), "beaconing"),
        (make_pcaps.build_dns_tunnel_packets, DnsAnomalyDetector(), "tunnelling"),
        (make_pcaps.build_dga_packets, DnsAnomalyDetector(), "DGA-like"),
        (make_pcaps.build_cleartext_credentials_packets, CleartextCredentialsDetector(), "FTP"),
        (make_pcaps.build_exfiltration_packets, DataExfiltrationDetector(), "outbound transfer"),
        (make_pcaps.build_icmp_sweep_packets, IcmpSweepDetector(), "ICMP sweep"),
        (make_pcaps.build_arp_spoof_packets, ArpSpoofingDetector(), "ARP"),
        (make_pcaps.build_suspicious_services_packets, SuspiciousServicesDetector(), "suspicious"),
    ],
)
def test_attack_capture_triggers_its_detector(
    tmp_path: Path,
    settings: Settings,
    builder: Builder,
    detector: Detector,
    expected_title: str,
) -> None:
    findings = run_single_capture(tmp_path, builder, detector, settings)

    assert findings, f"{detector.name} did not fire on {builder.__name__}"
    assert any(expected_title.lower() in finding.title.lower() for finding in findings)


def test_benign_capture_produces_no_findings(tmp_path: Path, settings: Settings) -> None:
    path = make_pcaps.write_benign_pcap(tmp_path / "benign.pcap")
    capture = parse_capture(path, max_packets=1_000)

    findings = run_detectors(DetectionContext(capture=capture, settings=settings))

    assert findings == []


def test_registry_contains_nine_unique_detectors() -> None:
    names = [detector_class.name for detector_class in DETECTOR_CLASSES]

    assert len(names) == 9
    assert len(set(names)) == 9


def test_every_detector_stamps_a_mitre_technique(tmp_path: Path, settings: Settings) -> None:
    path = make_pcaps.write_pcap(
        tmp_path / "suspicious.pcap", make_pcaps.build_suspicious_services_packets()
    )
    capture = parse_capture(path, max_packets=1_000)

    findings = run_detectors(DetectionContext(capture=capture, settings=settings))

    assert findings
    assert all(finding.mitre.technique_id.startswith("T") for finding in findings)

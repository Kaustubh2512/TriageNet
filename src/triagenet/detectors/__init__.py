"""Detector registry: run all nine detectors in a deterministic order.

The order is intentional. Discovery and credential findings are cheap and
usually explain later findings, so they appear first in the report. Adding a
detector means adding its class here; nothing else in the pipeline changes.
"""

from triagenet.detectors.arp_spoofing import ArpSpoofingDetector
from triagenet.detectors.base import DetectionContext, Detector
from triagenet.detectors.beaconing import BeaconingDetector
from triagenet.detectors.brute_force import BruteForceDetector
from triagenet.detectors.cleartext_credentials import CleartextCredentialsDetector
from triagenet.detectors.data_exfiltration import DataExfiltrationDetector
from triagenet.detectors.dns_anomaly import DnsAnomalyDetector
from triagenet.detectors.icmp_sweep import IcmpSweepDetector
from triagenet.detectors.port_scan import PortScanDetector
from triagenet.detectors.suspicious_services import SuspiciousServicesDetector
from triagenet.models import Finding

DETECTOR_CLASSES: tuple[type[Detector], ...] = (
    PortScanDetector,
    BruteForceDetector,
    BeaconingDetector,
    DnsAnomalyDetector,
    CleartextCredentialsDetector,
    DataExfiltrationDetector,
    IcmpSweepDetector,
    ArpSpoofingDetector,
    SuspiciousServicesDetector,
)


def run_detectors(ctx: DetectionContext) -> list[Finding]:
    """Run every registered detector and concatenate the findings."""
    findings: list[Finding] = []
    for detector_class in DETECTOR_CLASSES:
        findings.extend(detector_class().run(ctx))
    return findings

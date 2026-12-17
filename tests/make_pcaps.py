"""Compatibility shim for the synthetic PCAP fixtures.

The builders now live in :mod:`triagenet.demo` so production demo mode and the
tests share one source of truth. Tests keep importing this module because the
name predates demo mode and is used throughout the suite.

Run directly to write a capture:

    python tests/make_pcaps.py benign.pcap
"""

import sys
from pathlib import Path

from triagenet.demo import (
    BASE_TS,
    CLIENT_IP,
    CLIENT_MAC,
    GATEWAY_IP,
    GATEWAY_MAC,
    RESOLVER_IP,
    RESOLVER_MAC,
    WEB_IP,
    WEB_MAC,
    _at,
    build_arp_spoof_packets,
    build_beaconing_packets,
    build_benign_packets,
    build_brute_force_packets,
    build_cleartext_credentials_packets,
    build_dga_packets,
    build_dns_tunnel_packets,
    build_exfiltration_packets,
    build_icmp_sweep_packets,
    build_port_scan_packets,
    build_suspicious_services_packets,
    tls_client_hello,
    write_benign_pcap,
    write_pcap,
)

__all__ = [
    "BASE_TS",
    "CLIENT_IP",
    "CLIENT_MAC",
    "GATEWAY_IP",
    "GATEWAY_MAC",
    "RESOLVER_IP",
    "RESOLVER_MAC",
    "WEB_IP",
    "WEB_MAC",
    "_at",
    "build_arp_spoof_packets",
    "build_beaconing_packets",
    "build_benign_packets",
    "build_brute_force_packets",
    "build_cleartext_credentials_packets",
    "build_dga_packets",
    "build_dns_tunnel_packets",
    "build_exfiltration_packets",
    "build_icmp_sweep_packets",
    "build_port_scan_packets",
    "build_suspicious_services_packets",
    "tls_client_hello",
    "write_benign_pcap",
    "write_pcap",
]


def main() -> None:
    """Write a benign PCAP to the path given on the command line."""
    output = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("benign_browsing.pcap")
    print(write_benign_pcap(output))


if __name__ == "__main__":
    main()

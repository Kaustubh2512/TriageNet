"""Synthetic PCAP generator for tests and the future demo mode.

The captures are built from scratch with Scapy and contain no real malware.
Phase 2 ships the benign browsing capture so the parser and the future
detectors have a negative control; attack captures are added in Phase 3.

Run directly to write a capture:

    python tests/make_pcaps.py benign.pcap
"""

import sys
from pathlib import Path
from typing import Any

from scapy.all import ARP, DNS, DNSQR, DNSRR, ICMP, IP, TCP, UDP, Ether, Raw, wrpcap

BASE_TS = 1_700_000_000.0

CLIENT_IP = "10.0.0.5"
CLIENT_MAC = "02:00:00:00:00:05"
RESOLVER_IP = "10.0.0.53"
RESOLVER_MAC = "02:00:00:00:00:53"
GATEWAY_IP = "10.0.0.1"
GATEWAY_MAC = "02:00:00:00:00:01"
WEB_IP = "93.184.216.34"
WEB_MAC = "02:00:00:00:00:34"


def tls_client_hello(sni: str) -> bytes:
    """Build a minimal TLS ClientHello record carrying one SNI hostname.

    This is test data, not a real handshake: a TLS server would reject it, but
    it contains a valid record/handshake/extension structure for the parser.
    """
    name = sni.encode("ascii")
    server_name_list = b"\x00" + len(name).to_bytes(2, "big") + name
    sni_extension = (
        b"\x00\x00"
        + (len(server_name_list) + 2).to_bytes(2, "big")
        + len(server_name_list).to_bytes(2, "big")
        + server_name_list
    )

    body = b"\x03\x03" + (b"\x11" * 32)  # client_version + random
    body += b"\x00"  # empty session id
    body += b"\x00\x02\x13\x01"  # one cipher suite: TLS_AES_128_GCM_SHA256
    body += b"\x01\x00"  # one compression method: null
    body += len(sni_extension).to_bytes(2, "big") + sni_extension

    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


def build_benign_packets() -> list[Any]:
    """Return a small, deterministic benign browsing conversation."""
    packets: list[Any] = []

    dns_query = (
        Ether(src=CLIENT_MAC, dst=RESOLVER_MAC)
        / IP(src=CLIENT_IP, dst=RESOLVER_IP)
        / UDP(sport=53000, dport=53)
        / DNS(id=0x1234, rd=1, qd=DNSQR(qname="example.com", qtype="A"))
    )
    packets.append(_at(dns_query, 0.10))

    dns_response = (
        Ether(src=RESOLVER_MAC, dst=CLIENT_MAC)
        / IP(src=RESOLVER_IP, dst=CLIENT_IP)
        / UDP(sport=53, dport=53000)
        / DNS(
            id=0x1234,
            qr=1,
            aa=0,
            rd=1,
            ra=1,
            qd=DNSQR(qname="example.com", qtype="A"),
            an=DNSRR(rrname="example.com", type="A", ttl=300, rdata=WEB_IP),
        )
    )
    packets.append(_at(dns_response, 0.15))

    syn = (
        Ether(src=CLIENT_MAC, dst=WEB_MAC)
        / IP(src=CLIENT_IP, dst=WEB_IP)
        / TCP(sport=50100, dport=80, flags="S", seq=1000)
    )
    syn_ack = (
        Ether(src=WEB_MAC, dst=CLIENT_MAC)
        / IP(src=WEB_IP, dst=CLIENT_IP)
        / TCP(sport=80, dport=50100, flags="SA", seq=2000, ack=1001)
    )
    ack = (
        Ether(src=CLIENT_MAC, dst=WEB_MAC)
        / IP(src=CLIENT_IP, dst=WEB_IP)
        / TCP(sport=50100, dport=80, flags="A", seq=1001, ack=2001)
    )
    http_get = (
        Ether(src=CLIENT_MAC, dst=WEB_MAC)
        / IP(src=CLIENT_IP, dst=WEB_IP)
        / TCP(sport=50100, dport=80, flags="PA", seq=1001, ack=2001)
        / Raw(
            load=(
                b"GET /index.html HTTP/1.1\r\n"
                b"Host: example.com\r\n"
                b"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n"
                b"Accept: */*\r\n\r\n"
            )
        )
    )
    http_response = (
        Ether(src=WEB_MAC, dst=CLIENT_MAC)
        / IP(src=WEB_IP, dst=CLIENT_IP)
        / TCP(sport=80, dport=50100, flags="PA", seq=2001, ack=1043)
        / Raw(load=b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    )
    packets.extend(
        _at(packet, offset)
        for packet, offset in [
            (syn, 1.00),
            (syn_ack, 1.01),
            (ack, 1.02),
            (http_get, 1.03),
            (http_response, 1.05),
        ]
    )

    tls_hello = (
        Ether(src=CLIENT_MAC, dst=WEB_MAC)
        / IP(src=CLIENT_IP, dst=WEB_IP)
        / TCP(sport=50200, dport=443, flags="PA", seq=1, ack=1)
        / Raw(load=tls_client_hello("example.com"))
    )
    packets.append(_at(tls_hello, 2.00))

    icmp_request = (
        Ether(src=CLIENT_MAC, dst=GATEWAY_MAC)
        / IP(src=CLIENT_IP, dst=GATEWAY_IP)
        / ICMP(type=8, id=1, seq=1)
    )
    icmp_reply = (
        Ether(src=GATEWAY_MAC, dst=CLIENT_MAC)
        / IP(src=GATEWAY_IP, dst=CLIENT_IP)
        / ICMP(type=0, id=1, seq=1)
    )
    packets.append(_at(icmp_request, 3.00))
    packets.append(_at(icmp_reply, 3.01))

    arp_request = Ether(src=CLIENT_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=1,
        hwsrc=CLIENT_MAC,
        psrc=CLIENT_IP,
        hwdst="00:00:00:00:00:00",
        pdst=GATEWAY_IP,
    )
    packets.append(_at(arp_request, 3.10))

    return packets


def write_benign_pcap(path: str | Path) -> Path:
    """Write the benign capture to ``path`` and return that path."""
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(output), build_benign_packets())
    return output


def _at(packet: Any, offset: float) -> Any:
    """Stamp a deterministic capture timestamp on a Scapy packet."""
    packet.time = BASE_TS + offset
    return packet


def main() -> None:
    """Write a benign PCAP to the path given on the command line."""
    output = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("benign_browsing.pcap")
    print(write_benign_pcap(output))


if __name__ == "__main__":
    main()

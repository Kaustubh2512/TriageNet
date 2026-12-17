"""Synthetic PCAP generator used by tests, the CLI demo and the API demo.

The captures are built from scratch with Scapy and contain no real malware.
Demo mode deliberately uses the same fixtures as the test suite so what an
analyst sees in the dashboard is exactly what the tests verify.
"""

import sys
from pathlib import Path
from typing import Any

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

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
    return write_pcap(path, build_benign_packets())


# Attack scenarios used by the detector tests. Each capture is deliberately
# small, deterministic and synthetic: no real malware traffic is included.


def build_port_scan_packets() -> list[Any]:
    """Return 25 SYN probes from one host to 25 different ports."""
    packets = []
    for index in range(25):
        probe = (
            Ether(src=CLIENT_MAC, dst="02:00:00:00:00:09")
            / IP(src=CLIENT_IP, dst="10.0.0.9")
            / TCP(sport=40_000 + index, dport=1_000 + index, flags="S", seq=index)
        )
        packets.append(_at(probe, index * 0.1))
    return packets


def build_brute_force_packets() -> list[Any]:
    """Return eleven short, irregular SSH login attempts."""
    offsets = [0.0, 2.0, 4.0, 9.0, 15.0, 24.0, 34.0, 47.0, 61.0, 78.0, 96.0]
    packets = []
    for index, offset in enumerate(offsets):
        sport = 42_000 + index
        syn = (
            Ether(src=CLIENT_MAC, dst="02:00:00:00:00:09")
            / IP(src=CLIENT_IP, dst="10.0.0.9")
            / TCP(sport=sport, dport=22, flags="S", seq=100 + index)
        )
        syn_ack = (
            Ether(src="02:00:00:00:00:09", dst=CLIENT_MAC)
            / IP(src="10.0.0.9", dst=CLIENT_IP)
            / TCP(sport=22, dport=sport, flags="SA", seq=500 + index, ack=101 + index)
        )
        reset = (
            Ether(src=CLIENT_MAC, dst="02:00:00:00:00:09")
            / IP(src=CLIENT_IP, dst="10.0.0.9")
            / TCP(sport=sport, dport=22, flags="R", seq=101 + index)
        )
        packets.extend(
            [
                _at(syn, offset),
                _at(syn_ack, offset + 0.01),
                _at(reset, offset + 0.02),
            ]
        )
    return packets


def build_beaconing_packets() -> list[Any]:
    """Return ten callbacks with a near-constant 30-second interval."""
    packets = []
    for index in range(10):
        offset = index * 30.0 + (0.1 if index % 2 else 0.0)
        callback = (
            Ether(src=CLIENT_MAC, dst="02:00:00:00:00:1e")
            / IP(src=CLIENT_IP, dst="203.0.113.10")
            / TCP(sport=44_000 + index, dport=8443, flags="S", seq=index)
        )
        packets.append(_at(callback, offset))
    return packets


def build_dns_tunnel_packets() -> list[Any]:
    """Return twelve TXT queries carrying a very long encoded label."""
    packets = []
    for index in range(12):
        label = f"{index:02d}" + "a" * 58
        query = (
            Ether(src=CLIENT_MAC, dst=RESOLVER_MAC)
            / IP(src=CLIENT_IP, dst=RESOLVER_IP)
            / UDP(sport=53_100 + index, dport=53)
            / DNS(
                id=index,
                rd=1,
                qd=DNSQR(qname=f"{label}.tunnel.example.com", qtype="TXT"),
            )
        )
        packets.append(_at(query, index * 0.5))
    return packets


def build_dga_packets() -> list[Any]:
    """Return four A queries for long, high-entropy generated names."""
    names = [
        "xj3kq9z2m4p7v8n1.com",
        "q7w2e9r4t6y8u1i3.com",
        "a9s8d7f6g5h4j3k2.com",
        "z1x2c3v4b5n6m7q8.com",
    ]
    packets = []
    for index, name in enumerate(names):
        query = (
            Ether(src=CLIENT_MAC, dst=RESOLVER_MAC)
            / IP(src=CLIENT_IP, dst=RESOLVER_IP)
            / UDP(sport=53_200 + index, dport=53)
            / DNS(id=index, rd=1, qd=DNSQR(qname=name, qtype="A"))
        )
        packets.append(_at(query, index * 0.5))
    return packets


def build_cleartext_credentials_packets() -> list[Any]:
    """Return one FTP login that sends USER and PASS in the clear."""
    payload = b"USER alice\r\nPASS SuperSecret123\r\n"
    login = (
        Ether(src=CLIENT_MAC, dst="02:00:00:00:00:09")
        / IP(src=CLIENT_IP, dst="10.0.0.9")
        / TCP(sport=45_000, dport=21, flags="PA", seq=1, ack=1)
        / Raw(load=payload)
    )
    return [_at(login, 0.0)]


def build_exfiltration_packets() -> list[Any]:
    """Return a 12 MB upload on a non-standard UDP port."""
    packets = []
    payload = b"X" * 60_000
    for index in range(200):
        chunk = (
            Ether(src=CLIENT_MAC, dst="02:00:00:00:00:14")
            / IP(src=CLIENT_IP, dst="203.0.113.20")
            / UDP(sport=46_000, dport=8888)
            / Raw(load=payload)
        )
        packets.append(_at(chunk, index * 0.01))
    return packets


def build_icmp_sweep_packets() -> list[Any]:
    """Return echo requests to sixteen distinct hosts."""
    packets = []
    for index in range(16):
        probe = (
            Ether(src=CLIENT_MAC, dst=GATEWAY_MAC)
            / IP(src=CLIENT_IP, dst=f"10.0.0.{10 + index}")
            / ICMP(type=8, id=index, seq=index)
        )
        packets.append(_at(probe, index * 0.2))
    return packets


def build_arp_spoof_packets() -> list[Any]:
    """Return two ARP replies that claim the gateway IP from different MACs."""
    attacker_mac = "02:00:00:00:00:66"
    legitimate = Ether(src=GATEWAY_MAC, dst=CLIENT_MAC) / ARP(
        op=2, hwsrc=GATEWAY_MAC, psrc=GATEWAY_IP, hwdst=CLIENT_MAC, pdst=CLIENT_IP
    )
    spoofed = Ether(src=attacker_mac, dst=CLIENT_MAC) / ARP(
        op=2, hwsrc=attacker_mac, psrc=GATEWAY_IP, hwdst=CLIENT_MAC, pdst=CLIENT_IP
    )
    return [_at(legitimate, 0.0), _at(spoofed, 1.0)]


def build_suspicious_services_packets() -> list[Any]:
    """Return traffic to port 4444 and an HTTP request from sqlmap."""
    backdoor = (
        Ether(src=CLIENT_MAC, dst="02:00:00:00:00:1e")
        / IP(src=CLIENT_IP, dst="203.0.113.30")
        / TCP(sport=47_000, dport=4444, flags="PA", seq=1, ack=1)
        / Raw(load=b"test")
    )
    scan = (
        Ether(src=CLIENT_MAC, dst=WEB_MAC)
        / IP(src=CLIENT_IP, dst=WEB_IP)
        / TCP(sport=47_100, dport=80, flags="PA", seq=1, ack=1)
        / Raw(load=(b"GET /?id=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: sqlmap/1.7\r\n\r\n"))
    )
    return [_at(backdoor, 0.0), _at(scan, 1.0)]


def build_demo_packets() -> list[Any]:
    """Return the capture used by ``--demo``: a suspicious outbound transfer."""
    return build_exfiltration_packets()


def write_pcap(path: str | Path, packets: list[Any]) -> Path:
    """Write any packet list to ``path`` and return that path."""
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(output), packets)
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

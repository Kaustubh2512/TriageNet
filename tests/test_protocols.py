"""Tests for the protocol extractors.

The extractors are tested against real Scapy frames rather than hand-made
objects, because the whole point is to prove our byte-level parsing works on the
wire format.
"""

from typing import Any

import pytest
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP
from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from tests.make_pcaps import tls_client_hello
from triagenet.models import Packet, Protocol
from triagenet.parser import protocols
from triagenet.parser.protocols import (
    _normalise_mac,
    _parse_sni_extension,
    extract_arp,
    extract_dns,
    extract_ftp,
    extract_http,
    extract_icmp,
    extract_tls_client_hello,
    parse_tls_sni,
)

CLIENT_IP = "10.0.0.5"
SERVER_IP = "93.184.216.34"


def make_packet(**overrides: object) -> Packet:
    """Build a valid packet, overriding only what a test cares about."""
    fields: dict[str, object] = {
        "ts": 1_700_000_000.0,
        "src_ip": CLIENT_IP,
        "dst_ip": SERVER_IP,
        "src_port": 50_000,
        "dst_port": 80,
        "protocol": Protocol.TCP,
        "length": 100,
    }
    fields.update(overrides)
    return Packet(**fields)


def tcp_frame(payload: bytes, sport: int = 50_000, dport: int = 80) -> Any:
    """Build a minimal IPv4/TCP frame carrying ``payload``."""
    return IP(src=CLIENT_IP, dst=SERVER_IP) / TCP(sport=sport, dport=dport) / Raw(load=payload)


# --- DNS -------------------------------------------------------------------


def test_extract_dns_reads_question_and_answers() -> None:
    raw = IP(src=CLIENT_IP, dst="10.0.0.53") / DNS(
        id=1,
        qr=1,
        qd=DNSQR(qname="Example.COM.", qtype="A"),
        an=DNSRR(rrname="example.com", type="A", ttl=60, rdata=SERVER_IP),
    )

    observation = extract_dns(raw, make_packet(protocol=Protocol.UDP, dst_port=53))

    assert observation is not None
    assert observation.query_name == "example.com"
    assert observation.query_type == "A"
    assert observation.is_response is True
    assert observation.answers == [SERVER_IP]


def test_extract_dns_marks_unknown_types() -> None:
    raw = IP() / DNS(qd=DNSQR(qname="example.com", qtype=99))

    observation = extract_dns(raw, make_packet(protocol=Protocol.UDP, dst_port=53))

    assert observation is not None
    assert observation.query_type == "OTHER"


def test_extract_dns_ignores_packets_without_a_question() -> None:
    raw = IP() / DNS(id=1, qr=1, qd=[])

    assert extract_dns(raw, make_packet(protocol=Protocol.UDP, dst_port=53)) is None


def test_extract_dns_handles_a_response_without_answers() -> None:
    raw = IP() / DNS(qr=1, qd=DNSQR(qname="example.com"))

    observation = extract_dns(raw, make_packet(protocol=Protocol.UDP, dst_port=53))

    assert observation is not None
    assert observation.answers == []


def test_extract_dns_rejects_blank_and_control_character_names() -> None:
    blank = IP() / DNS(qd=DNSQR(qname="."))
    spaced = IP() / DNS(qd=DNSQR(qname="bad name"))

    assert extract_dns(blank, make_packet(protocol=Protocol.UDP, dst_port=53)) is None
    assert extract_dns(spaced, make_packet(protocol=Protocol.UDP, dst_port=53)) is None


def test_extract_dns_ignores_non_dns_traffic() -> None:
    raw = IP() / TCP(sport=1, dport=2) / Raw(load=b"hello")

    assert extract_dns(raw, make_packet()) is None


# --- HTTP ------------------------------------------------------------------


def test_extract_http_parses_request_headers() -> None:
    payload = (
        b"GET /index.html HTTP/1.1\r\n"
        b"Host: Example.com:8080\r\n"
        b"User-Agent: Mozilla/5.0\r\n"
        b"Authorization: Basic dXNlcjpwYXNz\r\n"
        b"Accept: */*\r\n\r\n"
    )

    request = extract_http(tcp_frame(payload), make_packet())

    assert request is not None
    assert request.method == "GET"
    assert request.host == "example.com"
    assert request.uri == "/index.html"
    assert request.user_agent == "Mozilla/5.0"
    assert request.authorization == "Basic dXNlcjpwYXNz"


def test_extract_http_strips_ipv6_brackets_from_host() -> None:
    payload = b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n"

    request = extract_http(tcp_frame(payload), make_packet())

    assert request is not None
    assert request.host == "2001:db8::1"


def test_extract_http_pulls_password_fields_from_forms() -> None:
    body = b"user=alice&password=supersecret&pwd=hunter2&note=hi"
    payload = (
        b"POST /login HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n"
        b"\r\n" + body
    )

    request = extract_http(tcp_frame(payload), make_packet())

    assert request is not None
    assert request.body_length == len(body)
    assert [secret.field_name for secret in request.form_secrets] == ["password", "pwd"]
    assert request.form_secrets[0].value == "supersecret"
    assert "supersecret" not in repr(request.form_secrets[0])


def test_extract_http_skips_oversized_form_field_lists() -> None:
    body = "&".join(f"f{index}=v{index}" for index in range(150)).encode()
    payload = (
        b"POST /login HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n" + body
    )

    request = extract_http(tcp_frame(payload), make_packet())

    assert request is not None
    assert request.form_secrets == []


def test_extract_http_caps_the_number_of_form_secrets() -> None:
    body = "&".join(f"password{index}=secret{index}" for index in range(8)).encode()
    payload = (
        b"POST /login HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n" + body
    )

    request = extract_http(tcp_frame(payload), make_packet())

    assert request is not None
    assert len(request.form_secrets) == 5


def test_extract_http_ignores_non_tcp_and_payloadless_traffic() -> None:
    raw = IP() / TCP(sport=1, dport=2)

    assert extract_http(raw, make_packet()) is None
    assert extract_http(tcp_frame(b"not http"), make_packet()) is None
    assert extract_http(tcp_frame(b"GET / HTTP/1.1"), make_packet()) is None
    assert extract_http(tcp_frame(b"GET /\r\n\r\n"), make_packet()) is None
    assert extract_http(tcp_frame(b"GET / FTP/1.1\r\n\r\n"), make_packet()) is None
    assert extract_http(tcp_frame(b"BREW / HTTP/1.1\r\n\r\n"), make_packet()) is None
    assert extract_http(raw, make_packet(protocol=Protocol.UDP)) is None
    assert extract_http(IP() / Raw(load=b"GET / HTTP/1.1\r\n\r\n"), make_packet()) is None


def test_extract_http_handles_a_request_without_headers() -> None:
    request = extract_http(tcp_frame(b"GET / HTTP/1.1\r\n\r\n"), make_packet())

    assert request is not None
    assert request.host == ""
    assert request.uri == "/"


# --- TLS -------------------------------------------------------------------


def test_parse_tls_sni_reads_a_client_hello() -> None:
    assert parse_tls_sni(tls_client_hello("example.com")) == "example.com"


def test_extract_tls_client_hello_requires_tcp_with_payload() -> None:
    hello = tls_client_hello("example.com")

    observation = extract_tls_client_hello(tcp_frame(hello, dport=443), make_packet(dst_port=443))

    assert observation is not None
    assert observation.sni == "example.com"
    assert extract_tls_client_hello(IP() / TCP(), make_packet()) is None
    assert extract_tls_client_hello(tcp_frame(hello), make_packet(protocol=Protocol.UDP)) is None


def test_parse_tls_sni_rejects_incomplete_or_wrong_records() -> None:
    valid = bytearray(tls_client_hello("example.com"))

    assert parse_tls_sni(b"") is None
    assert parse_tls_sni(b"\x17\x03\x01\x00\x00\x00\x00\x00\x00") is None
    assert parse_tls_sni(b"\x16\x03\x01\x00\x05\x00\x00\x00\x00") is None
    assert parse_tls_sni(b"\x16\x03\x01\x00\x04\x01\x00\x00\x00") is None

    short_session = bytearray(valid)
    short_session[9 + 34] = 250
    assert parse_tls_sni(bytes(short_session)) is None

    huge_cipher = bytearray(valid)
    huge_cipher[9 + 35 : 9 + 37] = b"\xff\xff"
    assert parse_tls_sni(bytes(huge_cipher)) is None

    huge_compression = bytearray(valid)
    huge_compression[9 + 39] = 250
    assert parse_tls_sni(bytes(huge_compression)) is None


def test_parse_tls_sni_handles_extensions_that_cannot_be_read() -> None:
    valid = bytearray(tls_client_hello("example.com"))
    extension_start = 9 + 43

    assert _parse_sni_extension(b"\x00\x00") is None

    no_sni = bytearray(valid)
    no_sni[extension_start : extension_start + 2] = b"\x00\x0b"
    assert parse_tls_sni(bytes(no_sni)) is None

    truncated_extension = bytearray(valid)
    truncated_extension[extension_start + 2 : extension_start + 4] = b"\xff\xff"
    assert parse_tls_sni(bytes(truncated_extension)) is None

    wrong_name_type = bytearray(valid)
    wrong_name_type[extension_start + 4 + 2] = 1
    assert parse_tls_sni(bytes(wrong_name_type)) is None

    oversized_name = bytearray(valid)
    oversized_name[extension_start + 4 + 3 : extension_start + 4 + 5] = b"\xff\xff"
    assert parse_tls_sni(bytes(oversized_name)) is None


# --- FTP -------------------------------------------------------------------


def test_extract_ftp_reads_credential_commands() -> None:
    payload = b"USER alice\r\nPASS s3cret\r\nACCT billing\r\nNOOP\r\n\r\n"
    raw = tcp_frame(payload, sport=50_000, dport=21)

    commands = extract_ftp(raw, make_packet(dst_port=21))

    assert [command.command for command in commands] == ["USER", "PASS", "ACCT"]
    assert commands[1].argument == "s3cret"
    assert "s3cret" not in repr(commands[1])


def test_extract_ftp_ignores_other_traffic() -> None:
    assert extract_ftp(IP() / TCP(sport=1, dport=80) / Raw(load=b"USER x"), make_packet()) == []
    assert extract_ftp(IP() / TCP(sport=1, dport=21), make_packet(dst_port=21)) == []
    assert (
        extract_ftp(
            IP() / TCP(sport=1, dport=21) / Raw(load=b"USER x"), make_packet(protocol=Protocol.UDP)
        )
        == []
    )


# --- ICMP ------------------------------------------------------------------


def test_extract_icmp_recognises_echo_requests_and_replies() -> None:
    request = IP(src=CLIENT_IP, dst=SERVER_IP) / ICMP(type=8)
    reply = IP(src=SERVER_IP, dst=CLIENT_IP) / ICMP(type=0)
    unrelated = IP() / ICMP(type=3)

    assert extract_icmp(request, make_packet(protocol=Protocol.ICMP)) is not None
    assert extract_icmp(request, make_packet(protocol=Protocol.ICMP)).kind == "request"
    assert extract_icmp(reply, make_packet(protocol=Protocol.ICMP)).kind == "reply"
    assert extract_icmp(unrelated, make_packet(protocol=Protocol.ICMP)) is None


def test_extract_icmp_recognises_icmpv6_echoes() -> None:
    request = IPv6(src="2001:db8::1", dst="2001:db8::2") / ICMPv6EchoRequest()
    reply = IPv6(src="2001:db8::2", dst="2001:db8::1") / ICMPv6EchoReply()

    assert extract_icmp(request, make_packet(protocol=Protocol.ICMP)).kind == "request"
    assert extract_icmp(reply, make_packet(protocol=Protocol.ICMP)).kind == "reply"


# --- ARP -------------------------------------------------------------------


def test_extract_arp_reads_requests_and_replies() -> None:
    request = Ether(src="02:00:00:00:00:05") / ARP(
        op=1,
        hwsrc="02:00:00:00:00:05",
        psrc=CLIENT_IP,
        hwdst="00:00:00:00:00:00",
        pdst="10.0.0.1",
    )
    reply = Ether(src="02:00:00:00:00:01") / ARP(
        op=2,
        hwsrc="02:00:00:00:00:01",
        psrc="10.0.0.1",
        hwdst="02:00:00:00:00:05",
        pdst=CLIENT_IP,
    )

    request_event = extract_arp(request, make_packet(protocol=Protocol.ARP))
    reply_event = extract_arp(reply, make_packet(protocol=Protocol.ARP))

    assert request_event is not None
    assert request_event.op == "who-has"
    assert request_event.gratuitous is False
    assert reply_event is not None
    assert reply_event.op == "is-at"


def test_extract_arp_flags_gratuitous_announcements() -> None:
    gratuitous = Ether() / ARP(
        op=2,
        hwsrc="02:00:00:00:00:01",
        psrc="10.0.0.1",
        hwdst="ff:ff:ff:ff:ff:ff",
        pdst="10.0.0.1",
    )

    event = extract_arp(gratuitous, make_packet(protocol=Protocol.ARP))

    assert event is not None
    assert event.gratuitous is True


def test_extract_arp_ignores_other_operations_and_non_arp() -> None:
    unsupported = Ether() / ARP(
        op=3,
        hwsrc="02:00:00:00:00:05",
        psrc=CLIENT_IP,
        hwdst="00:00:00:00:00:00",
        pdst="10.0.0.1",
    )

    assert extract_arp(unsupported, make_packet(protocol=Protocol.ARP)) is None
    assert extract_arp(IP() / TCP(), make_packet()) is None


def test_extract_arp_rejects_malformed_macs(monkeypatch: pytest.MonkeyPatch) -> None:
    request = Ether() / ARP(
        op=1,
        hwsrc="02:00:00:00:00:05",
        psrc=CLIENT_IP,
        hwdst="00:00:00:00:00:00",
        pdst="10.0.0.1",
    )
    monkeypatch.setattr(protocols, "_normalise_mac", lambda _value: None)

    assert extract_arp(request, make_packet(protocol=Protocol.ARP)) is None


def test_normalise_mac_is_strict() -> None:
    assert _normalise_mac("AA:BB:CC:DD:EE:FF") == "aa:bb:cc:dd:ee:ff"
    assert _normalise_mac("aa-bb-cc-dd-ee-ff") is None
    assert _normalise_mac("not-a-mac") is None

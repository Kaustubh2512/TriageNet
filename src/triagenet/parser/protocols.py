"""Protocol extractors that turn packets into small, typed observations.

Detectors should not poke around inside Scapy objects. Each extractor here
pulls out exactly the fields the detectors need (a DNS question, an HTTP host,
a TLS SNI, an FTP credential command, an ICMP echo, an ARP claim) and returns a
Pydantic model. Everything remains plain data: nothing is decoded and executed.

Only the first request/message in a TCP payload is inspected. We deliberately
do not reassemble TCP streams: triage needs cheap evidence, not a full IDS.
"""

import re
from typing import Any, Literal
from urllib.parse import parse_qsl

from pydantic import BaseModel, ConfigDict, Field
from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, TCP
from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest
from scapy.layers.l2 import ARP

from triagenet.models import IPAddress, Packet, Protocol

# Query types that matter for the DNS detector and are useful in evidence.
_DNS_TYPES: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    10: "NULL",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    255: "ANY",
}

# Header names that suggest a credential is being sent in a form body.
_PASSWORD_FIELD = re.compile(r"pass|passwd|pwd", re.IGNORECASE)

_HTTP_METHODS = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT"}
)
_FTP_CREDENTIAL_COMMANDS = frozenset({"USER", "PASS", "ACCT"})
_MAC_PATTERN = r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$"


class DnsObservation(BaseModel):
    """One DNS query or response, already normalised."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ts: float = Field(ge=0)
    src_ip: IPAddress
    dst_ip: IPAddress
    query_name: str = Field(min_length=1, max_length=253)
    query_type: str = Field(min_length=1, max_length=16)
    is_response: bool = False
    response_code: int = Field(default=0, ge=0, le=15)
    answers: list[str] = Field(default_factory=list, max_length=10)


class HttpFormSecret(BaseModel):
    """A password-like field from an HTTP form body.

    ``repr=False`` keeps the raw value out of logs and tracebacks; the cleartext
    credentials detector masks it before it can reach a report.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    field_name: str = Field(min_length=1, max_length=100)
    value: str = Field(default="", max_length=512, repr=False)


class HttpRequest(BaseModel):
    """The parts of an HTTP request an analyst or detector may need."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ts: float = Field(ge=0)
    src_ip: IPAddress
    dst_ip: IPAddress
    src_port: int | None = Field(default=None, ge=1, le=65_535)
    dst_port: int | None = Field(default=None, ge=1, le=65_535)
    method: str = Field(min_length=1, max_length=16)
    host: str = Field(default="", max_length=253)
    uri: str = Field(default="/", max_length=2048)
    user_agent: str = Field(default="", max_length=512)
    authorization: str | None = Field(default=None, max_length=4096, repr=False)
    content_type: str = Field(default="", max_length=200)
    body_length: int = Field(default=0, ge=0)
    form_secrets: list[HttpFormSecret] = Field(default_factory=list, max_length=5)


class TlsClientHello(BaseModel):
    """A TLS ClientHello that advertised a server name."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ts: float = Field(ge=0)
    src_ip: IPAddress
    dst_ip: IPAddress
    src_port: int | None = Field(default=None, ge=1, le=65_535)
    dst_port: int | None = Field(default=None, ge=1, le=65_535)
    sni: str = Field(min_length=1, max_length=253)


class FtpCommand(BaseModel):
    """An FTP command that can carry credentials."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ts: float = Field(ge=0)
    src_ip: IPAddress
    dst_ip: IPAddress
    command: str = Field(min_length=1, max_length=16)
    argument: str = Field(default="", max_length=512, repr=False)


class IcmpEcho(BaseModel):
    """An ICMP (or ICMPv6) echo request or reply."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ts: float = Field(ge=0)
    src_ip: IPAddress
    dst_ip: IPAddress
    kind: Literal["request", "reply"]


class ArpEvent(BaseModel):
    """One ARP announcement, enough to spot conflicting MAC claims."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ts: float = Field(ge=0)
    sender_ip: IPAddress
    target_ip: IPAddress
    sender_mac: str = Field(pattern=_MAC_PATTERN)
    target_mac: str = Field(pattern=_MAC_PATTERN)
    op: Literal["who-has", "is-at"]
    gratuitous: bool = False


def extract_dns(raw: Any, packet: Packet) -> DnsObservation | None:
    """Extract one DNS question/response, or ``None`` for other packets."""
    dns = raw.getlayer(DNS)
    if dns is None:
        return None

    question = _first_question(dns)
    if question is None:
        return None
    query_name = _normalise_domain(_to_text(getattr(question, "qname", "")))
    if query_name is None:
        return None

    query_type = _DNS_TYPES.get(int(getattr(question, "qtype", 0)), "OTHER")
    return DnsObservation(
        ts=packet.ts,
        src_ip=packet.src_ip,
        dst_ip=packet.dst_ip,
        query_name=query_name,
        query_type=query_type,
        is_response=bool(getattr(dns, "qr", 0)),
        response_code=int(getattr(dns, "rcode", 0) or 0),
        answers=_dns_answers(dns),
    )


def extract_http(raw: Any, packet: Packet) -> HttpRequest | None:
    """Parse the first HTTP request in a TCP payload, if there is one."""
    if packet.protocol is not Protocol.TCP:
        return None
    payload = _tcp_payload(raw)
    if not payload:
        return None

    # Bound parsing work: headers and form bodies from a single segment.
    payload = payload[:65_536]
    first_line, separator, rest = payload.partition(b"\r\n")
    if not separator:
        return None
    parts = first_line.decode("latin-1", errors="replace").split(" ")
    if len(parts) != 3 or parts[0].upper() not in _HTTP_METHODS:
        return None
    if not parts[2].startswith("HTTP/"):
        return None

    header_blob, _, body = rest.partition(b"\r\n\r\n")
    headers = _parse_headers(header_blob)
    content_type = headers.get("content-type", "").lower()
    host = _host_without_port(headers.get("host", ""))

    return HttpRequest(
        ts=packet.ts,
        src_ip=packet.src_ip,
        dst_ip=packet.dst_ip,
        src_port=packet.src_port,
        dst_port=packet.dst_port,
        method=parts[0].upper(),
        host=host,
        uri=_clean_text(parts[1], 2048) or "/",
        user_agent=_clean_text(headers.get("user-agent", ""), 512),
        authorization=headers.get("authorization") or None,
        content_type=_clean_text(content_type, 200),
        body_length=len(body),
        form_secrets=_form_secrets(content_type, body),
    )


def extract_tls_client_hello(raw: Any, packet: Packet) -> TlsClientHello | None:
    """Return a ClientHello observation when a TLS SNI can be extracted."""
    if packet.protocol is not Protocol.TCP:
        return None
    payload = _tcp_payload(raw)
    sni = parse_tls_sni(payload) if payload else None
    if sni is None:
        return None
    return TlsClientHello(
        ts=packet.ts,
        src_ip=packet.src_ip,
        dst_ip=packet.dst_ip,
        src_port=packet.src_port,
        dst_port=packet.dst_port,
        sni=sni,
    )


def parse_tls_sni(payload: bytes) -> str | None:
    """Extract the SNI hostname from a complete TLS ClientHello record.

    TLS is not decrypted; the hostname lives in the clear inside the ClientHello.
    A ClientHello split across TCP segments is not reassembled, so this parser
    simply returns ``None`` when the record is incomplete.
    """
    if len(payload) < 9 or payload[0] != 0x16 or payload[1] != 0x03:
        return None

    record_length = int.from_bytes(payload[3:5], "big")
    record = payload[5 : 5 + record_length]
    if len(record) < 4 or record[0] != 0x01:
        return None

    handshake_length = int.from_bytes(record[1:4], "big")
    hello = record[4 : 4 + handshake_length]
    if len(hello) < 38:
        return None

    # Skip client_version (2), random (32), then session id.
    position = 34
    session_length = hello[position]
    position += 1 + session_length
    if position + 2 > len(hello):
        return None

    cipher_length = int.from_bytes(hello[position : position + 2], "big")
    position += 2 + cipher_length
    if position + 1 > len(hello):
        return None

    compression_length = hello[position]
    position += 1 + compression_length
    if position + 2 > len(hello):
        return None

    extensions_length = int.from_bytes(hello[position : position + 2], "big")
    position += 2
    end = min(len(hello), position + extensions_length)
    while position + 4 <= end:
        extension_type = int.from_bytes(hello[position : position + 2], "big")
        extension_length = int.from_bytes(hello[position + 2 : position + 4], "big")
        position += 4
        extension = hello[position : position + extension_length]
        if len(extension) < extension_length:
            return None
        if extension_type == 0:
            return _parse_sni_extension(extension)
        position += extension_length
    return None


def extract_ftp(raw: Any, packet: Packet) -> list[FtpCommand]:
    """Extract USER/PASS/ACCT commands from FTP control traffic."""
    if packet.protocol is not Protocol.TCP:
        return []
    if 21 not in (packet.src_port, packet.dst_port):
        return []

    payload = _tcp_payload(raw)
    if not payload:
        return []

    commands: list[FtpCommand] = []
    for line in payload.replace(b"\r\n", b"\n").split(b"\n")[:10]:
        text = line.decode("latin-1", errors="replace").strip()
        if not text:
            continue
        command, _, argument = text.partition(" ")
        command = command.upper()
        if command not in _FTP_CREDENTIAL_COMMANDS:
            continue
        commands.append(
            FtpCommand(
                ts=packet.ts,
                src_ip=packet.src_ip,
                dst_ip=packet.dst_ip,
                command=command,
                argument=_clean_text(argument, 512),
            )
        )
    return commands


def extract_icmp(raw: Any, packet: Packet) -> IcmpEcho | None:
    """Extract IPv4/IPv6 echo requests and replies."""
    kind: Literal["request", "reply"] | None = None
    icmp = raw.getlayer(ICMP)
    if icmp is not None:
        if int(icmp.type) == 8:
            kind = "request"
        elif int(icmp.type) == 0:
            kind = "reply"
    elif raw.haslayer(ICMPv6EchoRequest):
        kind = "request"
    elif raw.haslayer(ICMPv6EchoReply):
        kind = "reply"

    if kind is None:
        return None
    return IcmpEcho(ts=packet.ts, src_ip=packet.src_ip, dst_ip=packet.dst_ip, kind=kind)


def extract_arp(raw: Any, packet: Packet) -> ArpEvent | None:
    """Extract an ARP request/reply and flag gratuitous announcements."""
    arp = raw.getlayer(ARP)
    if arp is None:
        return None

    op_value = int(arp.op)
    if op_value == 1:
        op: Literal["who-has", "is-at"] = "who-has"
    elif op_value == 2:
        op = "is-at"
    else:
        return None

    sender_mac = _normalise_mac(str(arp.hwsrc))
    target_mac = _normalise_mac(str(arp.hwdst))
    if sender_mac is None or target_mac is None:
        return None

    sender_ip = _to_text(arp.psrc)
    target_ip = _to_text(arp.pdst)
    return ArpEvent(
        ts=packet.ts,
        sender_ip=sender_ip,
        target_ip=target_ip,
        sender_mac=sender_mac,
        target_mac=target_mac,
        op=op,
        gratuitous=sender_ip == target_ip,
    )


def _first_question(dns: Any) -> Any | None:
    """Return the first DNS question, tolerating Scapy's list/single shapes."""
    questions = getattr(dns, "qd", None)
    if questions is None:
        return None
    if isinstance(questions, list):
        return questions[0] if questions else None
    return questions


def _dns_answers(dns: Any) -> list[str]:
    """Return up to ten readable answer values."""
    records = getattr(dns, "an", None)
    if records is None:
        return []
    if not isinstance(records, list):
        records = [records]

    answers: list[str] = []
    for record in records[:10]:
        rdata = getattr(record, "rdata", None)
        if rdata is None:
            continue
        text = _clean_text(_to_text(rdata), 253)
        if text:
            answers.append(text)
    return answers


def _parse_headers(header_blob: bytes) -> dict[str, str]:
    """Parse HTTP headers into lowercase names; first value wins."""
    headers: dict[str, str] = {}
    lines = header_blob.decode("latin-1", errors="replace").split("\r\n")
    for line in lines[:64]:
        name, separator, value = line.partition(":")
        if not separator:
            continue
        key = name.strip().lower()
        if key and key not in headers:
            headers[key] = _clean_text(value, 4096)
    return headers


def _form_secrets(content_type: str, body: bytes) -> list[HttpFormSecret]:
    """Pull password-like fields out of a urlencoded form body."""
    if "application/x-www-form-urlencoded" not in content_type or not body:
        return []

    text = body[:16_384].decode("latin-1", errors="replace")
    try:
        pairs = _parse_form_pairs(text)
    except ValueError:
        # Too many fields or malformed percent-encoding: skip the body.
        return []

    secrets: list[HttpFormSecret] = []
    for name, value in pairs:
        if not _PASSWORD_FIELD.search(name):
            continue
        secrets.append(
            HttpFormSecret(
                field_name=_clean_text(name, 100) or "password",
                value=value[:512],
            )
        )
        if len(secrets) == 5:
            break
    return secrets


def _parse_form_pairs(text: str) -> list[tuple[str, str]]:
    """Parse a urlencoded body with a hard field cap."""
    return parse_qsl(text, keep_blank_values=True, max_num_fields=100)


def _parse_sni_extension(extension: bytes) -> str | None:
    """Read the server_name entry from the SNI extension body."""
    if len(extension) < 5:
        return None
    name_type = extension[2]
    name_length = int.from_bytes(extension[3:5], "big")
    if name_type != 0 or 5 + name_length > len(extension):
        return None
    return _normalise_domain(extension[5 : 5 + name_length].decode("ascii", errors="replace"))


def _host_without_port(host_header: str) -> str:
    """Normalise a Host header to a bare hostname (handles IPv6 brackets)."""
    value = host_header.strip()
    if value.startswith("[") and "]" in value:
        value = value[1 : value.index("]")]
    elif ":" in value:
        value = value.split(":", 1)[0]
    return _normalise_domain(value) or ""


def _tcp_payload(raw: Any) -> bytes:
    """Return the TCP payload bytes, or ``b''`` when there is no payload."""
    tcp = raw.getlayer(TCP)
    if tcp is None:
        return b""
    return bytes(tcp.payload)


def _to_text(value: object) -> str:
    """Convert Scapy's bytes-or-str values without raising on odd input."""
    if isinstance(value, bytes):
        return value.decode("ascii", errors="replace")
    return str(value)


def _clean_text(value: str, max_length: int) -> str:
    """Trim, replace control characters, and cap a display string."""
    cleaned = "".join(char if char.isprintable() else " " for char in value).strip()
    return cleaned[:max_length]


def _normalise_domain(value: str) -> str | None:
    """Lowercase a domain, drop the trailing dot, and reject junk."""
    cleaned = value.strip().rstrip(".").lower()
    if not cleaned or len(cleaned) > 253:
        return None
    if any(char.isspace() or not char.isprintable() for char in cleaned):
        return None
    return cleaned


def _normalise_mac(value: str) -> str | None:
    """Normalise a MAC address to lowercase, or reject a malformed one."""
    cleaned = value.strip().lower()
    return cleaned if re.fullmatch(_MAC_PATTERN, cleaned) else None

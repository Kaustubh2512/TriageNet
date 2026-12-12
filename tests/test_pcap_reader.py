"""Tests for the streaming capture reader."""

from collections.abc import Callable
from pathlib import Path

import pytest
from scapy.layers.inet import IP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from tests.make_pcaps import build_benign_packets, write_benign_pcap
from triagenet.parser import pcap_reader
from triagenet.parser.pcap_reader import (
    PcapReadError,
    _to_datetime,
    parse_capture,
)


@pytest.fixture
def benign_pcap(tmp_path: Path) -> Path:
    """Write a fresh benign capture for each test."""
    return write_benign_pcap(tmp_path / "benign.pcap")


def test_parse_benign_capture_summarises_everything(benign_pcap: Path) -> None:
    capture = parse_capture(benign_pcap, max_packets=1_000)

    assert capture.stats.packets_read == 11
    assert capture.stats.packets_analyzed == 11
    assert capture.stats.flows == 4
    assert capture.stats.truncated is False
    assert capture.stats.protocol_counts == {"udp": 2, "tcp": 6, "icmp": 2, "arp": 1}
    assert capture.stats.first_packet_at is not None
    assert capture.stats.last_packet_at is not None
    assert capture.stats.duration_s == pytest.approx(3.0)

    assert len(capture.dns) == 2
    assert len(capture.http) == 1
    assert len(capture.tls) == 1
    assert len(capture.icmp_echoes) == 2
    assert len(capture.arp) == 1
    assert capture.ftp == []
    assert capture.warnings == []


def test_top_talkers_are_ranked_by_bytes(benign_pcap: Path) -> None:
    capture = parse_capture(benign_pcap, max_packets=1_000)

    talkers = capture.stats.top_talkers

    assert str(talkers[0].ip) == "10.0.0.5"
    assert talkers[0].packets == 11
    assert [talker.bytes for talker in talkers] == sorted(
        (talker.bytes for talker in talkers), reverse=True
    )


def test_packet_cap_truncates_the_analysis(benign_pcap: Path) -> None:
    capture = parse_capture(benign_pcap, max_packets=3)

    assert capture.stats.packets_read == 3
    assert capture.stats.truncated is True
    assert any("Packet cap reached" in warning for warning in capture.warnings)


def test_packet_cap_must_be_positive(benign_pcap: Path) -> None:
    with pytest.raises(ValueError, match="at least 1"):
        parse_capture(benign_pcap, max_packets=0)


def test_unreadable_capture_raises_a_clear_error(tmp_path: Path) -> None:
    corrupt = tmp_path / "corrupt.pcap"
    corrupt.write_bytes(b"this is not a pcap file")

    with pytest.raises(PcapReadError, match=r"corrupt\.pcap"):
        parse_capture(corrupt, max_packets=10)


def test_non_ip_frames_are_counted_as_unsupported(tmp_path: Path) -> None:
    capture_path = tmp_path / "ethernet_only.pcap"
    wrpcap(str(capture_path), [Ether(src="02:00:00:00:00:01") / Raw(load=b"no ip here")])

    capture = parse_capture(capture_path, max_packets=10)

    assert capture.stats.packets_read == 1
    assert capture.stats.packets_analyzed == 0
    assert capture.unsupported_packets == 1
    assert any("non-IP/non-ARP" in warning for warning in capture.warnings)


def test_other_ip_protocols_are_summarised(tmp_path: Path) -> None:
    capture_path = tmp_path / "other_protocol.pcap"
    wrpcap(str(capture_path), [IP(src="10.0.0.5", dst="10.0.0.9") / Raw(load=b"payload")])

    capture = parse_capture(capture_path, max_packets=10)

    assert capture.stats.packets_read == 1
    assert capture.stats.protocol_counts == {"other": 1}


def test_one_bad_packet_does_not_abort_the_run(
    benign_pcap: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def explode(*_: object) -> None:
        raise RuntimeError("simulated parser bug")

    monkeypatch.setattr(pcap_reader, "extract_dns", explode)

    capture = parse_capture(benign_pcap, max_packets=1_000)

    assert capture.malformed_packets >= 1
    assert any("malformed" in warning for warning in capture.warnings)


def test_empty_capture_is_valid(tmp_path: Path) -> None:
    capture_path = tmp_path / "empty.pcap"
    wrpcap(str(capture_path), [])

    capture = parse_capture(capture_path, max_packets=10)

    assert capture.stats.packets_read == 0
    assert capture.stats.flows == 0
    assert capture.stats.first_packet_at is None
    assert capture.stats.duration_s == 0.0
    assert capture.stats.top_talkers == []


@pytest.mark.parametrize("timestamp", [None, float("nan"), float("inf")])
def test_to_datetime_rejects_missing_or_invalid_timestamps(timestamp: float | None) -> None:
    assert _to_datetime(timestamp) is None


def test_parse_capture_accepts_a_string_path(benign_pcap: Path) -> None:
    capture = parse_capture(str(benign_pcap), max_packets=10)

    assert capture.stats.packets_read == 10


def test_build_benign_packets_is_deterministic() -> None:
    builder: Callable[[], list[object]] = build_benign_packets

    assert [len(packet) for packet in builder()] == [len(packet) for packet in builder()]

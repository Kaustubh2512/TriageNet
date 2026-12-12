"""Tests for the Typer command-line interface."""

from pathlib import Path

import pytest
from typer.testing import CliRunner

from tests.make_pcaps import write_benign_pcap
from triagenet.cli import _format_bytes, app
from triagenet.config import get_settings

runner = CliRunner()


@pytest.fixture
def benign_pcap(tmp_path: Path) -> Path:
    """Write a fresh benign capture for each CLI test."""
    return write_benign_pcap(tmp_path / "benign.pcap")


def test_stats_prints_a_parser_summary(benign_pcap: Path) -> None:
    result = runner.invoke(app, ["stats", str(benign_pcap)])

    assert result.exit_code == 0
    assert "Capture: benign.pcap" in result.stdout
    assert "Packets: 11 read, 11 analysed" in result.stdout
    assert "DNS queries:" in result.stdout
    assert "example.com x1" in result.stdout
    assert "HTTP hosts:" in result.stdout
    assert "TLS SNI:" in result.stdout


def test_stats_can_limit_packets(benign_pcap: Path) -> None:
    result = runner.invoke(app, ["stats", str(benign_pcap), "--max-packets", "3"])

    assert result.exit_code == 0
    assert "Truncated: yes" in result.stdout


def test_stats_explains_the_safety_ceiling(
    benign_pcap: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TRIAGENET_MAX_PACKETS", "5")
    get_settings.cache_clear()
    try:
        result = runner.invoke(app, ["stats", str(benign_pcap), "--max-packets", "10"])
    finally:
        get_settings.cache_clear()

    assert result.exit_code == 0
    assert "capped at the 5 packet safety ceiling" in result.stdout
    assert "Truncated: yes" in result.stdout


def test_stats_reports_a_missing_file(tmp_path: Path) -> None:
    result = runner.invoke(app, ["stats", str(tmp_path / "missing.pcap")])

    assert result.exit_code == 2


def test_stats_reports_a_corrupt_file(tmp_path: Path) -> None:
    corrupt = tmp_path / "corrupt.pcap"
    corrupt.write_bytes(b"definitely not a capture")

    result = runner.invoke(app, ["stats", str(corrupt)])

    assert result.exit_code == 1
    assert "Error:" in result.output


def test_stats_handles_an_empty_capture(tmp_path: Path) -> None:
    from scapy.utils import wrpcap

    empty = tmp_path / "empty.pcap"
    wrpcap(str(empty), [])

    result = runner.invoke(app, ["stats", str(empty)])

    assert result.exit_code == 0
    assert "Packets: 0 read" in result.stdout
    assert "(none)" in result.stdout


def test_format_bytes_uses_readable_units() -> None:
    assert _format_bytes(0) == "0 B"
    assert _format_bytes(1536) == "1.5 KiB"
    assert _format_bytes(2 * 1024 * 1024) == "2.0 MiB"
    assert _format_bytes(3 * 1024 * 1024 * 1024) == "3.0 GiB"

"""Tests for the bounded analysis shared by the CLI and API."""

from pathlib import Path
from time import sleep

import pytest

from tests.make_pcaps import write_benign_pcap
from triagenet.analysis import AnalysisTimeoutError, analyze_file
from triagenet.config import Settings
from triagenet.models import Verdict


def settings(**overrides: object) -> Settings:
    """Build settings without reading a developer ``.env`` file."""
    return Settings(_env_file=None, **overrides)


def test_analyze_file_returns_a_complete_report(tmp_path: Path) -> None:
    capture = write_benign_pcap(tmp_path / "benign.pcap")

    report = analyze_file(capture, settings(), filename="benign.pcap")

    assert report.filename == "benign.pcap"
    assert report.verdict is Verdict.CLOSE
    assert report.stats.packets_read == 11
    assert report.analysis_seconds >= 0


def test_analyze_file_honours_a_tighter_packet_limit(tmp_path: Path) -> None:
    capture = write_benign_pcap(tmp_path / "benign.pcap")

    report = analyze_file(capture, settings(), max_packets=3)

    assert report.stats.packets_read == 3
    assert report.stats.truncated is True


def test_analyze_file_fails_instead_of_hanging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    capture = write_benign_pcap(tmp_path / "benign.pcap")

    def slow_parse(path: str | Path, max_packets: int) -> object:
        sleep(1.2)
        raise AssertionError("worker should have been abandoned after the deadline")

    monkeypatch.setattr("triagenet.analysis.parse_capture", slow_parse)

    with pytest.raises(AnalysisTimeoutError, match="safety limit"):
        analyze_file(capture, settings(analysis_timeout_s=1))

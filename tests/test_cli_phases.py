"""Tests for the full-analysis CLI commands and their exit-code contract."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tests import make_pcaps
from tests.test_report import make_report
from triagenet import cli
from triagenet.cli import app
from triagenet.models import Verdict

runner = CliRunner()


def test_analyze_closes_a_benign_capture(tmp_path: Path) -> None:
    capture = make_pcaps.write_benign_pcap(tmp_path / "benign.pcap")

    result = runner.invoke(app, ["analyze", str(capture)])

    assert result.exit_code == 0
    assert "VERDICT: CLOSE" in result.output.upper()
    assert "## Findings" in result.stdout


def test_analyze_investigates_an_exfiltration_capture(tmp_path: Path) -> None:
    capture = make_pcaps.write_pcap(
        tmp_path / "exfil.pcap", make_pcaps.build_exfiltration_packets()
    )

    result = runner.invoke(app, ["analyze", str(capture), "--format", "json"])

    assert result.exit_code == 1
    assert "VERDICT: INVESTIGATE" in result.output.upper()
    assert json.loads(result.stdout)["verdict"] == "investigate"


def test_analyze_escalates_a_critical_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    capture = make_pcaps.write_benign_pcap(tmp_path / "benign.pcap")

    def escalated(*_: object, **__: object) -> object:
        return make_report(verdict=Verdict.ESCALATE)

    monkeypatch.setattr(cli, "analyze_file", escalated)

    result = runner.invoke(app, ["analyze", str(capture)])

    assert result.exit_code == 2
    assert "VERDICT: ESCALATE" in result.output.upper()


def test_analyze_writes_a_report_file(tmp_path: Path) -> None:
    capture = make_pcaps.write_benign_pcap(tmp_path / "benign.pcap")
    output = tmp_path / "report.json"

    result = runner.invoke(
        app, ["analyze", str(capture), "--format", "json", "--output", str(output)]
    )

    assert result.exit_code == 0
    assert json.loads(output.read_text(encoding="utf-8"))["verdict"] == "close"
    assert "Report written to" in result.stdout


def test_analyze_demo_needs_no_input_file() -> None:
    result = runner.invoke(app, ["analyze", "--demo"])

    assert result.exit_code == 1
    assert "synthetic\\-demo\\.pcap" in result.output
    assert "VERDICT: INVESTIGATE" in result.output.upper()


def test_analyze_rejects_a_missing_capture() -> None:
    result = runner.invoke(app, ["analyze"])

    assert result.exit_code == 1
    assert "provide a capture path" in result.output


def test_analyze_caps_the_packet_limit(tmp_path: Path) -> None:
    capture = make_pcaps.write_benign_pcap(tmp_path / "benign.pcap")

    result = runner.invoke(app, ["analyze", str(capture), "--max-packets", "3"])

    assert result.exit_code == 0
    assert "**Truncated:** yes" in result.stdout


def test_serve_starts_uvicorn(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, object] = {}

    def fake_run(target: str, **kwargs: object) -> None:
        seen.update(target=target, **kwargs)

    monkeypatch.setattr(cli.uvicorn, "run", fake_run)

    result = runner.invoke(app, ["serve", "--host", "127.0.0.1", "--port", "9000"])

    assert result.exit_code == 0
    assert seen["target"] == "triagenet.api.app:app"
    assert seen["host"] == "127.0.0.1"
    assert seen["port"] == 9000
    assert "http://127.0.0.1:9000/" in result.stdout

"""Abuse tests for the HTTP boundary.

These are the negative cases an attacker or a malformed capture would produce:
oversized files, renamed scripts, rate-limit abuse, timeouts and bad formats.
Every one must fail closed with a clear status and no lingering artefacts.
"""

import importlib
from io import BytesIO
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests.make_pcaps import write_benign_pcap
from triagenet.analysis import AnalysisTimeoutError
from triagenet.api.app import create_app
from triagenet.config import Settings


@pytest.fixture
def settings() -> Settings:
    """Offline settings with a small upload cap and tight request limits."""
    return Settings(
        _env_file=None,
        enrichment_enabled=False,
        max_upload_mb=1,
        api_requests_per_minute=600,
        api_uploads_per_minute=120,
    )


@pytest.fixture
def client(settings: Settings) -> TestClient:
    """Return a fresh app so rate-limit counters do not leak between tests."""
    return TestClient(create_app(settings))


def test_oversized_upload_is_rejected(client: TestClient) -> None:
    payload = b"\xd4\xc3\xb2\xa1" + b"x" * (1024 * 1024 + 1)

    response = client.post(
        "/api/analyze", files={"file": ("huge.pcap", BytesIO(payload), "application/octet-stream")}
    )

    assert response.status_code == 400
    assert "MB upload limit" in response.json()["detail"]
    assert response.headers["x-content-type-options"] == "nosniff"


def test_renamed_script_is_rejected(client: TestClient) -> None:
    response = client.post(
        "/api/analyze",
        files={"file": ("payload.exe", BytesIO(b"MZ\x90\x00test"), "application/octet-stream")},
    )

    assert response.status_code == 400
    assert "unsupported file type" in response.json()["detail"]


def test_valid_extension_with_fake_magic_is_rejected(client: TestClient) -> None:
    response = client.post(
        "/api/analyze",
        files={"file": ("fake.pcap", BytesIO(b"not a capture"), "application/octet-stream")},
    )

    assert response.status_code == 400
    assert "PCAP or PCAPNG header" in response.json()["detail"]


def test_corrupt_capture_returns_a_clear_error(client: TestClient) -> None:
    header = b"\xd4\xc3\xb2\xa1\x00\x02\x00\x04"

    response = client.post(
        "/api/analyze",
        files={"file": ("corrupt.pcap", BytesIO(header), "application/octet-stream")},
    )

    assert response.status_code == 400
    assert "Could not analyse capture" in response.json()["detail"]


def test_path_like_filename_is_sanitised(client: TestClient, tmp_path: Path) -> None:
    capture = write_benign_pcap(tmp_path / "benign.pcap")

    with capture.open("rb") as stream:
        upload = client.post(
            "/api/analyze",
            files={"file": (r"..\..\evil\benign.pcap", stream, "application/octet-stream")},
        )

    assert upload.status_code == 200
    report_id = upload.json()["report_id"]
    report = client.get(f"/api/reports/{report_id}").json()
    assert report["filename"] == "benign.pcap"
    assert ".." not in report["filename"]


def test_upload_endpoint_is_rate_limited(settings: Settings) -> None:
    limited = TestClient(create_app(settings.model_copy(update={"api_uploads_per_minute": 1})))

    assert limited.post("/api/demo").status_code == 200
    second = limited.post("/api/demo")

    assert second.status_code == 429
    assert second.headers["x-content-type-options"] == "nosniff"


def test_analysis_timeout_becomes_an_http_504(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def timeout(*_: object, **__: object) -> object:
        raise AnalysisTimeoutError("simulated safety timeout")

    api_module = importlib.import_module("triagenet.api.app")
    monkeypatch.setattr(api_module, "analyze_file", timeout)

    response = client.post("/api/demo")

    assert response.status_code == 504
    assert "safety timeout" in response.json()["detail"]


def test_unknown_report_format_is_rejected(client: TestClient) -> None:
    report_id = client.post("/api/demo").json()["report_id"]

    response = client.get(f"/api/reports/{report_id}/download", params={"format": "exe"})

    assert response.status_code == 422


def test_path_traversal_cannot_read_a_report(client: TestClient) -> None:
    response = client.get("/api/reports/..%2F..%2Fetc%2Fpasswd")

    assert response.status_code == 404
    assert "passwd" not in response.text


def test_wildcard_cors_is_rejected() -> None:
    with pytest.raises(ValueError, match="explicit http"):
        Settings(_env_file=None, cors_origins=("*",))
    with pytest.raises(ValueError, match="explicit http"):
        Settings(_env_file=None, cors_origins=("ftp://example.com",))

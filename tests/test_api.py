"""Tests for the HTTP API and dashboard."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests.make_pcaps import write_benign_pcap
from tests.test_report import make_report
from triagenet.api.app import create_app
from triagenet.config import Settings
from triagenet.models import Verdict


@pytest.fixture
def settings() -> Settings:
    """Fast limits plus offline enrichment keep API tests deterministic."""
    return Settings(
        _env_file=None,
        enrichment_enabled=False,
        api_requests_per_minute=600,
        api_uploads_per_minute=120,
    )


@pytest.fixture
def client(settings: Settings) -> TestClient:
    """Return a test client with fresh in-memory state."""
    return TestClient(create_app(settings))


def test_health_reports_the_version(client: TestClient) -> None:
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": "0.1.0"}


def test_upload_returns_verdict_and_links(client: TestClient, tmp_path: Path) -> None:
    capture = write_benign_pcap(tmp_path / "benign.pcap")

    with capture.open("rb") as stream:
        response = client.post(
            "/api/analyze",
            files={"file": ("benign.pcap", stream, "application/octet-stream")},
        )

    assert response.status_code == 200
    payload = response.json()
    assert payload["verdict"] == "close"
    assert payload["findings"] == 0
    assert payload["report_url"].startswith("/api/reports/")
    assert "report=" in payload["dashboard_url"]


def test_upload_can_redirect_to_dashboard_without_javascript(
    client: TestClient, tmp_path: Path
) -> None:
    capture = write_benign_pcap(tmp_path / "benign.pcap")

    with capture.open("rb") as stream:
        response = client.post(
            "/api/analyze?redirect=1",
            files={"file": ("benign.pcap", stream, "application/octet-stream")},
            follow_redirects=False,
        )

    assert response.status_code == 303
    assert response.headers["location"].startswith("/?report=")


def test_demo_endpoint_analyses_a_synthetic_capture(client: TestClient) -> None:
    response = client.post("/api/demo")

    assert response.status_code == 200
    assert response.json()["verdict"] == "investigate"
    assert response.json()["findings"] == 1


def test_report_endpoints_return_json_html_and_downloads(client: TestClient) -> None:
    report = make_report(verdict=Verdict.ESCALATE)
    report_id = client.app.state.report_store.put(report)  # type: ignore[attr-defined]

    assert client.get(f"/api/reports/{report_id}").json()["verdict"] == "escalate"
    view = client.get(f"/api/reports/{report_id}/view")
    assert view.status_code == 200
    assert "&lt;script&gt;" in view.text
    assert "<script" not in view.text.lower()

    for report_format, media_type in [
        ("json", "application/json"),
        ("markdown", "text/markdown"),
        ("html", "text/html"),
    ]:
        download = client.get(
            f"/api/reports/{report_id}/download", params={"format": report_format}
        )
        assert download.status_code == 200
        assert media_type in download.headers["content-type"]
        assert "attachment" in download.headers["content-disposition"]


def test_unknown_and_expired_reports_return_404(client: TestClient) -> None:
    for path in ["/api/reports/missing", "/api/reports/missing/view"]:
        assert client.get(path).status_code == 404
    assert client.get("/api/reports/missing/download").status_code == 404


def test_dashboard_is_self_contained_and_accessible(client: TestClient) -> None:
    response = client.get("/")

    assert response.status_code == 200
    assert '<html lang="en">' in response.text
    assert "Skip to main content" in response.text
    assert 'id="main"' in response.text
    assert '<script src="/static/chart.umd.min.js"></script>' in response.text
    assert '<script src="/static/dashboard.js"></script>' in response.text
    # Inline script would be blocked by script-src 'self', so the upload button
    # would never attach its handler and the form would fall back to a GET.
    assert "<script>" not in response.text
    assert 'action="/api/analyze?redirect=1" method="post"' in response.text
    assert "innerHTML" not in response.text
    assert "cdn." not in response.text
    assert 'aria-live="polite"' in response.text
    assert "color-scheme: dark" in response.text


def test_static_assets_are_served(client: TestClient) -> None:
    chart = client.get("/static/chart.umd.min.js")
    dashboard = client.get("/static/dashboard.js")

    assert chart.status_code == 200
    assert "Chart" in chart.text
    assert dashboard.status_code == 200
    assert "javascript" in dashboard.headers["content-type"]
    assert 'addEventListener("submit"' in dashboard.text
    assert "textContent" in dashboard.text
    assert "toFixed(3)" in dashboard.text
    assert "innerHTML" not in dashboard.text


def test_security_headers_are_present_on_every_response(client: TestClient) -> None:
    for path in ["/health", "/", "/api/reports/missing"]:
        response = client.get(path)
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["referrer-policy"] == "no-referrer"
        csp = response.headers["content-security-policy"]
        assert "default-src" in csp
        assert "script-src 'self';" in csp
        assert "script-src 'self' 'unsafe-inline'" not in csp


def test_report_view_uses_the_stricter_content_security_policy(client: TestClient) -> None:
    report_id = client.app.state.report_store.put(make_report())  # type: ignore[attr-defined]

    response = client.get(f"/api/reports/{report_id}/view")

    assert "default-src 'none'" in response.headers["content-security-policy"]
    assert "script-src" not in response.headers["content-security-policy"]


def test_cors_is_opt_in(settings: Settings) -> None:
    open_client = TestClient(
        create_app(settings.model_copy(update={"cors_origins": ("https://soc.example",)}))
    )

    response = open_client.get("/health", headers={"Origin": "https://soc.example"})

    assert response.headers["access-control-allow-origin"] == "https://soc.example"

    same_origin = TestClient(create_app(settings))
    blocked = same_origin.get("/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in blocked.headers

"""FastAPI application: upload a PCAP, get a short-lived report, view a dashboard.

Security controls live at this boundary: size/type checks, rate limits, explicit
CORS, security headers and deletion of temporary uploads. The analysis itself is
the same bounded code path the CLI uses, so the two surfaces cannot disagree.
"""

import tempfile
from collections.abc import Awaitable, Callable
from functools import lru_cache
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, PackageLoader, select_autoescape
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from slowapi.util import get_remote_address

from triagenet import __version__
from triagenet.analysis import AnalysisTimeoutError, analyze_file
from triagenet.api.schemas import AnalysisResponse
from triagenet.config import Settings, get_settings
from triagenet.demo import build_demo_packets, write_pcap
from triagenet.ingest import UploadError, save_upload
from triagenet.models import Report
from triagenet.parser.pcap_reader import PcapReadError
from triagenet.report import ReportFormat, render_report
from triagenet.report_store import ReportStore

_STATIC_DIR = Path(__file__).parent / "static"
_DASHBOARD_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
_REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"


@lru_cache(maxsize=1)
def _templates() -> Environment:
    """Return the cached, autoescaping dashboard template environment."""
    return Environment(
        loader=PackageLoader("triagenet.api", "templates"),
        autoescape=select_autoescape(["html", "xml"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build an app with explicit settings, so tests can tune limits safely."""
    active = settings or get_settings()
    app = FastAPI(
        title="TriageNet",
        version=__version__,
        description="Stateless PCAP triage for SOC analysts.",
        docs_url=None,
        redoc_url=None,
    )
    store = ReportStore(active.report_ttl_s, active.report_store_max_entries)

    limiter = Limiter(
        key_func=get_remote_address,
        default_limits=[f"{active.api_requests_per_minute}/minute"],
    )
    app.state.limiter = limiter
    app.state.report_store = store
    # slowapi's sync handler is compatible at runtime; Starlette's overly broad
    # handler type does not express the narrower exception class.
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)  # type: ignore[arg-type]
    app.add_middleware(SlowAPIMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(active.cors_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )
    app.mount("/static", StaticFiles(directory=_STATIC_DIR), name="static")

    @app.middleware("http")
    async def security_headers(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        """Attach conservative headers to every response, including errors."""
        response = await call_next(request)
        csp = (
            _REPORT_CSP
            if request.url.path.startswith("/api/reports/") and request.url.path.endswith("/view")
            else _DASHBOARD_CSP
        )
        response.headers["Content-Security-Policy"] = csp
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        return response

    @app.get("/health")
    async def health() -> dict[str, str]:
        """Return a cheap liveness probe for containers and uptime checks."""
        return {"status": "ok", "version": __version__}

    @app.get("/", response_class=HTMLResponse)
    async def dashboard(report_id: str | None = Query(default=None)) -> str:
        """Serve the accessible dark-theme dashboard and its Chart.js view."""
        template = _templates().get_template("dashboard.html.j2")
        return template.render(report_id=report_id, version=__version__)

    @app.post("/api/analyze", response_model=AnalysisResponse)
    @limiter.limit(lambda: f"{active.api_uploads_per_minute}/minute")
    async def analyze(
        request: Request,
        file: UploadFile = File(...),
        redirect: bool = Query(default=False),
    ) -> AnalysisResponse | RedirectResponse:
        """Validate, analyse and store one uploaded capture."""
        try:
            path, display_name = await save_upload(file, active)
        except UploadError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        try:
            report = _run_analysis(path, active, filename=display_name)
        finally:
            path.unlink(missing_ok=True)
        summary = _store_and_summarise(store, report)
        # Native form submission without JavaScript should still land on the
        # dashboard; API clients keep the JSON response by default.
        if redirect:
            return RedirectResponse(summary.dashboard_url, status_code=303)
        return summary

    @app.post("/api/demo", response_model=AnalysisResponse)
    @limiter.limit(lambda: f"{active.api_uploads_per_minute}/minute")
    async def demo(request: Request) -> AnalysisResponse:
        """Analyse a built-in synthetic capture without uploading anything."""
        with tempfile.TemporaryDirectory(prefix="triagenet-demo-") as directory:
            path = write_pcap(Path(directory) / "demo.pcap", build_demo_packets())
            report = _run_analysis(path, active, filename="synthetic-demo.pcap")
        return _store_and_summarise(store, report)

    @app.get("/api/reports/{report_id}")
    async def get_report(report_id: str) -> Report:
        """Return the JSON report for ``report_id`` while it has not expired."""
        report = store.get(report_id)
        if report is None:
            raise HTTPException(status_code=404, detail="report not found or expired")
        return report

    @app.get("/api/reports/{report_id}/view", response_class=HTMLResponse)
    async def view_report(report_id: str) -> str:
        """Return the same report as a standalone, escaped HTML document."""
        report = store.get(report_id)
        if report is None:
            raise HTTPException(status_code=404, detail="report not found or expired")
        return render_report(report, ReportFormat.HTML)

    @app.get("/api/reports/{report_id}/download")
    async def download_report(
        report_id: str,
        format: ReportFormat = Query(default=ReportFormat.JSON),
    ) -> Response:
        """Download a report as JSON, Markdown or HTML."""
        report = store.get(report_id)
        if report is None:
            raise HTTPException(status_code=404, detail="report not found or expired")
        media_types = {
            ReportFormat.JSON: "application/json",
            ReportFormat.MARKDOWN: "text/markdown",
            ReportFormat.HTML: "text/html",
        }
        headers = {"Content-Disposition": f'attachment; filename="triagenet-report.{format.value}"'}
        return Response(
            content=render_report(report, format),
            media_type=media_types[format],
            headers=headers,
        )

    return app


def _run_analysis(path: Path, settings: Settings, *, filename: str) -> Report:
    """Translate safety failures into clear HTTP errors."""
    try:
        return analyze_file(path, settings, filename=filename)
    except UploadError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except AnalysisTimeoutError as exc:
        raise HTTPException(status_code=504, detail=str(exc)) from exc
    except (PcapReadError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"Could not analyse capture: {exc}") from exc


def _store_and_summarise(store: ReportStore, report: Report) -> AnalysisResponse:
    """Persist a report briefly and return links for the dashboard."""
    report_id = store.put(report)
    return AnalysisResponse(
        report_id=report_id,
        verdict=report.verdict,
        findings=len(report.findings),
        report_url=f"/api/reports/{report_id}",
        dashboard_url=f"/?report={report_id}",
    )


app = create_app()

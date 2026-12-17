"""Response models for the HTTP API."""

from pydantic import BaseModel

from triagenet.models import Verdict


class AnalysisResponse(BaseModel):
    """What a client needs after uploading or starting a demo analysis."""

    report_id: str
    verdict: Verdict
    findings: int
    report_url: str
    dashboard_url: str

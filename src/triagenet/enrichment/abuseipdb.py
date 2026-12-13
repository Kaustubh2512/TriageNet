"""AbuseIPDB v2 client.

Only the fields documented for ``GET /api/v2/check`` are read:
``abuseConfidenceScore`` and ``totalReports``. Anything else in the response is
ignored so a vendor field addition cannot break the report.
"""

import httpx

from triagenet.enrichment.base import EnrichmentError, IpEnrichment
from triagenet.enrichment.http import JsonApiClient, as_int
from triagenet.models import IPAddress

_MAX_AGE_DAYS = 90


class AbuseIpdbClient(JsonApiClient):
    """Look up one address's abuse confidence score."""

    def __init__(
        self,
        api_key: str,
        *,
        requests_per_minute: int,
        malicious_threshold: int = 50,
        timeout_s: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        super().__init__(
            base_url="https://api.abuseipdb.com/api/v2/",
            headers={"Key": api_key, "Accept": "application/json"},
            requests_per_minute=requests_per_minute,
            timeout_s=timeout_s,
            transport=transport,
        )
        self._threshold = malicious_threshold

    def lookup(self, ip: IPAddress) -> IpEnrichment:
        """Return AbuseIPDB's verdict for ``ip``."""
        payload = self.get_json(
            "check",
            params={"ipAddress": str(ip), "maxAgeInDays": _MAX_AGE_DAYS},
        )
        data = payload.get("data")
        if not isinstance(data, dict):
            raise EnrichmentError("AbuseIPDB response is missing its data object")

        score = min(as_int(data.get("abuseConfidenceScore")), 100)
        reports = as_int(data.get("totalReports"))
        return IpEnrichment(
            ip=ip,
            source="abuseipdb",
            malicious=score >= self._threshold,
            score=score,
            reports=reports,
            summary=f"AbuseIPDB score {score}/100 with {reports} report(s)",
        )

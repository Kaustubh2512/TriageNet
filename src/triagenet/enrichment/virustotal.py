"""VirusTotal v3 client for IP address reports.

Only ``data.attributes.last_analysis_stats`` is read. VirusTotal calls each
vendor an "engine", so the malicious threshold is a count rather than the
percentage used by AbuseIPDB.
"""

import httpx

from triagenet.enrichment.base import EnrichmentError, IpEnrichment
from triagenet.enrichment.http import JsonApiClient, as_int
from triagenet.models import IPAddress


class VirusTotalClient(JsonApiClient):
    """Look up one address's engine verdicts."""

    def __init__(
        self,
        api_key: str,
        *,
        requests_per_minute: int,
        malicious_min_engines: int = 3,
        timeout_s: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        super().__init__(
            base_url="https://www.virustotal.com/api/v3/",
            headers={"x-apikey": api_key, "Accept": "application/json"},
            requests_per_minute=requests_per_minute,
            timeout_s=timeout_s,
            transport=transport,
        )
        self._min_engines = malicious_min_engines

    def lookup(self, ip: IPAddress) -> IpEnrichment:
        """Return VirusTotal's verdict for ``ip``."""
        payload = self.get_json(f"ip_addresses/{ip}")
        data = payload.get("data")
        attributes = data.get("attributes") if isinstance(data, dict) else None
        stats = attributes.get("last_analysis_stats") if isinstance(attributes, dict) else None
        if not isinstance(stats, dict):
            raise EnrichmentError("VirusTotal response is missing last_analysis_stats")

        flagged = as_int(stats.get("malicious")) + as_int(stats.get("suspicious"))
        benign = (
            as_int(stats.get("harmless"))
            + as_int(stats.get("undetected"))
            + as_int(stats.get("timeout"))
        )
        total = flagged + benign
        score = round(100 * flagged / total) if total else 0
        return IpEnrichment(
            ip=ip,
            source="virustotal",
            malicious=flagged >= self._min_engines,
            score=min(score, 100),
            reports=flagged,
            summary=f"VirusTotal: {flagged} engine(s) flagged {ip}",
        )

"""Indicator-of-compromise extraction.

IOCs are scoped to addresses that actually appear in a finding. Listing every
domain in a busy capture would bury the analyst and leak unrelated browsing into
a ticket, so the report only promotes observables connected to suspicious
traffic.
"""

from triagenet.config import Settings
from triagenet.models import Finding, Ioc, IocType
from triagenet.parser.pcap_reader import ParsedCapture
from triagenet.parser.protocols import HttpRequest


def extract_iocs(
    capture: ParsedCapture,
    findings: list[Finding],
    settings: Settings,
) -> list[Ioc]:
    """Build a deduplicated, bounded IOC list from findings and their traffic."""
    collector = _IocCollector(settings.max_iocs)
    endpoints = {str(finding.src_ip) for finding in findings}
    endpoints.update(str(finding.dst_ip) for finding in findings)

    for finding in findings:
        collector.add(IocType.IP, str(finding.src_ip))
        collector.add(IocType.IP, str(finding.dst_ip))

    for observation in capture.dns:
        if observation.is_response:
            continue
        if _touches(str(observation.src_ip), str(observation.dst_ip), endpoints):
            collector.add(IocType.DOMAIN, observation.query_name)

    for hello in capture.tls:
        if _touches(str(hello.src_ip), str(hello.dst_ip), endpoints):
            collector.add(IocType.DOMAIN, hello.sni)

    for request in capture.http:
        if not _touches(str(request.src_ip), str(request.dst_ip), endpoints):
            continue
        if request.host:
            collector.add(IocType.DOMAIN, request.host)
        url = _url_for(request)
        if url is not None:
            collector.add(IocType.URL, url)
        if _is_suspicious_agent(request, settings.suspicious_user_agents):
            collector.add(IocType.USER_AGENT, request.user_agent)

    return collector.items


class _IocCollector:
    """Preserve discovery order while deduplicating and enforcing the cap."""

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._seen: set[tuple[IocType, str]] = set()
        self.items: list[Ioc] = []

    def add(self, ioc_type: IocType, value: str) -> None:
        """Add one printable value unless it is blank, duplicated or over cap."""
        cleaned = value.strip()[:2048]
        if not cleaned or len(self.items) >= self._limit:
            return
        key = (ioc_type, cleaned)
        if key in self._seen:
            return
        self._seen.add(key)
        self.items.append(Ioc(type=ioc_type, value=cleaned))


def _touches(src_ip: str, dst_ip: str, endpoints: set[str]) -> bool:
    """Return true when either endpoint of an observation is in a finding."""
    return src_ip in endpoints or dst_ip in endpoints


def _url_for(request: HttpRequest) -> str | None:
    """Rebuild a request URL without ever fetching it."""
    if request.uri.startswith(("http://", "https://")):
        return request.uri[:2048]
    if not request.host:
        return None
    scheme = "https" if request.dst_port == 443 else "http"
    return f"{scheme}://{request.host}{request.uri}"[:2048]


def _is_suspicious_agent(request: HttpRequest, signatures: tuple[str, ...]) -> bool:
    """Return true when the user agent names a configured attacker tool."""
    agent = request.user_agent.lower()
    return bool(agent) and any(signature in agent for signature in signatures)

"""Suspicious service detection: known-bad ports and attacker tool signatures.

These are weak, high-volume signals, so each finding stays at medium severity
and points the analyst at concrete evidence rather than claiming compromise.
"""

from collections import defaultdict

from triagenet.detectors.base import DetectionContext, build_finding
from triagenet.detectors.mitre import SUSPICIOUS_PORT, SUSPICIOUS_TOOL
from triagenet.models import Finding, Flow, IPAddress, Severity
from triagenet.parser.protocols import HttpRequest

_PORT_ACTIONS = [
    "Identify the process listening on or connecting to the port.",
    "Check the destination reputation and the source host.",
    "Block the destination if it is not a sanctioned service.",
]
_UA_ACTIONS = [
    "Check the user agent against the organisation's approved tooling.",
    "Inspect the request path for scanning or exploitation attempts.",
    "Block the client or destination if the activity is unapproved.",
]
_FALSE_POSITIVES = (
    "Developer tools, remote-access software and automated clients can use "
    "these ports or user agents for legitimate work."
)


class SuspiciousServicesDetector:
    """Find traffic to suspicious ports and HTTP user agents that name known tools."""

    name = "suspicious_services"

    def run(self, ctx: DetectionContext) -> list[Finding]:
        """Return one finding per suspicious endpoint or tool signature."""
        findings: list[Finding] = []
        findings.extend(_port_findings(ctx))
        findings.extend(_user_agent_findings(ctx))
        return findings


def _port_findings(ctx: DetectionContext) -> list[Finding]:
    """Group flows that target a configured suspicious destination port."""
    endpoints: dict[tuple[IPAddress, IPAddress, int], list[Flow]] = defaultdict(list)
    for flow in ctx.capture.flows:
        if flow.dst_port in ctx.settings.suspicious_ports:
            endpoints[(flow.src_ip, flow.dst_ip, flow.dst_port)].append(flow)

    findings: list[Finding] = []
    for (src_ip, dst_ip, port), flows in endpoints.items():
        findings.append(
            build_finding(
                title=f"Traffic to suspicious port {port}",
                severity=Severity.MEDIUM,
                confidence=0.65,
                src_ip=src_ip,
                dst_ip=dst_ip,
                evidence=[
                    f"{len(flows)} flow(s) to {dst_ip}:{port}",
                    f"Uploaded {sum(flow.bytes_out for flow in flows):,} bytes, "
                    f"downloaded {sum(flow.bytes_in for flow in flows):,} bytes",
                    f"Port {port} is on the configured suspicious-port list",
                ],
                first_seen=min(flow.start_ts for flow in flows),
                last_seen=max(flow.last_ts for flow in flows),
                mitre=SUSPICIOUS_PORT,
                recommended_actions=_PORT_ACTIONS,
                false_positive_notes=_FALSE_POSITIVES,
            )
        )
    return findings


def _user_agent_findings(ctx: DetectionContext) -> list[Finding]:
    """Group HTTP requests whose user agent names a configured tool."""
    groups: dict[tuple[IPAddress, IPAddress, str, str], list[HttpRequest]] = defaultdict(list)
    for request in ctx.capture.http:
        matched = _matching_tools(request, ctx.settings.suspicious_user_agents)
        if matched:
            groups[(request.src_ip, request.dst_ip, request.host, ", ".join(matched))].append(
                request
            )

    findings: list[Finding] = []
    for (src_ip, dst_ip, host, tools), requests in groups.items():
        findings.append(
            build_finding(
                title=f"Suspicious user agent on {host or 'unknown host'}",
                severity=Severity.MEDIUM,
                confidence=0.7,
                src_ip=src_ip,
                dst_ip=dst_ip,
                evidence=[
                    f"Matched tool signature(s): {tools}",
                    f"{len(requests)} request(s) to {host or 'an unknown host'}",
                    f"Sample URI: {requests[0].uri[:200]}",
                ],
                first_seen=requests[0].ts,
                last_seen=requests[-1].ts,
                mitre=SUSPICIOUS_TOOL,
                recommended_actions=_UA_ACTIONS,
                false_positive_notes=_FALSE_POSITIVES,
            )
        )
    return findings


def _matching_tools(request: HttpRequest, signatures: tuple[str, ...]) -> list[str]:
    """Return the configured tool names present in a request's user agent."""
    agent = request.user_agent.lower()
    if not agent:
        return []
    return [signature for signature in signatures if signature in agent]

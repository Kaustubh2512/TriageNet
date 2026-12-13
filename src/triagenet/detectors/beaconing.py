"""Beaconing detection: regular connections to one destination.

Malware callbacks tend to check in on a schedule with only small jitter. We
measure the coefficient of variation (standard deviation divided by mean) of
the intervals between connection starts. Low CV plus enough connections is a
useful lead, not proof: update checks and health probes look similar.
"""

from collections import defaultdict
from itertools import pairwise
from statistics import pstdev

from triagenet.detectors.base import DetectionContext, build_finding
from triagenet.detectors.mitre import BEACONING
from triagenet.models import Finding, Flow, IPAddress, Severity

_ACTIONS = [
    "Check the destination reputation and TLS certificate.",
    "Look for scheduled tasks, services or implants on the source host.",
    "Compare the connection timing with known business jobs.",
]
_FALSE_POSITIVES = (
    "Software update checks, licence servers and monitoring probes are periodic by design."
)


class BeaconingDetector:
    """Find repeated connections whose inter-arrival times are unusually stable."""

    name = "beaconing"

    def run(self, ctx: DetectionContext) -> list[Finding]:
        """Return one finding per source/destination/service beacon candidate."""
        connections: dict[tuple[IPAddress, IPAddress, int], list[Flow]] = defaultdict(list)
        for flow in ctx.tcp_flows():
            if flow.dst_port is None or flow.packets_out == 0:
                continue
            connections[(flow.src_ip, flow.dst_ip, flow.dst_port)].append(flow)

        findings: list[Finding] = []
        for (src_ip, dst_ip, port), flows in connections.items():
            if len(flows) < ctx.settings.beacon_min_connections:
                continue
            flows.sort(key=lambda flow: flow.start_ts)
            intervals = [later.start_ts - earlier.start_ts for earlier, later in pairwise(flows)]
            mean_interval = sum(intervals) / len(intervals)
            if mean_interval <= 0:
                continue
            cv = pstdev(intervals) / mean_interval
            if cv > ctx.settings.beacon_max_cv:
                continue
            findings.append(
                _build_beacon_finding(ctx, src_ip, dst_ip, port, flows, mean_interval, cv)
            )
        return findings


def _build_beacon_finding(
    ctx: DetectionContext,
    src_ip: IPAddress,
    dst_ip: IPAddress,
    port: int,
    flows: list[Flow],
    mean_interval: float,
    cv: float,
) -> Finding:
    """Turn one regular connection pattern into a finding."""
    evidence = [
        f"{len(flows)} connections to {dst_ip}:{port}",
        f"Mean interval: {mean_interval:.1f}s",
        f"Coefficient of variation: {cv:.3f} (threshold {ctx.settings.beacon_max_cv:g})",
        f"First seen: {flows[0].start_ts:.0f}, last seen: {flows[-1].start_ts:.0f}",
    ]
    confidence = 0.55 + min(0.35, (ctx.settings.beacon_max_cv - cv) * 2)
    return build_finding(
        title=f"Possible beaconing from {src_ip} to {dst_ip}:{port}",
        severity=Severity.MEDIUM,
        confidence=confidence,
        src_ip=src_ip,
        dst_ip=dst_ip,
        evidence=evidence,
        first_seen=flows[0].start_ts,
        last_seen=flows[-1].last_ts,
        mitre=BEACONING,
        recommended_actions=_ACTIONS,
        false_positive_notes=_FALSE_POSITIVES,
    )

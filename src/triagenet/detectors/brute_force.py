"""Brute-force detection: repeated short authentication attempts.

An SSH/RDP/FTP login that fails is usually short: the handshake completes, the
credential exchange fails, and the flow closes. Grouping those short flows by
source, target and service port separates a password-guessing burst from a
normal long-lived administrative session.
"""

from collections import defaultdict

from triagenet.detectors.base import DetectionContext, build_finding
from triagenet.detectors.mitre import BRUTE_FORCE
from triagenet.models import Finding, Flow, IPAddress, Severity

_ACTIONS = [
    "Review authentication logs on the target for failed logins.",
    "Lock or reset the targeted account if compromise is possible.",
    "Block the source address after confirming the attempts are hostile.",
]
_FALSE_POSITIVES = (
    "Backup scripts, password managers and misconfigured services can retry credentials rapidly."
)


class BruteForceDetector:
    """Find repeated short-lived sessions against configured authentication ports."""

    name = "brute_force"

    def run(self, ctx: DetectionContext) -> list[Finding]:
        """Return one finding per source/target/service burst."""
        attempts: dict[tuple[IPAddress, IPAddress, int], list[Flow]] = defaultdict(list)
        for flow in ctx.tcp_flows():
            if flow.dst_port not in ctx.settings.auth_ports:
                continue
            if flow.duration_s > ctx.settings.brute_force_short_flow_s:
                continue
            attempts[(flow.src_ip, flow.dst_ip, flow.dst_port)].append(flow)

        findings: list[Finding] = []
        for (src_ip, dst_ip, port), flows in attempts.items():
            flows.sort(key=lambda flow: flow.start_ts)
            window = _best_window(flows, ctx.settings.brute_force_window_s)
            if len(window) < ctx.settings.brute_force_min_attempts:
                continue
            findings.append(_build_brute_force_finding(ctx, src_ip, dst_ip, port, window))
        return findings


def _build_brute_force_finding(
    ctx: DetectionContext,
    src_ip: IPAddress,
    dst_ip: IPAddress,
    port: int,
    flows: list[Flow],
) -> Finding:
    """Turn one authentication burst into a finding."""
    count = len(flows)
    window = ctx.settings.brute_force_window_s
    completed = sum(1 for flow in flows if flow.handshake_completed)
    average_duration = sum(flow.duration_s for flow in flows) / count
    evidence = [
        f"{count} short-lived attempts to port {port} within {window:g}s",
        f"Average attempt duration: {average_duration:.1f}s",
        f"{completed} of {count} attempts completed a TCP handshake",
    ]
    return build_finding(
        title=f"Possible brute force from {src_ip} against {dst_ip}:{port}",
        severity=Severity.HIGH,
        confidence=0.65 + min(0.3, (count - ctx.settings.brute_force_min_attempts) * 0.02),
        src_ip=src_ip,
        dst_ip=dst_ip,
        evidence=evidence,
        first_seen=flows[0].start_ts,
        last_seen=flows[-1].last_ts,
        mitre=BRUTE_FORCE,
        recommended_actions=_ACTIONS,
        false_positive_notes=_FALSE_POSITIVES,
    )


def _best_window(flows: list[Flow], window_s: float) -> list[Flow]:
    """Return the densest slice of sorted flows that fits inside ``window_s``."""
    left = 0
    best_start = 0
    best_end = 0
    for right, flow in enumerate(flows):
        while flow.start_ts - flows[left].start_ts > window_s:
            left += 1
        if right - left > best_end - best_start:
            best_start, best_end = left, right
    return flows[best_start : best_end + 1]

"""ICMP sweep detection: one source pinging many distinct hosts.

A single echo request is normal troubleshooting. The sweep signal is breadth:
many distinct destinations from the same source, which looks like host
discovery before a wider attack.
"""

from collections import defaultdict

from triagenet.detectors.base import DetectionContext, build_finding
from triagenet.detectors.mitre import ICMP_SWEEP
from triagenet.models import Finding, IPAddress, Severity
from triagenet.parser.protocols import IcmpEcho

_ACTIONS = [
    "Confirm whether the source is an authorised scanner or monitoring system.",
    "Check whether any swept host replied and later showed other activity.",
    "Block the source if the sweep is unapproved.",
]
_FALSE_POSITIVES = "Monitoring systems and network discovery tools ping many hosts during a sweep."


class IcmpSweepDetector:
    """Find sources that sent echo requests to many distinct hosts."""

    name = "icmp_sweep"

    def run(self, ctx: DetectionContext) -> list[Finding]:
        """Return one finding per sweeping source."""
        by_source: dict[IPAddress, list[IcmpEcho]] = defaultdict(list)
        for echo in ctx.capture.icmp_echoes:
            if echo.kind == "request":
                by_source[echo.src_ip].append(echo)

        findings: list[Finding] = []
        for src_ip, echoes in by_source.items():
            targets = {echo.dst_ip for echo in echoes}
            if len(targets) < ctx.settings.icmp_sweep_min_hosts:
                continue
            findings.append(_build_sweep_finding(ctx, src_ip, echoes, targets))
        return findings


def _build_sweep_finding(
    ctx: DetectionContext,
    src_ip: IPAddress,
    echoes: list[IcmpEcho],
    targets: set[IPAddress],
) -> Finding:
    """Turn one ICMP sweep into a finding."""
    samples = sorted(str(target) for target in targets)[:5]
    evidence = [
        f"{len(targets)} distinct hosts received ICMP echo requests",
        f"Threshold: {ctx.settings.icmp_sweep_min_hosts} hosts",
        "Sample targets: " + ", ".join(samples),
    ]
    width = len(targets) / ctx.settings.icmp_sweep_min_hosts
    return build_finding(
        title=f"Possible ICMP sweep from {src_ip}",
        severity=Severity.HIGH if width >= 2 else Severity.MEDIUM,
        confidence=0.6 + min(0.3, (width - 1) * 0.15),
        src_ip=src_ip,
        # The finding model needs one destination; the first target is a fair
        # representative for the report's "who talked to whom" column.
        dst_ip=echoes[0].dst_ip,
        evidence=evidence,
        first_seen=min(echo.ts for echo in echoes),
        last_seen=max(echo.ts for echo in echoes),
        mitre=ICMP_SWEEP,
        recommended_actions=_ACTIONS,
        false_positive_notes=_FALSE_POSITIVES,
    )

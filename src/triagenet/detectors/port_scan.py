"""Port-scan detection: many ports or many hosts targeted in a short window.

Scans are recognised from flows, not raw packets, so retransmissions of the same
SYN do not inflate the count. A flow only qualifies when the initiator actually
sent a SYN; completed browser/API connections therefore stay out of the sample.
"""

from collections import Counter, defaultdict
from collections.abc import Callable, Hashable

from triagenet.detectors.base import DetectionContext, build_finding
from triagenet.detectors.mitre import PORT_SCAN
from triagenet.models import Finding, Flow, IPAddress, Severity

_ACTIONS = [
    "Confirm whether the source is an authorized vulnerability scanner.",
    "Check the source host for signs of compromise or an installed scanning tool.",
    "Block the source at the perimeter if the activity is unapproved.",
]
_FALSE_POSITIVES = (
    "Vulnerability scanners, monitoring probes and asset-discovery jobs produce the same pattern."
)


class PortScanDetector:
    """Find sources that touch many ports or hosts with mostly incomplete TCP handshakes."""

    name = "port_scan"

    def run(self, ctx: DetectionContext) -> list[Finding]:
        """Return one finding per source that behaves like a scanner."""
        by_source: dict[IPAddress, list[Flow]] = defaultdict(list)
        for flow in ctx.tcp_flows():
            if flow.syn_count == 0 or flow.dst_port is None:
                continue
            by_source[flow.src_ip].append(flow)

        findings: list[Finding] = []
        for src_ip, flows in by_source.items():
            flows.sort(key=lambda flow: flow.start_ts)
            port_count, port_flows = _widest_window(
                flows, ctx.settings.port_scan_window_s, lambda flow: flow.dst_port
            )
            host_count, host_flows = _widest_window(
                flows, ctx.settings.port_scan_window_s, lambda flow: flow.dst_ip
            )
            port_scan = port_count >= ctx.settings.port_scan_min_ports
            host_scan = host_count >= ctx.settings.port_scan_min_hosts
            if not port_scan and not host_scan:
                continue

            selected = port_flows if port_scan else host_flows
            incomplete_ratio = _incomplete_ratio(selected)
            if incomplete_ratio < ctx.settings.port_scan_min_incomplete_ratio:
                continue

            findings.append(
                _build_scan_finding(
                    ctx,
                    src_ip,
                    selected,
                    port_count,
                    host_count,
                    incomplete_ratio,
                )
            )
        return findings


def _build_scan_finding(
    ctx: DetectionContext,
    src_ip: IPAddress,
    flows: list[Flow],
    port_count: int,
    host_count: int,
    incomplete_ratio: float,
) -> Finding:
    """Turn one source's scan statistics into a finding."""
    destinations = Counter(flow.dst_ip for flow in flows)
    dst_ip = destinations.most_common(1)[0][0]
    window = ctx.settings.port_scan_window_s
    evidence = [
        f"{port_count} distinct destination ports within {window:g}s",
        f"{host_count} distinct destination hosts within {window:g}s",
        f"{incomplete_ratio:.0%} of attempts had no completed TCP handshake",
    ]
    ports = sorted({flow.dst_port for flow in flows if flow.dst_port is not None})
    if ports:
        evidence.append("Sample ports: " + ", ".join(str(port) for port in ports[:15]))
    hosts = sorted({str(flow.dst_ip) for flow in flows})
    if len(hosts) > 1:
        evidence.append("Sample hosts: " + ", ".join(hosts[:5]))

    width = max(
        port_count / ctx.settings.port_scan_min_ports, host_count / ctx.settings.port_scan_min_hosts
    )
    return build_finding(
        title=f"Possible port scan from {src_ip}",
        severity=Severity.HIGH if width >= 2 else Severity.MEDIUM,
        confidence=0.6 + min(0.3, (width - 1) * 0.15),
        src_ip=src_ip,
        dst_ip=dst_ip,
        evidence=evidence,
        first_seen=min(flow.start_ts for flow in flows),
        last_seen=max(flow.last_ts for flow in flows),
        mitre=PORT_SCAN,
        recommended_actions=_ACTIONS,
        false_positive_notes=_FALSE_POSITIVES,
    )


def _widest_window(
    flows: list[Flow],
    window_s: float,
    key: Callable[[Flow], Hashable | None],
) -> tuple[int, list[Flow]]:
    """Return the largest number of distinct keys in any ``window_s`` slice.

    A sliding window keeps this linear in the number of flows, which matters on
    a 200k-packet capture. The returned flow slice is the best window found.
    """
    counts: Counter[Hashable | None] = Counter()
    left = 0
    best_count = 0
    best_flows: list[Flow] = []
    for right, flow in enumerate(flows):
        counts[key(flow)] += 1
        while flow.start_ts - flows[left].start_ts > window_s:
            old_key = key(flows[left])
            counts[old_key] -= 1
            if counts[old_key] == 0:
                del counts[old_key]
            left += 1
        if len(counts) > best_count:
            best_count = len(counts)
            best_flows = flows[left : right + 1]
    return best_count, best_flows


def _incomplete_ratio(flows: list[Flow]) -> float:
    """Return the share of selected flows that never completed a handshake."""
    if not flows:
        return 0.0
    incomplete = sum(1 for flow in flows if not flow.handshake_completed)
    return incomplete / len(flows)

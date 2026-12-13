"""ARP spoofing detection: conflicting MAC claims and ARP floods.

A router that suddenly answers for one IP with a second MAC is the classic
on-path attack. We report both the conflict (strong signal) and a high-rate ARP
burst from one MAC (weaker, but often precedes poisoning).
"""

from collections import Counter, defaultdict

from triagenet.detectors.base import DetectionContext, build_finding
from triagenet.detectors.mitre import ARP_SPOOFING
from triagenet.models import Finding, IPAddress, Severity
from triagenet.parser.protocols import ArpEvent

_ACTIONS = [
    "Check the switch MAC/ARP tables for the conflicting address.",
    "Enable dynamic ARP inspection and port security where possible.",
    "Isolate the host using the unexpected MAC and preserve its logs.",
]
_FALSE_POSITIVES = (
    "Failover routers, VRRP/HSRP pairs and load balancers can legitimately "
    "answer for one IP from more than one MAC."
)


class ArpSpoofingDetector:
    """Find conflicting ARP claims and high-rate ARP announcements."""

    name = "arp_spoofing"

    def run(self, ctx: DetectionContext) -> list[Finding]:
        """Return conflict findings first, then flood findings."""
        findings: list[Finding] = []
        findings.extend(_conflict_findings(ctx))
        findings.extend(_flood_findings(ctx))
        return findings


def _conflict_findings(ctx: DetectionContext) -> list[Finding]:
    """Report IP addresses claimed by more than one MAC in an ARP reply."""
    claims: dict[IPAddress, dict[str, list[ArpEvent]]] = defaultdict(lambda: defaultdict(list))
    for event in ctx.capture.arp:
        if event.op == "is-at":
            claims[event.sender_ip][event.sender_mac].append(event)

    findings: list[Finding] = []
    for claimed_ip, macs in claims.items():
        if len(macs) < 2:
            continue
        events = [event for mac_events in macs.values() for event in mac_events]
        mac_list = ", ".join(sorted(macs))
        evidence = [
            f"IP {claimed_ip} was claimed by {len(macs)} different MAC addresses",
            f"MACs: {mac_list}",
            f"Conflicting ARP replies: {len(events)}",
        ]
        findings.append(
            build_finding(
                title=f"Conflicting ARP claims for {claimed_ip}",
                severity=Severity.HIGH,
                confidence=0.8,
                src_ip=claimed_ip,
                dst_ip=events[0].target_ip,
                evidence=evidence,
                first_seen=min(event.ts for event in events),
                last_seen=max(event.ts for event in events),
                mitre=ARP_SPOOFING,
                recommended_actions=_ACTIONS,
                false_positive_notes=_FALSE_POSITIVES,
            )
        )
    return findings


def _flood_findings(ctx: DetectionContext) -> list[Finding]:
    """Report one MAC sending an unusually dense burst of ARP events."""
    by_mac: dict[str, list[ArpEvent]] = defaultdict(list)
    for event in ctx.capture.arp:
        by_mac[event.sender_mac].append(event)

    findings: list[Finding] = []
    for mac, events in by_mac.items():
        events.sort(key=lambda event: event.ts)
        window = _densest_window(events, ctx.settings.arp_flood_window_s)
        if len(window) < ctx.settings.arp_flood_min_events:
            continue
        src_ip = Counter(event.sender_ip for event in window).most_common(1)[0][0]
        dst_ip = Counter(event.target_ip for event in window).most_common(1)[0][0]
        findings.append(
            build_finding(
                title=f"ARP flood from {mac}",
                severity=Severity.MEDIUM,
                confidence=0.6 + min(0.25, len(window) * 0.005),
                src_ip=src_ip,
                dst_ip=dst_ip,
                evidence=[
                    f"{len(window)} ARP events within {ctx.settings.arp_flood_window_s:g}s",
                    f"Sender MAC: {mac}",
                    f"Threshold: {ctx.settings.arp_flood_min_events} events",
                ],
                first_seen=window[0].ts,
                last_seen=window[-1].ts,
                mitre=ARP_SPOOFING,
                recommended_actions=_ACTIONS,
                false_positive_notes=_FALSE_POSITIVES,
            )
        )
    return findings


def _densest_window(events: list[ArpEvent], window_s: float) -> list[ArpEvent]:
    """Return the largest slice of sorted ARP events inside ``window_s``."""
    left = 0
    best_start = 0
    best_end = 0
    for right, event in enumerate(events):
        while event.ts - events[left].ts > window_s:
            left += 1
        if right - left > best_end - best_start:
            best_start, best_end = left, right
    return events[best_start : best_end + 1]

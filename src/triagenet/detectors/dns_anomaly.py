"""DNS anomaly detection: DGA-like names, tunnelling and NXDOMAIN bursts.

Three related behaviours share one detector because they all come from the same
DNS observations and analysts triage them together:

* generated names have a long second-level label with high character entropy;
* tunnelling hides data in very long labels or in a burst of TXT queries;
* a DGA that keeps missing produces a burst of NXDOMAIN responses.

None of these is proof on its own. CDNs, antivirus lookups and search boxes can
generate odd-looking names, so every finding includes that caveat.
"""

import math
from collections import Counter, defaultdict

from triagenet.detectors.base import DetectionContext, build_finding
from triagenet.detectors.mitre import DGA, DNS_TUNNELING
from triagenet.models import Finding, IPAddress, Severity
from triagenet.parser.protocols import DnsObservation

_ACTIONS = [
    "Look up the queried domains in threat intelligence.",
    "Check the source host for malware or an unauthorised DNS client.",
    "Sinkhole or block the domains at the resolver if they are confirmed malicious.",
]
_FALSE_POSITIVES = (
    "CDNs, antivirus lookups, search boxes and load-balancer health checks can "
    "generate long or high-entropy names."
)
_NXDOMAIN = 3
# Common second-level labels that are part of a multi-part public suffix.
_SUFFIX_LABELS = frozenset({"co", "com", "net", "org", "gov", "ac", "edu"})


class DnsAnomalyDetector:
    """Find DGA-like names, DNS tunnelling, and NXDOMAIN bursts."""

    name = "dns_anomaly"

    def run(self, ctx: DetectionContext) -> list[Finding]:
        """Return all DNS findings for the capture."""
        findings: list[Finding] = []
        findings.extend(_dga_findings(ctx))
        findings.extend(_tunnel_findings(ctx))
        findings.extend(_nxdomain_findings(ctx))
        return findings


def _dga_findings(ctx: DetectionContext) -> list[Finding]:
    """Flag sources that queried enough long, high-entropy second-level labels."""
    suspicious: dict[IPAddress, list[DnsObservation]] = defaultdict(list)
    for observation in ctx.capture.dns:
        if observation.is_response:
            continue
        label = _second_level_label(observation.query_name)
        if len(label) < ctx.settings.dns_dga_sld_length_threshold:
            continue
        if _entropy(label) < ctx.settings.dns_entropy_threshold:
            continue
        suspicious[observation.src_ip].append(observation)

    findings: list[Finding] = []
    for src_ip, observations in suspicious.items():
        unique_names = {observation.query_name: observation for observation in observations}
        if len(unique_names) < ctx.settings.dns_dga_min_domains:
            continue
        samples = list(unique_names)[:5]
        evidence = [
            f"{len(unique_names)} DGA-like domains queried",
            "Samples: " + ", ".join(samples),
            f"Threshold: label length >= {ctx.settings.dns_dga_sld_length_threshold}, "
            f"entropy >= {ctx.settings.dns_entropy_threshold:g}",
        ]
        dst_ip = Counter(observation.dst_ip for observation in observations).most_common(1)[0][0]
        findings.append(
            build_finding(
                title=f"DGA-like domain queries from {src_ip}",
                severity=Severity.HIGH,
                confidence=0.6 + min(0.3, len(unique_names) * 0.02),
                src_ip=src_ip,
                dst_ip=dst_ip,
                evidence=evidence,
                first_seen=min(observation.ts for observation in observations),
                last_seen=max(observation.ts for observation in observations),
                mitre=DGA,
                recommended_actions=_ACTIONS,
                false_positive_notes=_FALSE_POSITIVES,
            )
        )
    return findings


def _tunnel_findings(ctx: DetectionContext) -> list[Finding]:
    """Flag long DNS labels or TXT-query bursts that suggest tunnelling."""
    by_source: dict[IPAddress, list[DnsObservation]] = defaultdict(list)
    for observation in ctx.capture.dns:
        if observation.is_response:
            continue
        by_source[observation.src_ip].append(observation)

    findings: list[Finding] = []
    for src_ip, observations in by_source.items():
        longest = max(_longest_label(observation.query_name) for observation in observations)
        txt_queries = sum(1 for observation in observations if observation.query_type == "TXT")
        long_label = longest >= ctx.settings.dns_tunnel_label_length
        txt_burst = txt_queries >= ctx.settings.dns_tunnel_txt_threshold
        if not long_label and not txt_burst:
            continue

        evidence = [
            f"Longest query label: {longest} characters "
            f"(threshold {ctx.settings.dns_tunnel_label_length})",
            f"TXT queries: {txt_queries} (threshold {ctx.settings.dns_tunnel_txt_threshold})",
        ]
        sample = next(
            (
                observation.query_name
                for observation in observations
                if _longest_label(observation.query_name) >= ctx.settings.dns_tunnel_label_length
            ),
            observations[0].query_name,
        )
        evidence.append("Sample query: " + sample[:200])
        dst_ip = Counter(observation.dst_ip for observation in observations).most_common(1)[0][0]
        findings.append(
            build_finding(
                title=f"Possible DNS tunnelling from {src_ip}",
                severity=Severity.HIGH,
                confidence=0.65 if long_label and txt_burst else 0.55,
                src_ip=src_ip,
                dst_ip=dst_ip,
                evidence=evidence,
                first_seen=min(observation.ts for observation in observations),
                last_seen=max(observation.ts for observation in observations),
                mitre=DNS_TUNNELING,
                recommended_actions=_ACTIONS,
                false_positive_notes=_FALSE_POSITIVES,
            )
        )
    return findings


def _nxdomain_findings(ctx: DetectionContext) -> list[Finding]:
    """Flag clients that received enough NXDOMAIN replies inside one window."""
    by_client: dict[IPAddress, list[DnsObservation]] = defaultdict(list)
    for observation in ctx.capture.dns:
        if observation.is_response and observation.response_code == _NXDOMAIN:
            # In a response the client is the destination address.
            by_client[observation.dst_ip].append(observation)

    findings: list[Finding] = []
    for client_ip, responses in by_client.items():
        responses.sort(key=lambda observation: observation.ts)
        window = _densest_window(responses, ctx.settings.dns_nxdomain_window_s)
        if len(window) < ctx.settings.dns_nxdomain_threshold:
            continue
        resolver_ip = Counter(observation.src_ip for observation in window).most_common(1)[0][0]
        findings.append(
            build_finding(
                title=f"NXDOMAIN burst from {client_ip}",
                severity=Severity.MEDIUM,
                confidence=0.55 + min(0.3, len(window) * 0.01),
                src_ip=client_ip,
                dst_ip=resolver_ip,
                evidence=[
                    f"{len(window)} NXDOMAIN responses within "
                    f"{ctx.settings.dns_nxdomain_window_s:g}s",
                    f"Resolver: {resolver_ip}",
                    "Repeated failures often mean a DGA is probing for live domains.",
                ],
                first_seen=window[0].ts,
                last_seen=window[-1].ts,
                mitre=DGA,
                recommended_actions=_ACTIONS,
                false_positive_notes=_FALSE_POSITIVES,
            )
        )
    return findings


def _densest_window(observations: list[DnsObservation], window_s: float) -> list[DnsObservation]:
    """Return the largest slice that fits inside ``window_s`` seconds."""
    left = 0
    best_start = 0
    best_end = 0
    for right, observation in enumerate(observations):
        while observation.ts - observations[left].ts > window_s:
            left += 1
        if right - left > best_end - best_start:
            best_start, best_end = left, right
    return observations[best_start : best_end + 1]


def _second_level_label(domain: str) -> str:
    """Return the label likely to be the registrable name, within one suffix guess."""
    labels = domain.split(".")
    if len(labels) >= 3 and labels[-2] in _SUFFIX_LABELS:
        return labels[-3]
    if len(labels) >= 2:
        return labels[-2]
    return labels[0]


def _longest_label(domain: str) -> int:
    """Return the length of the longest dot-separated label."""
    return max((len(label) for label in domain.split(".")), default=0)


def _entropy(value: str) -> float:
    """Return the Shannon entropy (bits per character) of a string."""
    if not value:
        return 0.0
    counts = Counter(value.lower())
    total = len(value)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())

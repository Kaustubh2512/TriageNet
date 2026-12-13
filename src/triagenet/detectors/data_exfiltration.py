"""Data-exfiltration detection from flow volume and direction.

Triage does not need file contents to spot an upload that is far larger than the
download and leaves on a non-standard port. The flow builder already separated
``bytes_out`` (initiator) from ``bytes_in`` (responder), so this detector only
compares those counters.
"""

from triagenet.detectors.base import DetectionContext, build_finding
from triagenet.detectors.mitre import DATA_EXFILTRATION
from triagenet.models import Finding, Flow, Severity

_ACTIONS = [
    "Identify what data left the network and whether the transfer was authorised.",
    "Check the destination address and the source host for compromise.",
    "Preserve the capture and relevant host logs for incident response.",
]
_FALSE_POSITIVES = (
    "Backups, cloud sync, log shipping and software updates can legitimately "
    "upload far more than they download."
)


class DataExfiltrationDetector:
    """Find large outbound transfers with a lopsided upload/download ratio."""

    name = "data_exfiltration"

    def run(self, ctx: DetectionContext) -> list[Finding]:
        """Return one finding per suspicious outbound flow."""
        findings: list[Finding] = []
        for flow in ctx.capture.flows:
            if flow.dst_port is None or flow.dst_port in ctx.settings.exfil_normal_ports:
                continue
            if flow.bytes_out < ctx.settings.exfil_min_bytes:
                continue
            ratio = flow.bytes_out / max(flow.bytes_in, 1)
            if ratio < ctx.settings.exfil_min_ratio:
                continue
            findings.append(_build_exfil_finding(ctx, flow, ratio))
        return findings


def _build_exfil_finding(ctx: DetectionContext, flow: Flow, ratio: float) -> Finding:
    """Turn one lopsided flow into a finding."""
    evidence = [
        f"Uploaded {_format_mb(flow.bytes_out)} to {flow.dst_ip}:{flow.dst_port}",
        f"Downloaded {_format_mb(flow.bytes_in)} in return",
        f"Upload/download ratio: {ratio:.1f} (threshold {ctx.settings.exfil_min_ratio:g})",
        f"Flow duration: {flow.duration_s:.1f}s",
    ]
    confidence = 0.55 + min(0.3, (ratio - ctx.settings.exfil_min_ratio) * 0.01)
    return build_finding(
        title=f"Large outbound transfer to {flow.dst_ip}:{flow.dst_port}",
        severity=Severity.HIGH,
        confidence=confidence,
        src_ip=flow.src_ip,
        dst_ip=flow.dst_ip,
        evidence=evidence,
        first_seen=flow.start_ts,
        last_seen=flow.last_ts,
        mitre=DATA_EXFILTRATION,
        recommended_actions=_ACTIONS,
        false_positive_notes=_FALSE_POSITIVES,
    )


def _format_mb(value: int) -> str:
    """Render a byte count as MiB with one decimal place."""
    return f"{value / (1024 * 1024):.1f} MiB"

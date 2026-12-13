"""Shared contract and helpers for detectors.

Every detector is a small class with ``run(ctx) -> list[Finding]``. Keeping the
interface this narrow means the registry can run them in a fixed order, tests
can call one detector at a time, and Phase 4 scoring never needs to know how a
finding was produced.

Detectors only read the parsed capture. They never mutate it, so the same
``DetectionContext`` can be reused by every detector and by later stages.
"""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol as TypingProtocol

from triagenet.config import Settings
from triagenet.models import (
    MAX_EVIDENCE_ITEMS,
    Finding,
    Flow,
    IPAddress,
    MitreRef,
    Protocol,
    Severity,
)
from triagenet.parser.pcap_reader import ParsedCapture


@dataclass(frozen=True)
class DetectionContext:
    """Everything a detector may read: parsed traffic plus thresholds."""

    capture: ParsedCapture
    settings: Settings

    def tcp_flows(self) -> list[Flow]:
        """Return TCP flows in capture order (the shape most detectors want)."""
        return [flow for flow in self.capture.flows if flow.protocol is Protocol.TCP]


class Detector(TypingProtocol):
    """The interface every detector implements."""

    name: str

    def run(self, ctx: DetectionContext) -> list[Finding]:
        """Inspect one capture and return zero or more findings."""
        ...


def epoch_to_datetime(timestamp: float) -> datetime:
    """Convert a parsed epoch timestamp to an aware UTC datetime."""
    return datetime.fromtimestamp(timestamp, tz=UTC)


def clamp_confidence(value: float) -> float:
    """Keep a computed confidence inside the model's 0..1 range."""
    return max(0.0, min(1.0, value))


def build_finding(
    *,
    title: str,
    severity: Severity,
    confidence: float,
    src_ip: IPAddress,
    dst_ip: IPAddress,
    evidence: list[str],
    first_seen: float,
    last_seen: float,
    mitre: MitreRef,
    recommended_actions: list[str],
    false_positive_notes: str,
) -> Finding:
    """Assemble a finding with the shared limits and UTC timestamps applied."""
    return Finding(
        title=title,
        severity=severity,
        confidence=clamp_confidence(confidence),
        src_ip=src_ip,
        dst_ip=dst_ip,
        evidence=evidence[:MAX_EVIDENCE_ITEMS],
        first_seen=epoch_to_datetime(first_seen),
        last_seen=epoch_to_datetime(last_seen),
        mitre=mitre,
        recommended_actions=recommended_actions,
        false_positive_notes=false_positive_notes,
    )

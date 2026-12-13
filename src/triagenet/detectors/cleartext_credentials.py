"""Cleartext credential detection for FTP and HTTP.

Credentials are never reproduced in a finding. Every value is masked to the
configured number of visible characters so an analyst can recognise the secret
without the report itself becoming a credential dump.
"""

from collections import defaultdict

from triagenet.detectors.base import DetectionContext, build_finding
from triagenet.detectors.mitre import CLEARTEXT_CREDENTIALS
from triagenet.models import Finding, IPAddress, Severity
from triagenet.parser.protocols import FtpCommand, HttpRequest

_ACTIONS = [
    "Rotate the exposed credentials immediately.",
    "Move the service to TLS or SSH so the credential is not sent in the clear.",
    "Check authentication logs for unauthorised use of the account.",
]
_FALSE_POSITIVES = (
    "Legacy internal applications may still use FTP or plain HTTP by design; "
    "confirm with the service owner before treating it as an incident."
)
_SECRET_COMMANDS = frozenset({"PASS", "ACCT"})


class CleartextCredentialsDetector:
    """Find credentials carried over FTP control sessions or plain HTTP."""

    name = "cleartext_credentials"

    def run(self, ctx: DetectionContext) -> list[Finding]:
        """Return one finding per FTP conversation and HTTP credential group."""
        findings: list[Finding] = []
        findings.extend(_ftp_findings(ctx))
        findings.extend(_http_findings(ctx))
        return findings


def _ftp_findings(ctx: DetectionContext) -> list[Finding]:
    """Group FTP commands per conversation and report exposed passwords."""
    conversations: dict[tuple[IPAddress, IPAddress], list[FtpCommand]] = defaultdict(list)
    for command in ctx.capture.ftp:
        conversations[(command.src_ip, command.dst_ip)].append(command)

    findings: list[Finding] = []
    for (src_ip, dst_ip), commands in conversations.items():
        secrets = [command for command in commands if command.command in _SECRET_COMMANDS]
        if not secrets:
            continue
        masked = _mask(secrets[0].argument, ctx.settings.cleartext_secret_visible_chars)
        evidence = [
            f"FTP {secrets[0].command} command to {dst_ip}:21",
            f"Masked value: {masked}",
            f"{len(secrets)} credential command(s) observed",
        ]
        findings.append(
            build_finding(
                title=f"Cleartext FTP credentials from {src_ip}",
                severity=Severity.HIGH,
                confidence=0.85,
                src_ip=src_ip,
                dst_ip=dst_ip,
                evidence=evidence,
                first_seen=secrets[0].ts,
                last_seen=secrets[-1].ts,
                mitre=CLEARTEXT_CREDENTIALS,
                recommended_actions=_ACTIONS,
                false_positive_notes=_FALSE_POSITIVES,
            )
        )
    return findings


def _http_findings(ctx: DetectionContext) -> list[Finding]:
    """Group plain-HTTP requests that carried a password or Basic auth header."""
    groups: dict[tuple[IPAddress, IPAddress, str], list[HttpRequest]] = defaultdict(list)
    for request in ctx.capture.http:
        if request.form_secrets or _has_basic_auth(request):
            groups[(request.src_ip, request.dst_ip, request.host)].append(request)

    findings: list[Finding] = []
    for (src_ip, dst_ip, host), requests in groups.items():
        evidence = _http_evidence(requests, host, ctx.settings.cleartext_secret_visible_chars)
        findings.append(
            build_finding(
                title=f"Cleartext HTTP credentials from {src_ip}",
                severity=Severity.HIGH,
                confidence=0.8,
                src_ip=src_ip,
                dst_ip=dst_ip,
                evidence=evidence,
                first_seen=requests[0].ts,
                last_seen=requests[-1].ts,
                mitre=CLEARTEXT_CREDENTIALS,
                recommended_actions=_ACTIONS,
                false_positive_notes=_FALSE_POSITIVES,
            )
        )
    return findings


def _http_evidence(requests: list[HttpRequest], host: str, visible_chars: int) -> list[str]:
    """Describe exposed HTTP fields without copying the secret itself."""
    evidence = [f"{len(requests)} request(s) to {host or 'an unknown host'} exposed credentials"]
    for request in requests[:3]:
        for secret in request.form_secrets[:2]:
            masked = _mask(secret.value, visible_chars)
            evidence.append(f"Form field '{secret.field_name}' on {request.uri}: {masked}")
        if _has_basic_auth(request):
            evidence.append(f"HTTP Basic Authorization header on {request.uri}")
    return evidence


def _has_basic_auth(request: HttpRequest) -> bool:
    """Return true when an HTTP request used Basic authentication."""
    return bool(request.authorization and request.authorization.lower().startswith("basic "))


def _mask(value: str, visible_chars: int) -> str:
    """Show at most a few leading characters so a secret stays recognisable but unusable."""
    if not value:
        return "***"
    # Never reveal the whole secret, even when it is shorter than the setting.
    keep = min(visible_chars, max(0, len(value) - 1))
    return value[:keep] + "***"

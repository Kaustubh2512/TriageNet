"""Offline enrichment rules.

These run before any network call and always run, even when no API keys are
configured. They exist for two reasons:

* public/private classification prevents RFC1918 addresses from ever leaving
  the machine, which is a hard requirement of the tool; and
* an operator-supplied deny list gives exercises and lab ranges a way to mark
  addresses malicious without external intel.
"""

from triagenet.config import Settings
from triagenet.enrichment.base import IpEnrichment
from triagenet.models import IPAddress


def evaluate_local(ip: IPAddress, settings: Settings) -> IpEnrichment | None:
    """Return a local verdict for ``ip``, or ``None`` when it needs intel.

    Non-global addresses always get a result so the caller can skip external
    lookups; public addresses get one only when they are deny-listed.
    """
    if str(ip) in settings.local_bad_ips:
        return IpEnrichment(
            ip=ip,
            source="local",
            malicious=True,
            score=100,
            summary=f"{ip} matches the local deny list",
        )
    if not ip.is_global:
        return IpEnrichment(
            ip=ip,
            source="local",
            malicious=False,
            summary=f"{ip} is a private or reserved address; external lookups skipped",
        )
    return None

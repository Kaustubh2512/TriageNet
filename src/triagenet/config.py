"""Application settings for TriageNet.

Every detection threshold and safety limit lives here, so analysts can tune
sensitivity without editing detector code. Values are read from environment
variables with the ``TRIAGENET_`` prefix and from an optional local ``.env``
file; real environment variables win over the file.

WHY ``SecretStr`` for API keys: Pydantic masks the value in reprs, tracebacks
and logs, so a key cannot leak just because a settings object was printed.
"""

from functools import lru_cache
from ipaddress import ip_address
from typing import Self
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _default_severity_weights() -> dict[str, int]:
    """Return the baseline score weight for each severity.

    A finding's risk score is roughly ``weight x confidence``. ``critical`` is
    high enough that a confident critical finding always reaches ESCALATE even
    without enrichment bonuses.
    """
    return {"info": 5, "low": 15, "medium": 35, "high": 55, "critical": 80}


class Settings(BaseSettings):
    """Runtime configuration loaded from the environment and ``.env``.

    Security-related limits are ceilings: they may be tightened, but not raised
    past the values promised in the project requirements.
    """

    model_config = SettingsConfigDict(
        env_prefix="TRIAGENET_",
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # --- External threat intelligence ------------------------------------
    # The two API keys keep their vendor-standard names instead of using the
    # TRIAGENET_ prefix, so existing environments work unchanged.
    abuseipdb_key: SecretStr | None = Field(
        default=None,
        validation_alias="ABUSEIPDB_KEY",
        description="AbuseIPDB v2 API key; enrichment is skipped when unset.",
    )
    vt_key: SecretStr | None = Field(
        default=None,
        validation_alias="VT_KEY",
        description="VirusTotal v3 API key; enrichment is skipped when unset.",
    )
    enrichment_enabled: bool = True
    enrichment_max_lookups: int = Field(default=20, ge=0, le=20)
    enrichment_cache_ttl_s: int = Field(default=86_400, ge=60)
    enrichment_timeout_s: float = Field(default=10.0, ge=1, le=30)
    # A provider score at or above this is treated as "malicious" for scoring.
    enrichment_malicious_threshold: int = Field(default=50, ge=0, le=100)
    # VirusTotal returns one verdict per engine, so its threshold is a count.
    vt_malicious_min_engines: int = Field(default=3, ge=1, le=100)
    # Offline rules run even when no API keys are configured. The deny list is
    # a local override for known-bad addresses in a lab or exercise.
    local_bad_ips: tuple[str, ...] = ()
    vt_requests_per_minute: int = Field(default=4, ge=0, le=60)
    abuseipdb_requests_per_minute: int = Field(default=30, ge=0, le=120)

    # --- Input and analysis limits --------------------------------------
    max_upload_mb: int = Field(default=25, ge=1, le=25)
    max_packets: int = Field(default=200_000, ge=1, le=200_000)
    analysis_timeout_s: int = Field(default=30, ge=1, le=30)

    # --- Port scan -------------------------------------------------------
    port_scan_min_ports: int = Field(default=20, ge=2)
    port_scan_min_hosts: int = Field(default=20, ge=2)
    port_scan_window_s: float = Field(default=60.0, gt=0)
    # "Mostly SYN with no completed handshake": at least this share of attempts
    # must be incomplete before we call it a scan.
    port_scan_min_incomplete_ratio: float = Field(default=0.8, gt=0, le=1)

    # --- Brute force -----------------------------------------------------
    brute_force_min_attempts: int = Field(default=10, ge=2)
    brute_force_window_s: float = Field(default=120.0, gt=0)
    brute_force_short_flow_s: float = Field(default=10.0, gt=0)
    auth_ports: tuple[int, ...] = (22, 21, 3389, 445, 23, 5900)

    # --- Beaconing -------------------------------------------------------
    beacon_min_connections: int = Field(default=8, ge=3)
    beacon_max_cv: float = Field(default=0.2, gt=0, le=1)

    # --- DNS anomalies ---------------------------------------------------
    dns_entropy_threshold: float = Field(default=3.5, ge=0, le=8)
    dns_dga_sld_length_threshold: int = Field(default=12, ge=1)
    dns_dga_min_domains: int = Field(default=3, ge=1)
    dns_tunnel_label_length: int = Field(default=50, ge=10)
    dns_tunnel_txt_threshold: int = Field(default=10, ge=2)
    dns_nxdomain_threshold: int = Field(default=20, ge=2)
    dns_nxdomain_window_s: float = Field(default=60.0, gt=0)

    # --- Cleartext credentials ------------------------------------------
    cleartext_secret_visible_chars: int = Field(default=2, ge=0, le=4)

    # --- Data exfiltration ----------------------------------------------
    exfil_min_bytes: int = Field(default=10 * 1024 * 1024, ge=1)
    exfil_min_ratio: float = Field(default=10.0, gt=0)
    exfil_normal_ports: tuple[int, ...] = (80, 443, 8080, 8443)

    # --- ICMP sweep ------------------------------------------------------
    icmp_sweep_min_hosts: int = Field(default=15, ge=2)

    # --- ARP spoofing ----------------------------------------------------
    arp_flood_min_events: int = Field(default=20, ge=2)
    arp_flood_window_s: float = Field(default=60.0, gt=0)

    # --- Suspicious services --------------------------------------------
    suspicious_ports: tuple[int, ...] = (4444, 1337, 31337, 6667, 9001, 9050, 1080, 6666)
    suspicious_user_agents: tuple[str, ...] = (
        "curl",
        "python-requests",
        "sqlmap",
        "nmap",
        "nikto",
        "masscan",
        "zgrab",
    )

    # --- Scoring and verdict --------------------------------------------
    severity_weights: dict[str, int] = Field(default_factory=_default_severity_weights)
    verdict_escalate_score: int = Field(default=70, ge=0, le=100)
    verdict_investigate_score: int = Field(default=40, ge=0, le=100)
    enrichment_bonus: int = Field(default=15, ge=0, le=50)
    repeat_ip_bonus: int = Field(default=10, ge=0, le=50)
    # Upper bound on indicators in one report; a busy capture can produce
    # thousands of domains and the report must stay scannable.
    max_iocs: int = Field(default=200, ge=1, le=1_000)

    # --- API and in-memory report storage --------------------------------
    # Reports deliberately expire: there is no database and a SOC workspace
    # should not accumulate sensitive capture metadata for days.
    report_ttl_s: int = Field(default=300, ge=30, le=3_600)
    report_store_max_entries: int = Field(default=50, ge=1, le=500)
    api_uploads_per_minute: int = Field(default=10, ge=1, le=120)
    api_requests_per_minute: int = Field(default=120, ge=1, le=600)
    # Same-origin dashboard needs no CORS by default. Operators may open it to
    # explicit origins; wildcards are intentionally not offered.
    cors_origins: tuple[str, ...] = ()

    @property
    def max_upload_bytes(self) -> int:
        """Return the upload ceiling in bytes (FastAPI works in bytes)."""
        return self.max_upload_mb * 1024 * 1024

    @field_validator("auth_ports", "exfil_normal_ports", "suspicious_ports")
    @classmethod
    def ports_must_be_in_range(cls, ports: tuple[int, ...]) -> tuple[int, ...]:
        """Reject impossible TCP/UDP ports before they reach a detector."""
        if any(port < 1 or port > 65_535 for port in ports):
            raise ValueError("ports must be between 1 and 65535")
        return ports

    @field_validator("suspicious_user_agents")
    @classmethod
    def normalise_user_agents(cls, agents: tuple[str, ...]) -> tuple[str, ...]:
        """Store tool signatures lowercase because matching is case-insensitive."""
        return tuple(agent.strip().lower() for agent in agents if agent.strip())

    @field_validator("cors_origins")
    @classmethod
    def cors_origins_are_explicit(cls, origins: tuple[str, ...]) -> tuple[str, ...]:
        """Allow only concrete origins; a wildcard would defeat same-origin safety."""
        cleaned = tuple(origin.strip().rstrip("/") for origin in origins if origin.strip())
        for origin in cleaned:
            parsed = urlsplit(origin)
            if origin == "*" or parsed.scheme not in {"http", "https"} or not parsed.netloc:
                raise ValueError(f"cors_origins must be explicit http(s) origins, got {origin!r}")
        return cleaned

    @field_validator("local_bad_ips")
    @classmethod
    def normalise_local_bad_ips(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        """Reject malformed deny-list entries and remove duplicates."""
        normalised: list[str] = []
        for value in values:
            try:
                normalised.append(str(ip_address(value.strip())))
            except ValueError as exc:
                raise ValueError(f"invalid local_bad_ips entry: {value!r}") from exc
        return tuple(dict.fromkeys(normalised))

    @field_validator("severity_weights")
    @classmethod
    def severity_weights_are_complete(cls, weights: dict[str, int]) -> dict[str, int]:
        """Require one in-range weight per severity so scoring has no gaps."""
        expected = {"info", "low", "medium", "high", "critical"}
        if set(weights) != expected:
            raise ValueError(f"severity_weights must define exactly {sorted(expected)}")
        if any(weight < 0 or weight > 100 for weight in weights.values()):
            raise ValueError("severity weights must be between 0 and 100")
        return weights

    @model_validator(mode="after")
    def thresholds_are_consistent(self) -> Self:
        """Catch contradictory settings at startup, not halfway through a report."""
        if self.verdict_escalate_score <= self.verdict_investigate_score:
            raise ValueError(
                "verdict_escalate_score must be greater than verdict_investigate_score"
            )
        if self.dns_tunnel_label_length <= self.dns_dga_sld_length_threshold:
            raise ValueError("dns_tunnel_label_length must exceed dns_dga_sld_length_threshold")
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide settings object.

    The result is cached because parsing ``.env`` on every request would be
    wasted work. Tests call ``get_settings.cache_clear()`` after changing env.
    """
    return Settings()

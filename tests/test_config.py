"""Tests for environment-driven settings."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from triagenet.config import Settings, get_settings


def build_settings(**overrides: object) -> Settings:
    """Build settings while ignoring any developer ``.env`` file on the machine."""
    return Settings(_env_file=None, **overrides)


def test_defaults_match_the_detection_spec() -> None:
    settings = build_settings()

    assert settings.max_upload_mb == 25
    assert settings.max_upload_bytes == 25 * 1024 * 1024
    assert settings.max_packets == 200_000
    assert settings.analysis_timeout_s == 30
    assert settings.port_scan_min_ports == 20
    assert settings.port_scan_min_hosts == 20
    assert settings.brute_force_min_attempts == 10
    assert settings.beacon_min_connections == 8
    assert settings.dns_nxdomain_threshold == 20
    assert settings.exfil_min_bytes == 10 * 1024 * 1024
    assert settings.icmp_sweep_min_hosts == 15
    assert settings.verdict_escalate_score == 70
    assert settings.verdict_investigate_score == 40
    assert settings.auth_ports == (22, 21, 3389, 445, 23, 5900)
    assert set(settings.severity_weights) == {"info", "low", "medium", "high", "critical"}


def test_environment_overrides_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRIAGENET_PORT_SCAN_MIN_PORTS", "5")
    monkeypatch.setenv("TRIAGENET_MAX_PACKETS", "1000")

    settings = build_settings()

    assert settings.port_scan_min_ports == 5
    assert settings.max_packets == 1000


def test_api_keys_use_vendor_names_and_stay_masked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ABUSEIPDB_KEY", "abuse-secret-value")
    monkeypatch.setenv("VT_KEY", "vt-secret-value")

    settings = build_settings()

    assert settings.abuseipdb_key is not None
    assert settings.vt_key is not None
    assert settings.abuseipdb_key.get_secret_value() == "abuse-secret-value"
    assert settings.vt_key.get_secret_value() == "vt-secret-value"
    assert "abuse-secret-value" not in repr(settings)
    assert "vt-secret-value" not in str(settings)


def test_env_file_is_loaded(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("TRIAGENET_ICMP_SWEEP_MIN_HOSTS=7\n", encoding="utf-8")

    settings = Settings(_env_file=env_file)

    assert settings.icmp_sweep_min_hosts == 7


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("port_scan_min_ports", 1),
        ("port_scan_window_s", 0),
        ("port_scan_min_incomplete_ratio", 1.5),
        ("beacon_max_cv", 1.5),
        ("dns_entropy_threshold", 9.0),
        ("max_packets", 0),
        ("max_packets", 200_001),
        ("max_upload_mb", 0),
        ("max_upload_mb", 26),
        ("analysis_timeout_s", 31),
        ("auth_ports", (0, 22)),
        ("suspicious_ports", (22, 70_000)),
        ("enrichment_max_lookups", 21),
    ],
)
def test_invalid_values_are_rejected(field: str, value: object) -> None:
    with pytest.raises(ValidationError):
        build_settings(**{field: value})


def test_incomplete_severity_weights_are_rejected() -> None:
    with pytest.raises(ValidationError, match="severity_weights"):
        build_settings(severity_weights={"info": 5, "low": 15})


def test_out_of_range_severity_weight_is_rejected() -> None:
    weights = {"info": 5, "low": 15, "medium": 35, "high": 55, "critical": 101}
    with pytest.raises(ValidationError, match="severity weights"):
        build_settings(severity_weights=weights)


def test_verdict_thresholds_must_be_ordered() -> None:
    with pytest.raises(ValidationError, match="verdict_escalate_score"):
        build_settings(verdict_escalate_score=40, verdict_investigate_score=40)


def test_dns_thresholds_must_not_contradict_each_other() -> None:
    with pytest.raises(ValidationError, match="dns_tunnel_label_length"):
        build_settings(dns_dga_sld_length_threshold=60, dns_tunnel_label_length=50)


def test_user_agents_are_normalised() -> None:
    settings = build_settings(suspicious_user_agents=(" SQLMap ", "curl", ""))

    assert settings.suspicious_user_agents == ("sqlmap", "curl")


def test_get_settings_is_cached(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    # Run outside the repo so a developer .env cannot affect the assertion.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("TRIAGENET_MAX_PACKETS", "1234")
    get_settings.cache_clear()

    try:
        first = get_settings()
        monkeypatch.setenv("TRIAGENET_MAX_PACKETS", "9999")
        assert get_settings() is first
        assert first.max_packets == 1234

        get_settings.cache_clear()
        assert get_settings().max_packets == 9999
    finally:
        get_settings.cache_clear()

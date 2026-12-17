"""Tests for upload validation and safe temporary-file handling."""

import asyncio
import os
from io import BytesIO
from pathlib import Path

import pytest
from fastapi import UploadFile

from triagenet.config import Settings
from triagenet.ingest import UploadError, _safe_name, save_upload, validate_upload

PCAP_HEADER = b"\xd4\xc3\xb2\xa1"
PCAPNG_HEADER = b"\x0a\x0d\x0d\x0a"


def settings(**overrides: object) -> Settings:
    """Build settings without reading a developer ``.env`` file."""
    return Settings(_env_file=None, **overrides)


def test_safe_name_strips_directories_and_control_characters() -> None:
    assert _safe_name("..\\evil\\capture.pcap") == "capture.pcap"
    assert _safe_name("bad\nname.pcap") == "bad_name.pcap"
    assert _safe_name("") == "capture.pcap"


@pytest.mark.parametrize("header", [PCAP_HEADER, b"\xa1\xb2\xc3\xd4", PCAPNG_HEADER])
def test_validate_upload_accepts_real_capture_headers(header: bytes) -> None:
    assert validate_upload("capture.pcap", header, 24, settings()) == "capture.pcap"


def test_validate_upload_rejects_wrong_type_size_and_magic() -> None:
    with pytest.raises(UploadError, match="unsupported file type"):
        validate_upload("script.exe", PCAP_HEADER, 24, settings())
    with pytest.raises(UploadError, match="empty"):
        validate_upload("empty.pcap", b"", 0, settings())
    with pytest.raises(UploadError, match="MB upload limit"):
        validate_upload("huge.pcap", PCAP_HEADER, 26 * 1024 * 1024, settings())
    with pytest.raises(UploadError, match="PCAP or PCAPNG header"):
        validate_upload("fake.pcap", b"MZ\x90\x00", 24, settings())


def test_save_upload_streams_to_a_temporary_file() -> None:
    payload = PCAP_HEADER + b"x" * 64
    upload = UploadFile(filename="capture.pcap", file=BytesIO(payload))

    path, display = asyncio.run(save_upload(upload, settings()))

    try:
        assert path.read_bytes() == payload
        assert display == "capture.pcap"
    finally:
        path.unlink(missing_ok=True)


def test_save_upload_deletes_temp_file_on_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    known = tmp_path / "known.pcap"

    def fake_mkstemp(*_: object, **__: object) -> tuple[int, str]:
        handle = os.open(known, os.O_CREAT | os.O_WRONLY, 0o600)
        return handle, str(known)

    monkeypatch.setattr("triagenet.ingest.tempfile.mkstemp", fake_mkstemp)
    upload = UploadFile(filename="notes.txt", file=BytesIO(b"not a capture"))

    with pytest.raises(UploadError, match="unsupported file type"):
        asyncio.run(save_upload(upload, settings()))

    assert not known.exists()


def test_save_upload_enforces_the_cap_while_streaming() -> None:
    payload = PCAP_HEADER + b"x" * (1024 * 1024)
    upload = UploadFile(filename="huge.pcap", file=BytesIO(payload))

    with pytest.raises(UploadError, match="MB upload limit"):
        asyncio.run(save_upload(upload, settings(max_upload_mb=1)))

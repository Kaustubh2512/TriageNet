"""Safe upload handling: name, size and magic-byte checks before parsing.

A PCAP is data, never executable content. We still validate it at the boundary
so a renamed script or an oversized file cannot reach the parser or fill the
process memory. Uploads are streamed to a temporary file that is always deleted
by the caller, even when analysis fails.
"""

import os
import tempfile
from pathlib import Path, PurePosixPath

from fastapi import UploadFile

from triagenet.config import Settings

ALLOWED_SUFFIXES = frozenset({".pcap", ".pcapng", ".cap"})
PCAP_MAGIC = frozenset(
    {
        b"\xd4\xc3\xb2\xa1",  # little-endian, microsecond timestamps
        b"\xa1\xb2\xc3\xd4",  # big-endian, microsecond timestamps
        b"\x4d\x3c\xb2\xa1",  # little-endian, nanosecond timestamps
        b"\xa1\xb2\x3c\x4d",  # big-endian, nanosecond timestamps
    }
)
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
_CHUNK_SIZE = 64 * 1024


class UploadError(ValueError):
    """Raised when an upload fails a safety check."""


def validate_upload(name: str, head: bytes, size: int, settings: Settings) -> str:
    """Validate an upload and return a safe display name for the report."""
    display = _safe_name(name)
    if Path(display).suffix.lower() not in ALLOWED_SUFFIXES:
        raise UploadError("unsupported file type; expected .pcap, .cap or .pcapng")
    if size == 0:
        raise UploadError("the capture is empty")
    if size > settings.max_upload_bytes:
        raise UploadError(f"the capture exceeds the {settings.max_upload_mb} MB upload limit")
    if head[:4] not in PCAP_MAGIC and head[:4] != PCAPNG_MAGIC:
        raise UploadError("the file does not have a PCAP or PCAPNG header")
    return display


def _safe_name(name: str) -> str:
    """Strip directories and control characters from an analyst-supplied name."""
    portable = name.replace("\\", "/")
    cleaned = "".join(char if char.isprintable() else "_" for char in portable)
    base = PurePosixPath(cleaned).name.strip()
    if not base:
        base = "capture.pcap"
    return base[:255]


async def save_upload(upload: UploadFile, settings: Settings) -> tuple[Path, str]:
    """Stream an upload to a temporary file, returning its path and safe name."""
    handle, temp_name = tempfile.mkstemp(prefix="triagenet-", suffix=".pcap")
    path = Path(temp_name)
    size = 0
    head = b""
    try:
        with os.fdopen(handle, "wb") as target:
            while chunk := await upload.read(_CHUNK_SIZE):
                size += len(chunk)
                if size > settings.max_upload_bytes:
                    raise UploadError(
                        f"the capture exceeds the {settings.max_upload_mb} MB upload limit"
                    )
                if not head:
                    head = chunk[:4]
                target.write(chunk)
        display = validate_upload(upload.filename or "", head, size, settings)
        return path, display
    except BaseException:
        path.unlink(missing_ok=True)
        raise

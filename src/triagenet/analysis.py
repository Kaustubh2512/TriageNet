"""Bounded analysis shared by the CLI and the API.

Both entry points must enforce the same packet and time ceilings. Running the
work in a worker thread lets a slow or hostile capture fail with a clear error
instead of hanging the process; the worker is abandoned (never joined) on
timeout, because joining would defeat the deadline.
"""

from concurrent.futures import Future, ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from pathlib import Path
from time import monotonic

from triagenet.config import Settings
from triagenet.enrichment import EnrichmentOutcome
from triagenet.models import Report
from triagenet.parser.pcap_reader import parse_capture
from triagenet.triage import triage_capture


class AnalysisTimeoutError(Exception):
    """Raised when analysis exceeds the configured safety deadline."""


def analyze_file(
    path: str | Path,
    settings: Settings,
    *,
    filename: str | None = None,
    enrichment: EnrichmentOutcome | None = None,
    max_packets: int | None = None,
) -> Report:
    """Parse and triage one capture inside the configured time budget."""
    limit = settings.max_packets if max_packets is None else min(max_packets, settings.max_packets)
    started = monotonic()

    def work() -> Report:
        capture = parse_capture(path, max_packets=limit)
        return triage_capture(
            capture,
            settings,
            filename=filename,
            enrichment=enrichment,
            analysis_seconds=monotonic() - started,
        )

    executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="triagenet-analysis")
    future: Future[Report] = executor.submit(work)
    try:
        return future.result(timeout=settings.analysis_timeout_s)
    except FutureTimeout as exc:
        future.cancel()
        raise AnalysisTimeoutError(
            f"analysis exceeded the {settings.analysis_timeout_s}s safety limit"
        ) from exc
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

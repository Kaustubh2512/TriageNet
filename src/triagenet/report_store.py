"""Short-lived, in-memory report storage for the API.

There is deliberately no database: a SOC analyst uploads a capture, reads the
report, and the evidence disappears with the process or after the TTL. Keeping
the store bounded also prevents a stream of uploads from growing memory without
limit.
"""

from collections.abc import Callable
from dataclasses import dataclass
from threading import Lock
from time import monotonic

from triagenet.models import Report


@dataclass(frozen=True)
class _Entry:
    """One stored report and the monotonic time at which it expires."""

    report: Report
    expires_at: float


class ReportStore:
    """A small TTL cache keyed by report id."""

    def __init__(
        self,
        ttl_s: int,
        max_entries: int,
        *,
        clock: Callable[[], float] = monotonic,
    ) -> None:
        self._ttl_s = ttl_s
        self._max_entries = max_entries
        self._clock = clock
        self._entries: dict[str, _Entry] = {}
        self._lock = Lock()

    def put(self, report: Report) -> str:
        """Store ``report`` and return its id, evicting the oldest entry first."""
        with self._lock:
            self._prune_locked()
            if len(self._entries) >= self._max_entries:
                oldest = min(self._entries, key=lambda key: self._entries[key].expires_at)
                del self._entries[oldest]
            self._entries[report.id] = _Entry(report, self._clock() + self._ttl_s)
            return report.id

    def get(self, report_id: str) -> Report | None:
        """Return a live report, or ``None`` if it is unknown or expired."""
        with self._lock:
            self._prune_locked()
            entry = self._entries.get(report_id)
            return None if entry is None else entry.report

    def clear(self) -> None:
        """Drop everything; used by tests and server shutdown."""
        with self._lock:
            self._entries.clear()

    def _prune_locked(self) -> None:
        """Remove expired entries. Callers must hold ``_lock``."""
        now = self._clock()
        expired = [key for key, entry in self._entries.items() if entry.expires_at <= now]
        for key in expired:
            del self._entries[key]

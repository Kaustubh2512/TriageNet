"""A tiny thread-safe TTL cache for threat-intel answers.

Triage is stateless, so a process-local cache only has to survive a burst of
uploads. Injecting the clock keeps expiry testable without waiting a day.
"""

import threading
import time
from collections.abc import Callable

from triagenet.enrichment.base import IpEnrichment


class TtlCache:
    """A cache keyed by provider and address with lazy expiry.

    The web API can serve several requests at once in worker threads, so a lock
    protects the dictionary. The cache is bounded in practice by
    ``enrichment_max_lookups`` entries per run, so it needs no eviction policy.
    """

    def __init__(self, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: dict[tuple[str, str], tuple[float, IpEnrichment]] = {}

    def get(self, source: str, ip: object) -> IpEnrichment | None:
        """Return a live cached result, or ``None`` when missing or expired."""
        key = (source, str(ip))
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            expires_at, value = entry
            if self._clock() >= expires_at:
                del self._entries[key]
                return None
            return value

    def put(self, source: str, ip: object, value: IpEnrichment, ttl_s: float) -> None:
        """Store a provider result for ``ttl_s`` seconds."""
        key = (source, str(ip))
        with self._lock:
            self._entries[key] = (self._clock() + ttl_s, value)

    def clear(self) -> None:
        """Drop every entry; used by tests and by a settings reload."""
        with self._lock:
            self._entries.clear()

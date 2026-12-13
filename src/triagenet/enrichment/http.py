"""Client-side rate limiting and the shared JSON-over-HTTPS client.

Triage only has to stay inside a vendor's free tier, so a fixed interval between
requests is enough. Injecting the clock and sleep function keeps the limiter
testable without slowing the suite down.
"""

import time
from collections.abc import Callable
from typing import Any

import httpx

from triagenet.enrichment.base import EnrichmentError


class RateLimiter:
    """Space requests at least ``60 / requests_per_minute`` seconds apart."""

    def __init__(
        self,
        requests_per_minute: int,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if requests_per_minute <= 0:
            raise EnrichmentError("requests_per_minute must be positive")
        self._interval = 60.0 / requests_per_minute
        self._clock = clock
        self._sleep = sleep
        self._last_request: float | None = None

    def wait(self) -> None:
        """Block until the next request is allowed by the configured rate."""
        now = self._clock()
        if self._last_request is not None:
            delay = self._interval - (now - self._last_request)
            if delay > 0:
                self._sleep(delay)
                now = self._clock()
        self._last_request = now


class JsonApiClient:
    """Minimal JSON-over-HTTPS client shared by the intel providers."""

    def __init__(
        self,
        *,
        base_url: str,
        headers: dict[str, str],
        requests_per_minute: int,
        timeout_s: float,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._client = httpx.Client(
            base_url=base_url,
            headers=headers,
            timeout=timeout_s,
            transport=transport,
        )
        self._limiter = RateLimiter(requests_per_minute)

    def get_json(self, path: str, params: dict[str, str | int] | None = None) -> dict[str, Any]:
        """Fetch one JSON object, translating transport failures into our error."""
        self._limiter.wait()
        host = self._client.base_url.host
        try:
            response = self._client.get(path, params=params)
            response.raise_for_status()
            payload = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise EnrichmentError(f"{host} request failed: {exc}") from exc
        if not isinstance(payload, dict):
            raise EnrichmentError(f"{host} returned a non-object JSON payload")
        return payload

    def close(self) -> None:
        """Release the underlying HTTP connection pool."""
        self._client.close()

    def __enter__(self) -> "JsonApiClient":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()


def as_int(value: object) -> int:
    """Read an integer from vendor JSON without trusting its type."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int | float):
        return max(0, int(value))
    if isinstance(value, str):
        try:
            return max(0, int(value))
        except ValueError:
            return 0
    return 0

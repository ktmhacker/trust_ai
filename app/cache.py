"""In-process cache for the threat-intel reference set.

Why this exists: `load_threat_intel` reads the entire allowlist, blocklist,
combo table and app catalogue. Doing that per request meant five SELECTs to
screen one app, and the work scales with the catalogue rather than the request.

Why in-process rather than Redis: the reference data is small, read-only at
runtime, and identical for every worker. A shared cache would add a network
hop and a dependency to avoid a few milliseconds of local memory. If the intel
ever becomes writable at runtime, this is the seam to swap.

Thread safety matters here: FastAPI runs sync endpoints in a threadpool, so
several requests can reach this concurrently.
"""

import threading
import time
from collections.abc import Callable
from typing import Generic, TypeVar

T = TypeVar("T")

# Long by cache standards because the data only changes on redeploy. The TTL is
# a safety net against a stale process, not the primary invalidation mechanism —
# that is `invalidate()`.
DEFAULT_TTL_SECONDS = 300.0


class TTLCache(Generic[T]):
    """Single-value cache with a TTL and explicit invalidation.

    Uses double-checked locking: the fast path takes no lock, and only a miss
    serialises. Without the second check inside the lock, N concurrent misses
    would each run the (expensive) loader; with it, one runs and the rest wait.
    """

    def __init__(self, ttl_seconds: float = DEFAULT_TTL_SECONDS) -> None:
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._value: T | None = None
        self._expires_at: float = 0.0
        self.hits = 0
        self.misses = 0

    def get(self, loader: Callable[[], T]) -> T:
        now = time.monotonic()

        value = self._value
        if value is not None and now < self._expires_at:
            self.hits += 1
            return value

        with self._lock:
            # Re-check: another thread may have refilled while we waited.
            now = time.monotonic()
            if self._value is not None and now < self._expires_at:
                self.hits += 1
                return self._value

            self.misses += 1
            loaded = loader()
            self._value = loaded
            self._expires_at = time.monotonic() + self._ttl
            return loaded

    def invalidate(self) -> None:
        """Drop the cached value. Called after seeding changes the intel."""
        with self._lock:
            self._value = None
            self._expires_at = 0.0

    def configure(self, ttl_seconds: float) -> None:
        """Set the TTL from configuration at startup, dropping any warm value."""
        with self._lock:
            self._ttl = ttl_seconds
            self._value = None
            self._expires_at = 0.0

    def stats(self) -> dict[str, float | int | bool]:
        total = self.hits + self.misses
        return {
            "hits": self.hits,
            "misses": self.misses,
            "hit_rate": round(self.hits / total, 4) if total else 0.0,
            "ttl_seconds": self._ttl,
            "warm": self._value is not None and time.monotonic() < self._expires_at,
        }


# The process-wide threat-intel cache.
threat_intel_cache: TTLCache = TTLCache()

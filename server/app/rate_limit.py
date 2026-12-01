"""Per-key token bucket rate limiting.

In-memory and single-process - sufficient for a single-process dev server. A
shared store (or proxy-level limiting) is a production hardening concern; see
deploy/rate-limiting.md.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

# Past this many keys the map is swept of buckets that have refilled to full,
# which carry no state a fresh bucket would not. Without it every address that
# ever made a request keeps an entry for the life of the process.
_PRUNE_THRESHOLD = 10_000


@dataclass
class _Bucket:
    tokens: float
    updated: float


class TokenBucketLimiter:
    def __init__(
        self,
        capacity: int,
        window_seconds: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._capacity = float(capacity)
        self._rate = capacity / window_seconds
        self._clock = clock
        self._buckets: dict[str, _Bucket] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = self._clock()
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                if len(self._buckets) >= _PRUNE_THRESHOLD:
                    self._prune(now)
                bucket = _Bucket(tokens=self._capacity, updated=now)
                self._buckets[key] = bucket
            else:
                elapsed = max(0.0, now - bucket.updated)
                bucket.tokens = min(self._capacity, bucket.tokens + elapsed * self._rate)
                bucket.updated = now
            if bucket.tokens >= 1.0:
                bucket.tokens -= 1.0
                return True
            return False

    def _prune(self, now: float) -> None:
        """Drop every bucket that has refilled to capacity (caller holds the lock)."""
        full = [
            key
            for key, bucket in self._buckets.items()
            if bucket.tokens + max(0.0, now - bucket.updated) * self._rate >= self._capacity
        ]
        for key in full:
            del self._buckets[key]

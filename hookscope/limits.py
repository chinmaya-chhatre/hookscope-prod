"""Process-local token buckets and in-flight limits for forwarding rules."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from threading import Lock

RATE_LIMIT_ERROR = "forwarding rule rate limit reached"
CONCURRENCY_LIMIT_ERROR = "forwarding rule concurrency limit reached"
LIMIT_ERRORS = frozenset({RATE_LIMIT_ERROR, CONCURRENCY_LIMIT_ERROR})


@dataclass
class _Bucket:
    rate: float
    burst: int
    tokens: float
    updated_at: float

    def take(self, now: float) -> bool:
        self.tokens = min(self.burst, self.tokens + (now - self.updated_at) * self.rate)
        self.updated_at = now
        if self.tokens < 1:
            return False
        self.tokens -= 1
        return True


class ForwardLimits:
    def __init__(self, clock: Callable[[], float]) -> None:
        self._clock = clock
        self._lock = Lock()
        self._buckets: dict[str, _Bucket] = {}
        self._active: dict[str, int] = {}

    @contextmanager
    def admit(
        self, name: str, rate: float | None, burst: int, max_concurrency: int | None
    ) -> Iterator[str | None]:
        """Return a local rejection reason or hold a slot until the attempt ends."""
        with self._lock:
            active = self._active.get(name, 0)
            if max_concurrency is not None and active >= max_concurrency:
                rejection = CONCURRENCY_LIMIT_ERROR
            elif rate is not None and not self._take_token(name, rate, burst):
                rejection = RATE_LIMIT_ERROR
            else:
                if rate is None:
                    self._buckets.pop(name, None)
                self._active[name] = active + 1
                rejection = None
        try:
            yield rejection
        finally:
            if rejection is None:
                with self._lock:
                    remaining = self._active[name] - 1
                    if remaining:
                        self._active[name] = remaining
                    else:
                        del self._active[name]

    def _take_token(self, name: str, rate: float, burst: int) -> bool:
        now = self._clock()
        bucket = self._buckets.get(name)
        if bucket is None or (bucket.rate, bucket.burst) != (rate, burst):
            bucket = self._buckets[name] = _Bucket(rate, burst, float(burst), now)
        return bucket.take(now)

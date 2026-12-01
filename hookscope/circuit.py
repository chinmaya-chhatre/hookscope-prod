"""Process-local circuit breaker for rule forwarding targets."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from threading import Lock

from .replay import ReplayResult

CIRCUIT_OPEN_ERROR = "forwarding circuit is open"
FAILURE_THRESHOLD = 5
COOLDOWN_SECONDS = 30
CIRCUIT_STATES = ("closed", "open", "half_open")


@dataclass
class _TargetState:
    failures: int = 0
    retry_at: float | None = None
    probing: bool = False


class CircuitBreaker:
    def __init__(
        self, clock: Callable[[], float], is_failure: Callable[[int | None], bool]
    ) -> None:
        self._clock = clock
        self._is_failure = is_failure
        self._lock = Lock()
        self._targets: dict[str, _TargetState] = {}

    def snapshot(self, targets: Iterable[str]) -> dict[str, str]:
        """Read state for the requested targets without creating entries or claiming probes."""
        with self._lock:
            now = self._clock()
            states = {}
            for target in targets:
                state = self._targets.get(target)
                if state is None or state.retry_at is None:
                    states[target] = "closed"
                elif now < state.retry_at and not state.probing:
                    states[target] = "open"
                else:
                    states[target] = "half_open"
            return states

    def send(self, target: str, request: Callable[[], ReplayResult]) -> ReplayResult:
        """Allow one probe after cooldown and keep network calls outside the lock."""
        with self._lock:
            state = self._targets.setdefault(target, _TargetState())
            retry_at = state.retry_at
            probe = retry_at is not None
            if retry_at is not None:
                if state.probing or self._clock() < retry_at:
                    return ReplayResult(target, None, 0, error=CIRCUIT_OPEN_ERROR)
                state.probing = True

        result = None
        try:
            result = request()
            return result
        finally:
            with self._lock:
                # An earlier in-flight request cannot change a circuit that has since opened.
                if self._targets[target] is state:
                    if result is None:
                        if probe:
                            self._open(target)
                    elif self._is_failure(result.status_code):
                        state.failures += 1
                        if probe or state.failures >= FAILURE_THRESHOLD:
                            self._open(target)
                    elif probe:
                        self._targets[target] = _TargetState()
                    else:
                        state.failures = 0

    def _open(self, target: str) -> None:
        self._targets[target] = _TargetState(retry_at=self._clock() + COOLDOWN_SECONDS)

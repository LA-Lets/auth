"""In-process sliding-window limits for sign-in and one-time-code endpoints.

State lives in memory, so limits apply per server process. The service runs a single
uvicorn process; move this state to a shared store before adding workers or replicas.
"""

import math
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from fastapi import HTTPException, Request

MINUTE = 60
QUARTER_HOUR = 15 * MINUTE
HOUR = 60 * MINUTE
_MAX_TRACKED_KEYS = 50_000


@dataclass(frozen=True)
class Limit:
    key: tuple[str, ...]
    attempts: int
    window_seconds: int


class SlidingWindowLimiter:
    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self._lock = threading.Lock()
        self._hits: dict[tuple[str, ...], tuple[int, deque[float]]] = {}

    def acquire(self, limits: Iterable[Limit]) -> int | None:
        """Reserve one attempt against every limit, or return seconds until retry.

        Checking and reserving happen under one lock so parallel requests cannot all
        observe the same remaining allowance.
        """
        limits = list(limits)
        now = self._clock()
        with self._lock:
            retry_after = 0.0
            for limit in limits:
                hits = self._current(limit, now)
                if len(hits) >= limit.attempts:
                    retry_after = max(retry_after, hits[0] + limit.window_seconds - now)
            if retry_after > 0:
                return max(1, math.ceil(retry_after))
            if len(self._hits) >= _MAX_TRACKED_KEYS:
                self._prune(now)
            for limit in limits:
                _, hits = self._hits.setdefault(limit.key, (limit.window_seconds, deque()))
                hits.append(now)
        return None

    def release(self, limits: Iterable[Limit]) -> None:
        """Give back one attempt after a success."""
        with self._lock:
            for limit in limits:
                entry = self._hits.get(limit.key)
                if entry and entry[1]:
                    entry[1].pop()
                    if not entry[1]:
                        del self._hits[limit.key]

    def forget(self, key: tuple[str, ...]) -> None:
        with self._lock:
            self._hits.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._hits.clear()

    def _current(self, limit: Limit, now: float) -> deque[float]:
        entry = self._hits.get(limit.key)
        if entry is None:
            return deque()
        hits = entry[1]
        while hits and hits[0] <= now - limit.window_seconds:
            hits.popleft()
        if not hits:
            del self._hits[limit.key]
        return hits

    def _prune(self, now: float) -> None:
        expired = [
            key
            for key, (window, hits) in self._hits.items()
            if not hits or hits[-1] <= now - window
        ]
        for key in expired:
            del self._hits[key]
        # Under a flood of distinct keys, drop the oldest rather than grow without bound.
        while len(self._hits) >= _MAX_TRACKED_KEYS:
            del self._hits[next(iter(self._hits))]


limiter = SlidingWindowLimiter()


def client_address(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _account(email: str) -> str:
    return email.strip().lower()


def enforce(limits: Iterable[Limit], detail: str = "Too many attempts. Try again later.") -> None:
    retry_after = limiter.acquire(limits)
    if retry_after is not None:
        raise HTTPException(429, detail, headers={"Retry-After": str(retry_after)})


def login_limits(email: str, address: str) -> list[Limit]:
    """Failed sign-ins; successful ones are released.

    The per-account limit is looser than the account-and-address one so that a stranger
    guessing passwords does not immediately lock out the account's owner.
    """
    account = _account(email)
    return [
        Limit(("login", "pair", account, address), 5, QUARTER_HOUR),
        Limit(("login", "account", account), 20, QUARTER_HOUR),
        Limit(("login", "address", address), 100, QUARTER_HOUR),
    ]


def code_entry_limits(purpose: str, email: str, address: str) -> list[Limit]:
    return [
        Limit((purpose, "account", _account(email)), 10, QUARTER_HOUR),
        Limit((purpose, "address", address), 100, QUARTER_HOUR),
    ]


def code_request_limits(purpose: str, email: str, address: str) -> list[Limit]:
    account = _account(email)
    return [
        Limit((purpose, "cooldown", account), 1, MINUTE),
        Limit((purpose, "account", account), 6, HOUR),
        Limit((purpose, "address", address), 60, HOUR),
    ]

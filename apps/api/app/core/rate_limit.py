"""Fixed-window rate limiting backed by Redis (memory backend for tests/dev)."""

from __future__ import annotations

import threading
import time
from functools import lru_cache
from typing import Protocol

import redis

from app.core.config import get_settings
from app.core.errors import AppError

# Sprint 04.2: bounded waits on Redis, so an unreachable or hung Redis turns into a
# quick, controlled refusal rather than a request that hangs.
REDIS_TIMEOUT_SECONDS = 2.0


class RateLimiter(Protocol):
    def hit(self, key: str, limit: int, window_seconds: int) -> bool:
        """Register a hit; return ``True`` if the request is allowed."""

    def incr(self, key: str, window_seconds: int) -> int:
        """Register a hit; return the number of hits in the current window."""

    def reset(self) -> None: ...

    # Sprint 06.5 (R42): flags with an expiry (source locks, attack mode, known sources).
    def set_flag(self, key: str, ttl_seconds: int) -> None: ...

    def has_flag(self, key: str) -> bool: ...


class MemoryRateLimiter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[int, float]] = {}
        self._flags: dict[str, float] = {}

    def hit(self, key: str, limit: int, window_seconds: int) -> bool:
        return self.incr(key, window_seconds) <= limit

    def incr(self, key: str, window_seconds: int) -> int:
        now = time.monotonic()
        with self._lock:
            count, start = self._buckets.get(key, (0, now))
            if now - start >= window_seconds:
                count, start = 0, now
            count += 1
            self._buckets[key] = (count, start)
            return count

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()

    def set_flag(self, key: str, ttl_seconds: int) -> None:
        with self._lock:
            self._flags[key] = time.monotonic() + ttl_seconds

    def has_flag(self, key: str) -> bool:
        with self._lock:
            until = self._flags.get(key)
            return until is not None and until > time.monotonic()

    def clear_flags(self) -> None:
        """Tests only (``reset`` keeps flags: a per-minute budget reset must not undo a
        lock)."""
        with self._lock:
            self._flags.clear()


class RedisRateLimiter:
    def __init__(self, url: str) -> None:
        self._client = redis.Redis.from_url(
            url,
            socket_connect_timeout=REDIS_TIMEOUT_SECONDS,
            socket_timeout=REDIS_TIMEOUT_SECONDS,
        )

    def hit(self, key: str, limit: int, window_seconds: int) -> bool:
        """Fail closed: if Redis cannot be reached the request is refused with a 503,
        never let through without a limit (observed as a bare 500 in the S04.2
        Compose run before this was made explicit)."""
        return self.incr(key, window_seconds) <= limit

    def incr(self, key: str, window_seconds: int) -> int:
        bucket = f"rl:{key}:{int(time.time()) // window_seconds}"
        try:
            pipe = self._client.pipeline()
            pipe.incr(bucket)
            pipe.expire(bucket, window_seconds)
            count, _ = pipe.execute()
        except redis.RedisError as exc:
            raise AppError("server.unavailable", 503, headers={"Retry-After": "5"}) from exc
        return int(count)

    def reset(self) -> None:  # pragma: no cover - only used in tests with memory backend
        pass

    def set_flag(self, key: str, ttl_seconds: int) -> None:
        try:
            self._client.set(f"flag:{key}", b"1", ex=max(int(ttl_seconds), 1))
        except redis.RedisError as exc:
            raise AppError("server.unavailable", 503, headers={"Retry-After": "5"}) from exc

    def has_flag(self, key: str) -> bool:
        try:
            return bool(self._client.exists(f"flag:{key}"))
        except redis.RedisError as exc:
            raise AppError("server.unavailable", 503, headers={"Retry-After": "5"}) from exc


@lru_cache
def get_rate_limiter() -> RateLimiter:
    settings = get_settings()
    if settings.rate_limit_backend == "memory":
        return MemoryRateLimiter()
    return RedisRateLimiter(settings.redis_url)

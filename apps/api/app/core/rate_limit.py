"""Fixed-window rate limiting backed by Redis (memory backend for tests/dev)."""

from __future__ import annotations

import threading
import time
from functools import lru_cache
from typing import Protocol

import redis

from app.core.config import get_settings


class RateLimiter(Protocol):
    def hit(self, key: str, limit: int, window_seconds: int) -> bool:
        """Register a hit; return ``True`` if the request is allowed."""

    def reset(self) -> None: ...


class MemoryRateLimiter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[int, float]] = {}

    def hit(self, key: str, limit: int, window_seconds: int) -> bool:
        now = time.monotonic()
        with self._lock:
            count, start = self._buckets.get(key, (0, now))
            if now - start >= window_seconds:
                count, start = 0, now
            count += 1
            self._buckets[key] = (count, start)
            return count <= limit

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


class RedisRateLimiter:
    def __init__(self, url: str) -> None:
        self._client = redis.Redis.from_url(url)

    def hit(self, key: str, limit: int, window_seconds: int) -> bool:
        bucket = f"rl:{key}:{int(time.time()) // window_seconds}"
        pipe = self._client.pipeline()
        pipe.incr(bucket)
        pipe.expire(bucket, window_seconds)
        count, _ = pipe.execute()
        return int(count) <= limit

    def reset(self) -> None:  # pragma: no cover - only used in tests with memory backend
        pass


@lru_cache
def get_rate_limiter() -> RateLimiter:
    settings = get_settings()
    if settings.rate_limit_backend == "memory":
        return MemoryRateLimiter()
    return RedisRateLimiter(settings.redis_url)

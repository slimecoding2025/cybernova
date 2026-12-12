"""Fixed-window rate limiter. Uses Redis when reachable, otherwise in-process memory."""
from __future__ import annotations

import threading
import time

from app.core.logging import get_logger

log = get_logger("cybernova.ratelimit")


class RateLimiter:
    def __init__(self, redis_url: str | None = None) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[int, int]] = {}
        self._redis = None
        if redis_url:
            try:
                import redis

                client = redis.Redis.from_url(redis_url, socket_connect_timeout=1, socket_timeout=1)
                client.ping()
                self._redis = client
            except Exception as exc:  # noqa: BLE001
                log.warning("redis unavailable for rate limiting, using memory: %s", type(exc).__name__)

    @property
    def backend(self) -> str:
        return "redis" if self._redis else "memory"

    def hit(self, key: str, limit: int, window_s: int = 60) -> tuple[bool, int]:
        """Returns (allowed, retry_after_seconds)."""
        now = int(time.time())
        window = now // window_s
        if self._redis is not None:
            try:
                rkey = f"rl:{key}:{window}"
                n = self._redis.incr(rkey)
                if n == 1:
                    self._redis.expire(rkey, window_s + 1)
                return (n <= limit, window_s - (now % window_s))
            except Exception:  # noqa: BLE001
                log.debug("redis hit failed, using memory")
        with self._lock:
            w, n = self._buckets.get(key, (window, 0))
            if w != window:
                w, n = window, 0
            n += 1
            self._buckets[key] = (w, n)
            if len(self._buckets) > 50_000:
                self._buckets = {k: v for k, v in self._buckets.items() if v[0] == window}
            return (n <= limit, window_s - (now % window_s))

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()

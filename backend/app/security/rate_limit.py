"""Thread-safe sliding-window rate limiter with optional Redis and proxy IP parsing."""

from collections import deque
import ipaddress
import logging
import secrets
from threading import Lock
import time
from typing import Any

from fastapi import Request

logger = logging.getLogger(__name__)

_REDIS_SLIDING_WINDOW_LUA = """
redis.call('ZREMRANGEBYSCORE', KEYS[1], 0, ARGV[1])
local current = redis.call('ZCARD', KEYS[1])
if current >= tonumber(ARGV[2]) then
    return 0
end
redis.call('ZADD', KEYS[1], ARGV[3], ARGV[4])
redis.call('PEXPIRE', KEYS[1], tonumber(ARGV[5]))
return 1
"""


def _is_trusted_proxy(peer_ip: str, trusted_entries: list[str]) -> bool:
    """Return True when `peer_ip` matches a configured trusted proxy IP or CIDR."""
    if not trusted_entries:
        return False
    try:
        peer_addr = ipaddress.ip_address(peer_ip)
    except ValueError:
        return False

    for entry in trusted_entries:
        cleaned = (entry or "").strip()
        if not cleaned:
            continue
        try:
            network = ipaddress.ip_network(cleaned, strict=False)
        except ValueError:
            continue
        if peer_addr in network:
            return True
    return False


def extract_client_ip(
    request: Request,
    trusted_proxies: list[str] | None = None,
) -> str:
    """Safely extract client IP, trusting forwarded headers only from trusted proxies."""
    peer_ip = (
        request.client.host.strip()
        if request.client and request.client.host
        else "unknown"
    )
    trusted = trusted_proxies or []
    if not _is_trusted_proxy(peer_ip, trusted):
        return peer_ip

    forwarded_for = request.headers.get("X-Forwarded-For", "")
    if not forwarded_for:
        return peer_ip

    # Walk right-to-left across hops appended by proxies and pick the first
    # valid IP that is not itself one of our trusted reverse proxies.
    hops = [part.strip() for part in forwarded_for.split(",") if part.strip()]
    for candidate in reversed(hops):
        try:
            ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if not _is_trusted_proxy(candidate, trusted):
            return candidate

    return peer_ip


class SlidingWindowRateLimiter:
    """In-memory rate limiter tracking request timestamps per key within a window."""

    def __init__(self) -> None:
        self._events: dict[str, deque[float]] = {}
        self._lock = Lock()

    def is_allowed(
        self,
        key: str,
        *,
        max_requests: int,
        window_seconds: int,
    ) -> bool:
        """Record an attempt for `key` and return False if the limit is exceeded."""
        now = time.monotonic()
        cutoff = now - window_seconds

        with self._lock:
            bucket = self._events.get(key)
            if bucket is None:
                bucket = deque()
                self._events[key] = bucket

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= max_requests:
                return False

            bucket.append(now)
            return True

    def clear(self) -> None:
        """Reset all tracked rate-limit buckets."""
        with self._lock:
            self._events.clear()


class SharedRateLimiter:
    """Rate limiter supporting Redis for multi-worker setups with safe in-memory fallback."""

    def __init__(self) -> None:
        self._fallback = SlidingWindowRateLimiter()
        self._redis_clients: dict[str, Any] = {}
        self._lock = Lock()
        self._fallback_warned = False

    def _get_redis_client(self, redis_url: str) -> Any | None:
        """Return a cached Redis client when `redis` package is installed."""
        with self._lock:
            if redis_url in self._redis_clients:
                return self._redis_clients[redis_url]

        try:
            import redis  # type: ignore[import-not-found]
        except ImportError:
            if not self._fallback_warned:
                logger.warning(
                    "REDIS_URL is set but the 'redis' package is not installed; "
                    "using per-process in-memory rate limiting fallback."
                )
                self._fallback_warned = True
            return None

        client = redis.Redis.from_url(
            redis_url,
            decode_responses=True,
            socket_connect_timeout=1.0,
            socket_timeout=1.0,
        )
        with self._lock:
            self._redis_clients[redis_url] = client
        return client

    def is_allowed(
        self,
        key: str,
        *,
        max_requests: int,
        window_seconds: int,
        redis_url: str | None = None,
        redis_client: Any | None = None,
    ) -> bool:
        """Check and record rate-limit quota in Redis when available, else in memory."""
        client = redis_client
        if client is None and redis_url:
            client = self._get_redis_client(redis_url)

        if client is not None:
            try:
                now_ms = int(time.time() * 1000)
                window_ms = window_seconds * 1000
                cutoff_ms = now_ms - window_ms
                member = f"{now_ms}:{secrets.token_hex(6)}"
                allowed = client.eval(
                    _REDIS_SLIDING_WINDOW_LUA,
                    1,
                    f"tv:ratelimit:{key}",
                    cutoff_ms,
                    max_requests,
                    now_ms,
                    member,
                    window_ms,
                )
                return bool(int(allowed))
            except Exception:
                if not self._fallback_warned:
                    logger.warning(
                        "Shared Redis rate limiter unavailable; falling back to "
                        "per-process in-memory limiter."
                    )
                    self._fallback_warned = True

        return self._fallback.is_allowed(
            key,
            max_requests=max_requests,
            window_seconds=window_seconds,
        )

    def clear(self) -> None:
        """Clear in-memory fallback buckets and cached Redis client state."""
        self._fallback.clear()
        with self._lock:
            self._redis_clients.clear()
            self._fallback_warned = False


auth_rate_limiter = SharedRateLimiter()
password_reset_rate_limiter = auth_rate_limiter

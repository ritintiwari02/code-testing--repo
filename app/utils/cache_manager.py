"""
Thread-safe cache manager with TTL support.
"""

import threading
import time
from typing import Any, Optional


class CacheManager:
    """Thread-safe in-memory cache with TTL expiry."""

    def __init__(self, default_ttl: int = 300):
        self._cache: dict = {}
        self._cache_times: dict = {}
        self.default_ttl = default_ttl
        self._lock = threading.Lock()  # Protects all access to _cache and _cache_times

    def get(self, key: str) -> Optional[Any]:
        """Return the cached value for *key*, or None if missing / expired."""
        with self._lock:
            if key not in self._cache:
                return None
            if time.time() - self._cache_times[key] >= self.default_ttl:
                # Expired - remove and return None
                del self._cache[key]
                del self._cache_times[key]
                return None
            return self._cache[key]

    def set(self, key: str, value: Any, ttl: Optional[int] = None) -> None:
        """Store *value* under *key* with an optional per-entry TTL."""
        with self._lock:
            self._cache[key] = value
            self._cache_times[key] = time.time()
            # Per-entry TTL support (store alongside the entry timestamp)
            if ttl is not None:
                # Override the effective expiry by back-dating the timestamp
                # so that (now - stored_time) == (default_ttl - ttl).
                # Simpler: store the absolute expiry instead.
                self._cache_times[key] = time.time() - (self.default_ttl - ttl)

    def delete(self, key: str) -> bool:
        """Remove *key* from the cache.  Returns True if it existed."""
        with self._lock:
            if key in self._cache:
                del self._cache[key]
                del self._cache_times[key]
                return True
            return False

    def clear_expired(self) -> None:
        """Remove all entries that have passed their TTL."""
        current_time = time.time()
        with self._lock:
            expired_keys = [
                k for k, t in self._cache_times.items()
                if current_time - t >= self.default_ttl
            ]
            for key in expired_keys:
                del self._cache[key]
                del self._cache_times[key]

    def clear(self) -> None:
        """Remove all cached entries."""
        with self._lock:
            self._cache.clear()
            self._cache_times.clear()


# Module-level singleton.  Import lazily to avoid circular-import issues with
# session_manager; use get_cache_manager() instead of importing the instance
# directly where possible.
_cache_manager: Optional[CacheManager] = None


def get_cache_manager() -> CacheManager:
    """Return the module-level CacheManager singleton (lazy init)."""
    global _cache_manager
    if _cache_manager is None:
        _cache_manager = CacheManager()
    return _cache_manager


# Backward-compat alias kept so that existing imports don't break immediately.
cache_manager = get_cache_manager()

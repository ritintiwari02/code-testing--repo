"""
Thread-safe cache manager - race conditions fixed with RLock
"""

import threading
import time
from typing import Any, Optional


class CacheManager:
    """Thread-safe cache manager with TTL expiry"""

    def __init__(self):
        self._cache: dict = {}
        self._cache_times: dict = {}
        self.default_ttl = 300  # 5 minutes
        self._lock = threading.RLock()  # Reentrant lock for all cache operations

    def get(self, key: str) -> Optional[Any]:
        """Get value from cache (thread-safe)"""
        with self._lock:
            if key not in self._cache:
                return None
            if time.time() - self._cache_times[key] >= self.default_ttl:
                del self._cache[key]
                del self._cache_times[key]
                return None
            return self._cache[key]

    def set(self, key: str, value: Any, ttl: int = None) -> None:
        """Set value in cache (thread-safe)"""
        with self._lock:
            self._cache[key] = value
            self._cache_times[key] = time.time()

    def delete(self, key: str) -> bool:
        """Delete from cache (thread-safe)"""
        with self._lock:
            if key in self._cache:
                del self._cache[key]
                del self._cache_times[key]
                return True
            return False

    def clear_expired(self):
        """Clear expired entries atomically"""
        current_time = time.time()
        with self._lock:
            expired_keys = [
                k for k, t in self._cache_times.items()
                if current_time - t >= self.default_ttl
            ]
            for key in expired_keys:
                self._cache.pop(key, None)
                self._cache_times.pop(key, None)


# Global cache instance
cache_manager = CacheManager()
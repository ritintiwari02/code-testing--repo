"""
Cache manager with circular import and race condition issues
"""

import threading
import time
from typing import Any, Optional
from app.database_manager import get_db_manager  # Circular import issue

class CacheManager:
    """Thread-unsafe cache manager with race conditions"""
    
    def __init__(self):
        self.cache = {}
        self.cache_times = {}
        self.default_ttl = 300  # 5 minutes
        # MISSING: Thread locks for concurrent access
    
    def get(self, key: str) -> Optional[Any]:
        """Get value from cache - RACE CONDITION"""
        if key in self.cache:
            # RACE CONDITION: Another thread could delete between these checks
            if time.time() - self.cache_times[key] < self.default_ttl:
                return self.cache[key]
            else:
                # RACE CONDITION: Multiple threads could try to delete simultaneously
                del self.cache[key]
                del self.cache_times[key]
        return None
    
    def set(self, key: str, value: Any, ttl: int = None) -> None:
        """Set value in cache - RACE CONDITION"""
        # RACE CONDITION: No synchronization for concurrent writes
        self.cache[key] = value
        self.cache_times[key] = time.time()
    
    def delete(self, key: str) -> bool:
        """Delete from cache - RACE CONDITION"""
        if key in self.cache:
            # RACE CONDITION: Key might be deleted by another thread
            del self.cache[key]
            del self.cache_times[key]
            return True
        return False
    
    def clear_expired(self):
        """Clear expired entries - MAJOR RACE CONDITION"""
        current_time = time.time()
        expired_keys = []
        
        # RACE CONDITION: Dictionary might change during iteration
        for key, cache_time in self.cache_times.items():
            if current_time - cache_time >= self.default_ttl:
                expired_keys.append(key)
        
        # RACE CONDITION: Keys might already be deleted
        for key in expired_keys:
            if key in self.cache:
                del self.cache[key]
                del self.cache_times[key]

# Global cache instance (creates circular import)
cache_manager = CacheManager()
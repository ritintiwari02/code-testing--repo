"""
Data processor with bounded memory usage.

Key fixes vs. the original:
- processed_data is capped at MAX_HISTORY items (deque with maxlen).
- cache is capped at MAX_CACHE_SIZE items with LRU eviction.
- Background thread is daemonized and has a stop-event so it can be shut down.
- Event handlers can be removed via remove_event_handler().
"""

import threading
import time
from collections import OrderedDict
from typing import Callable, List, Dict, Any

MAX_HISTORY = 1000   # Maximum processed items kept in memory
MAX_CACHE_SIZE = 500  # Maximum cache entries


class BoundedLRUCache:
    """Simple thread-safe LRU cache with a maximum size."""

    def __init__(self, maxsize: int = MAX_CACHE_SIZE):
        self._cache: OrderedDict = OrderedDict()
        self._maxsize = maxsize
        self._lock = threading.Lock()

    def get(self, key: str) -> Any:
        with self._lock:
            if key not in self._cache:
                return None
            self._cache.move_to_end(key)
            return self._cache[key]

    def set(self, key: str, value: Any) -> None:
        with self._lock:
            if key in self._cache:
                self._cache.move_to_end(key)
            self._cache[key] = value
            if len(self._cache) > self._maxsize:
                self._cache.popitem(last=False)  # Evict oldest

    def __len__(self) -> int:
        with self._lock:
            return len(self._cache)


class DataProcessor:
    """Data processor with bounded memory and clean shutdown support."""

    def __init__(self):
        # Use a deque with a maximum length so memory is bounded.
        from collections import deque
        self._processed_data: deque = deque(maxlen=MAX_HISTORY)
        self._cache = BoundedLRUCache(MAX_CACHE_SIZE)
        self._event_handlers: List[Callable] = []
        self._handlers_lock = threading.Lock()
        self._background_threads: List[threading.Thread] = []
        self._stop_event = threading.Event()

    def process_batch(self, data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Process a batch of items and return the results."""
        results = []
        for item in data:
            processed_item = self._process_item(item)
            self._processed_data.append(processed_item)  # Bounded by maxlen
            cache_key = str(hash(str(item)))
            self._cache.set(cache_key, processed_item)   # Bounded LRU cache
            results.append(processed_item)
        return results

    def _process_item(self, item: Dict[str, Any]) -> Dict[str, Any]:
        """Process a single item."""
        processed = item.copy()
        processed['processed_at'] = time.time()
        processed['processing_id'] = id(self)
        return processed

    def start_background_processing(self) -> None:
        """Start a background worker thread that can be stopped cleanly."""
        if self._stop_event.is_set():
            self._stop_event.clear()

        def background_worker() -> None:
            while not self._stop_event.wait(timeout=1.0):
                # Placeholder for real periodic work.
                pass

        thread = threading.Thread(target=background_worker, daemon=True)
        thread.start()
        self._background_threads.append(thread)

    def stop_background_processing(self) -> None:
        """Signal all background threads to stop and wait for them."""
        self._stop_event.set()
        for thread in self._background_threads:
            thread.join(timeout=5)
        self._background_threads.clear()

    def add_event_handler(self, handler: Callable) -> None:
        """Register an event handler."""
        with self._handlers_lock:
            self._event_handlers.append(handler)

    def remove_event_handler(self, handler: Callable) -> bool:
        """Unregister a previously added event handler.  Returns True if found."""
        with self._handlers_lock:
            try:
                self._event_handlers.remove(handler)
                return True
            except ValueError:
                return False

    def get_statistics(self) -> Dict[str, int]:
        """Return current memory-usage statistics."""
        with self._handlers_lock:
            handler_count = len(self._event_handlers)
        return {
            'processed_items': len(self._processed_data),
            'cache_size': len(self._cache),
            'event_handlers': handler_count,
            'background_threads': len(self._background_threads),
        }


# Module-level processor instance.
global_processor = DataProcessor()


def process_data_globally(data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Process *data* using the module-level DataProcessor."""
    return global_processor.process_batch(data)

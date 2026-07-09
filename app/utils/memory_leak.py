"""
Data processor - memory leaks fixed with bounded collections and daemon threads
"""

import threading
import time
from collections import deque
from typing import List, Dict, Any

_MAX_CACHE_SIZE = 1000
_MAX_PROCESSED_SIZE = 500


class DataProcessor:
    """Data processor with bounded memory usage"""

    def __init__(self):
        # Use bounded deques to prevent unbounded growth
        self.processed_data: deque = deque(maxlen=_MAX_PROCESSED_SIZE)
        self._cache: dict = {}
        self._event_handlers: list = []
        self._background_threads: list = []
        self._stop_event = threading.Event()

    def process_batch(self, data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Process data batch with bounded cache"""
        results = []

        for item in data:
            processed_item = self._process_item(item)
            self.processed_data.append(processed_item)  # deque auto-evicts oldest
            results.append(processed_item)

            # Evict oldest cache entries when limit is reached
            cache_key = str(hash(str(item)))
            if len(self._cache) >= _MAX_CACHE_SIZE:
                oldest_key = next(iter(self._cache))
                del self._cache[oldest_key]
            self._cache[cache_key] = processed_item

        return results

    def _process_item(self, item: Dict[str, Any]) -> Dict[str, Any]:
        """Process individual item"""
        processed = item.copy()
        processed['processed_at'] = time.time()
        return processed

    def start_background_processing(self):
        """Start a daemon background thread that stops when requested"""
        def background_worker():
            while not self._stop_event.is_set():
                time.sleep(1)
                # Append to bounded deque - auto-evicts oldest entries
                self.processed_data.append({'background_work': time.time()})

        thread = threading.Thread(target=background_worker, daemon=True)  # daemon=True
        thread.start()
        self._background_threads.append(thread)

    def stop_background_processing(self):
        """Signal background threads to stop"""
        self._stop_event.set()

    def add_event_handler(self, handler):
        """Add event handler"""
        self._event_handlers.append(handler)

    def remove_event_handler(self, handler):
        """Remove event handler to prevent leaks"""
        try:
            self._event_handlers.remove(handler)
        except ValueError:
            pass

    def get_statistics(self) -> Dict[str, int]:
        """Get processing statistics"""
        return {
            'processed_items': len(self.processed_data),
            'cache_size': len(self._cache),
            'event_handlers': len(self._event_handlers),
            'background_threads': len(self._background_threads),
        }


# Global processor instance
global_processor = DataProcessor()


def process_data_globally(data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Global function that uses the bounded processor"""
    return global_processor.process_batch(data)
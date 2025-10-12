"""
Utility with memory leak issues
"""

import threading
import time
from typing import List, Dict, Any

class DataProcessor:
    """Data processor with memory leaks"""
    
    def __init__(self):
        self.processed_data = []  # MEMORY LEAK: Never cleared
        self.cache = {}  # MEMORY LEAK: Grows indefinitely
        self.event_handlers = []  # MEMORY LEAK: Handlers never removed
        self.background_threads = []  # MEMORY LEAK: Threads never cleaned up
    
    def process_batch(self, data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Process data batch - MEMORY LEAK"""
        results = []
        
        for item in data:
            # MEMORY LEAK: Storing all processed items forever
            processed_item = self._process_item(item)
            self.processed_data.append(processed_item)
            results.append(processed_item)
            
            # MEMORY LEAK: Cache grows without bounds
            cache_key = str(hash(str(item)))
            self.cache[cache_key] = processed_item
        
        return results
    
    def _process_item(self, item: Dict[str, Any]) -> Dict[str, Any]:
        """Process individual item"""
        # Simulate processing
        processed = item.copy()
        processed['processed_at'] = time.time()
        processed['processing_id'] = id(self)
        return processed
    
    def start_background_processing(self):
        """Start background thread - MEMORY LEAK"""
        def background_worker():
            while True:
                # MEMORY LEAK: Thread runs forever, never cleaned up
                time.sleep(1)
                # Simulate work that accumulates data
                self.processed_data.append({'background_work': time.time()})
        
        thread = threading.Thread(target=background_worker, daemon=False)
        thread.start()
        # MEMORY LEAK: Thread reference stored but never cleaned
        self.background_threads.append(thread)
    
    def add_event_handler(self, handler):
        """Add event handler - MEMORY LEAK"""
        # MEMORY LEAK: Handlers accumulate but are never removed
        self.event_handlers.append(handler)
    
    def get_statistics(self) -> Dict[str, int]:
        """Get processing statistics"""
        return {
            'processed_items': len(self.processed_data),
            'cache_size': len(self.cache),
            'event_handlers': len(self.event_handlers),
            'background_threads': len(self.background_threads)
        }

# Global processor instance - MEMORY LEAK
global_processor = DataProcessor()

def process_data_globally(data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Global function that uses leaky processor"""
    return global_processor.process_batch(data)
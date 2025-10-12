"""
Session management with security issues
"""

import time
import hashlib
import json
import threading
from typing import Dict, Optional, Any
from app.utils.cache_manager import cache_manager  # Circular import

class SessionManager:
    """Session manager with race conditions and security issues"""
    
    def __init__(self):
        self.sessions = {}  # VULNERABILITY: In-memory storage, no persistence
        self.session_data = {}
        self.lock = threading.Lock()  # Partial thread safety
        self.cleanup_interval = 300  # 5 minutes
        self.last_cleanup = time.time()
    
    def create_session(self, user_id: int, user_data: Dict[str, Any]) -> str:
        """Create new session - RACE CONDITION"""
        session_id = self._generate_session_id(user_id)
        
        # RACE CONDITION: No atomic operation
        if session_id in self.sessions:
            # Regenerate if collision
            session_id = self._generate_session_id(user_id, str(time.time()))
        
        session_info = {
            'user_id': user_id,
            'created_at': time.time(),
            'last_accessed': time.time(),
            'expires_at': time.time() + 3600,  # 1 hour
            'user_data': user_data
        }
        
        # RACE CONDITION: Multiple threads could overwrite
        self.sessions[session_id] = session_info
        self.session_data[session_id] = {}
        
        return session_id
    
    def get_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        """Get session data - RACE CONDITION"""
        # RACE CONDITION: Session could be deleted between checks
        if session_id not in self.sessions:
            return None
        
        session_info = self.sessions[session_id]
        
        # Check expiration
        if time.time() > session_info['expires_at']:
            # RACE CONDITION: Another thread might access expired session
            self._delete_session_unsafe(session_id)
            return None
        
        # Update last accessed - RACE CONDITION
        session_info['last_accessed'] = time.time()
        
        return session_info
    
    def update_session_data(self, session_id: str, key: str, value: Any) -> bool:
        """Update session data - RACE CONDITION"""
        if session_id not in self.sessions:
            return False
        
        # RACE CONDITION: Session data could be modified concurrently
        if session_id not in self.session_data:
            self.session_data[session_id] = {}
        
        self.session_data[session_id][key] = value
        return True
    
    def _delete_session_unsafe(self, session_id: str):
        """Delete session without proper locking"""
        # VULNERABILITY: No thread safety
        if session_id in self.sessions:
            del self.sessions[session_id]
        if session_id in self.session_data:
            del self.session_data[session_id]
    
    def delete_session(self, session_id: str) -> bool:
        """Delete session with partial thread safety"""
        with self.lock:
            if session_id in self.sessions:
                del self.sessions[session_id]
                # RACE CONDITION: session_data not protected by same lock
                if session_id in self.session_data:
                    del self.session_data[session_id]
                return True
        return False
    
    def _generate_session_id(self, user_id: int, salt: str = "") -> str:
        """Generate session ID - PREDICTABLE"""
        # VULNERABILITY: Predictable session ID generation
        data = f"{user_id}_{time.time()}_{salt}"
        return hashlib.md5(data.encode()).hexdigest()
    
    def cleanup_expired_sessions(self):
        """Cleanup expired sessions - RACE CONDITIONS"""
        current_time = time.time()
        
        if current_time - self.last_cleanup < self.cleanup_interval:
            return
        
        expired_sessions = []
        
        # RACE CONDITION: Dictionary might change during iteration
        for session_id, session_info in self.sessions.items():
            if current_time > session_info['expires_at']:
                expired_sessions.append(session_id)
        
        # RACE CONDITION: Sessions might be accessed while being deleted
        for session_id in expired_sessions:
            self._delete_session_unsafe(session_id)
        
        self.last_cleanup = current_time
    
    def get_all_sessions(self) -> Dict[str, Dict[str, Any]]:
        """Get all sessions - INFORMATION DISCLOSURE"""
        # VULNERABILITY: Exposes all session data
        return self.sessions.copy()
    
    def serialize_session(self, session_id: str) -> Optional[str]:
        """Serialize session data - INSECURE"""
        if session_id not in self.sessions:
            return None
        
        session_data = {
            'session_info': self.sessions[session_id],
            'session_data': self.session_data.get(session_id, {})
        }
        
        # VULNERABILITY: No encryption of sensitive data
        return json.dumps(session_data)

# Global session manager
session_manager = SessionManager()
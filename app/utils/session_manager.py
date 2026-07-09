"""
Session manager - race conditions fixed, session IDs use secrets module
"""

import time
import secrets
import threading
from typing import Dict, Optional, Any
from app.utils.cache_manager import cache_manager


class SessionManager:
    """Thread-safe session manager with secure session ID generation"""

    def __init__(self):
        self._sessions: dict = {}
        self._session_data: dict = {}
        self._lock = threading.RLock()
        self.session_ttl = 3600  # 1 hour
        self.cleanup_interval = 300
        self._last_cleanup = time.time()

    def create_session(self, user_id: int, user_data: Dict[str, Any]) -> str:
        """Create a new session with a cryptographically secure ID"""
        session_id = secrets.token_hex(32)  # 256-bit secure random token

        session_info = {
            'user_id': user_id,
            'created_at': time.time(),
            'last_accessed': time.time(),
            'expires_at': time.time() + self.session_ttl,
            'user_data': user_data,
        }

        with self._lock:
            self._sessions[session_id] = session_info
            self._session_data[session_id] = {}

        return session_id

    def get_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        """Get session data (thread-safe)"""
        with self._lock:
            session_info = self._sessions.get(session_id)
            if session_info is None:
                return None

            if time.time() > session_info['expires_at']:
                self._delete_session_locked(session_id)
                return None

            session_info['last_accessed'] = time.time()
            return dict(session_info)

    def update_session_data(self, session_id: str, key: str, value: Any) -> bool:
        """Update session data (thread-safe)"""
        with self._lock:
            if session_id not in self._sessions:
                return False
            if session_id not in self._session_data:
                self._session_data[session_id] = {}
            self._session_data[session_id][key] = value
            return True

    def _delete_session_locked(self, session_id: str):
        """Delete session - must be called while holding self._lock"""
        self._sessions.pop(session_id, None)
        self._session_data.pop(session_id, None)

    def delete_session(self, session_id: str) -> bool:
        """Delete session (thread-safe)"""
        with self._lock:
            if session_id in self._sessions:
                self._delete_session_locked(session_id)
                return True
        return False

    def cleanup_expired(self):
        """Remove all expired sessions atomically"""
        now = time.time()
        with self._lock:
            expired = [sid for sid, info in self._sessions.items()
                       if now > info['expires_at']]
            for sid in expired:
                self._delete_session_locked(sid)


# Global session manager
session_manager = SessionManager()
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
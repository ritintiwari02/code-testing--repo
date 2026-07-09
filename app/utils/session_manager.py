"""
Session manager with thread-safe operations and secure session ID generation.
"""

import secrets
import time
import threading
from typing import Dict, Optional, Any

from app.utils.cache_manager import get_cache_manager


class SessionManager:
    """Thread-safe session manager using cryptographically secure session IDs."""

    SESSION_TTL = 3600  # 1 hour in seconds

    def __init__(self):
        self._sessions: Dict[str, dict] = {}
        self._session_data: Dict[str, dict] = {}
        self._lock = threading.Lock()  # Single lock protects both dicts

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def create_session(self, user_id: int, user_data: Dict[str, Any]) -> str:
        """Create a new session and return the session ID."""
        session_id = self._generate_session_id()
        session_info = {
            'user_id': user_id,
            'created_at': time.time(),
            'last_accessed': time.time(),
            'expires_at': time.time() + self.SESSION_TTL,
            'user_data': user_data,
        }
        with self._lock:
            self._sessions[session_id] = session_info
            self._session_data[session_id] = {}
        return session_id

    def get_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        """Return session info for *session_id*, or None if missing/expired."""
        with self._lock:
            session_info = self._sessions.get(session_id)
            if session_info is None:
                return None
            if time.time() > session_info['expires_at']:
                self._delete_session_locked(session_id)
                return None
            session_info['last_accessed'] = time.time()
            return dict(session_info)  # Return a copy to prevent external mutation

    def update_session_data(self, session_id: str, key: str, value: Any) -> bool:
        """Update a key inside the session's data dict."""
        with self._lock:
            if session_id not in self._sessions:
                return False
            self._session_data.setdefault(session_id, {})[key] = value
            return True

    def delete_session(self, session_id: str) -> bool:
        """Delete a session.  Returns True if it existed."""
        with self._lock:
            if session_id in self._sessions:
                self._delete_session_locked(session_id)
                return True
            return False

    def cleanup_expired(self) -> int:
        """Remove all expired sessions.  Returns the number removed."""
        now = time.time()
        with self._lock:
            expired = [
                sid for sid, info in self._sessions.items()
                if now > info['expires_at']
            ]
            for sid in expired:
                self._delete_session_locked(sid)
        return len(expired)

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _delete_session_locked(self, session_id: str) -> None:
        """Delete a session.  Caller MUST hold self._lock."""
        self._sessions.pop(session_id, None)
        self._session_data.pop(session_id, None)

    @staticmethod
    def _generate_session_id() -> str:
        """Return a 256-bit cryptographically secure random session ID."""
        return secrets.token_hex(32)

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
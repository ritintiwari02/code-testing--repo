"""
DEPRECATED: Old authentication system - SHOULD BE DELETED
This file contains multiple security vulnerabilities and is no longer used
"""

import pickle
import base64
import os
from typing import Optional

# SECURITY RISK: Hardcoded credentials
ADMIN_PASSWORD = "admin123"
SECRET_KEY = "supersecretkey123"

class OldAuthenticator:
    """
    DEPRECATED: Insecure authentication system
    DO NOT USE - Contains multiple security vulnerabilities
    """
    
    def __init__(self):
        self.users_file = "users.pkl"
        self.sessions_file = "sessions.pkl"
    
    def authenticate(self, username: str, password: str) -> bool:
        """INSECURE: Plain text password comparison"""
        if username == "admin" and password == ADMIN_PASSWORD:
            return True
        
        # Load users from pickle file (SECURITY RISK)
        try:
            with open(self.users_file, 'rb') as f:
                users = pickle.load(f)  # VULNERABILITY: Pickle deserialization
            
            return users.get(username) == password  # Plain text passwords
        except:
            return False
    
    def create_session(self, username: str) -> str:
        """INSECURE: Predictable session tokens"""
        # VULNERABILITY: Weak session token generation
        session_token = base64.b64encode(f"{username}:{SECRET_KEY}".encode()).decode()
        
        # Store in pickle file (SECURITY RISK)
        try:
            sessions = {}
            if os.path.exists(self.sessions_file):
                with open(self.sessions_file, 'rb') as f:
                    sessions = pickle.load(f)
            
            sessions[session_token] = username
            
            with open(self.sessions_file, 'wb') as f:
                pickle.dump(sessions, f)
        except:
            pass
        
        return session_token
    
    def validate_session(self, token: str) -> Optional[str]:
        """INSECURE: Session validation"""
        try:
            with open(self.sessions_file, 'rb') as f:
                sessions = pickle.load(f)  # VULNERABILITY: Pickle deserialization
            
            return sessions.get(token)
        except:
            return None
    
    def add_user(self, username: str, password: str):
        """INSECURE: Store plain text passwords"""
        try:
            users = {}
            if os.path.exists(self.users_file):
                with open(self.users_file, 'rb') as f:
                    users = pickle.load(f)
            
            users[username] = password  # Plain text password storage
            
            with open(self.users_file, 'wb') as f:
                pickle.dump(users, f)
        except:
            pass

# Global instance (BAD PRACTICE)
old_auth = OldAuthenticator()

def legacy_login(username: str, password: str) -> Optional[str]:
    """DEPRECATED: Use new authentication system instead"""
    if old_auth.authenticate(username, password):
        return old_auth.create_session(username)
    return None
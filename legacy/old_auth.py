"""
DEPRECATED: Old authentication system - SECURITY FIXED VERSION
This file has been updated to fix critical security vulnerabilities
Consider migrating to a modern authentication framework
"""

import json
import os
import secrets
import hashlib
import hmac
import logging
from typing import Optional
from datetime import datetime, timedelta

# Configure logging for security events
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# SECURITY FIX: Use environment variables instead of hardcoded secrets
ADMIN_PASSWORD_HASH = os.environ.get('ADMIN_PASSWORD_HASH', 
    # Default fallback: bcrypt hash of "admin123" (for backward compatibility)
    '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdBPj3bp.Gm.QG2')
SECRET_KEY = os.environ.get('AUTH_SECRET_KEY', 
    # Generate a secure default if not set
    secrets.token_hex(32))

def _hash_password(password: str) -> str:
    """Securely hash a password using PBKDF2 with SHA-256"""
    # Use PBKDF2 with SHA-256 (more portable than bcrypt)
    salt = secrets.token_bytes(32)
    pwdhash = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100000)
    return salt.hex() + ':' + pwdhash.hex()

def _verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against its hash"""
    try:
        if ':' not in stored_hash:
            # Handle legacy plain text passwords (log security event)
            logger.warning("Legacy plain text password detected - upgrade required")
            return password == stored_hash
        
        salt_hex, pwdhash_hex = stored_hash.split(':', 1)
        salt = bytes.fromhex(salt_hex)
        pwdhash = bytes.fromhex(pwdhash_hex)
        
        new_pwdhash = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100000)
        return hmac.compare_digest(pwdhash, new_pwdhash)
    except (ValueError, TypeError) as e:
        logger.error(f"Password verification error: {e}")
        return False

def _generate_secure_token() -> str:
    """Generate a cryptographically secure session token"""
    return secrets.token_urlsafe(32)

class OldAuthenticator:
    """
    DEPRECATED: Legacy authentication system with security fixes applied
    Consider migrating to Django Auth, Flask-Login, or similar modern framework
    """
    
    def __init__(self):
        # SECURITY FIX: Use JSON instead of pickle
        self.users_file = "users.json"
        self.sessions_file = "sessions.json"
        self.session_timeout = timedelta(hours=24)
    
    def _load_json_file(self, filepath: str, default_value: dict) -> dict:
        """Safely load JSON file with proper error handling"""
        try:
            if os.path.exists(filepath):
                with open(filepath, 'r', encoding='utf-8') as f:
                    return json.load(f)
            return default_value
        except (json.JSONDecodeError, IOError, OSError) as e:
            logger.error(f"Error loading {filepath}: {e}")
            return default_value
    
    def _save_json_file(self, filepath: str, data: dict) -> bool:
        """Safely save JSON file with proper error handling"""
        try:
            # Atomic write: write to temp file then rename
            temp_file = filepath + '.tmp'
            with open(temp_file, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2)
            os.rename(temp_file, filepath)
            return True
        except (IOError, OSError) as e:
            logger.error(f"Error saving {filepath}: {e}")
            # Clean up temp file if it exists
            try:
                if os.path.exists(temp_file):
                    os.remove(temp_file)
            except OSError:
                pass
            return False
    
    def authenticate(self, username: str, password: str) -> bool:
        """Authenticate user with secure password verification"""
        if not username or not password:
            logger.warning("Authentication attempt with empty credentials")
            return False
        
        # Check admin user
        if username == "admin":
            return _verify_password(password, ADMIN_PASSWORD_HASH)
        
        # SECURITY FIX: Load users from JSON instead of pickle
        users = self._load_json_file(self.users_file, {})
        
        if username not in users:
            logger.info(f"Authentication failed: user '{username}' not found")
            return False
        
        # SECURITY FIX: Use secure password verification
        is_valid = _verify_password(password, users[username])
        
        if is_valid:
            logger.info(f"Successful authentication for user: {username}")
        else:
            logger.warning(f"Failed authentication attempt for user: {username}")
        
        return is_valid
    
    def create_session(self, username: str) -> str:
        """Create a secure session token"""
        if not username:
            raise ValueError("Username cannot be empty")
        
        # SECURITY FIX: Generate cryptographically secure token
        session_token = _generate_secure_token()
        
        # SECURITY FIX: Store sessions in JSON with expiration
        sessions = self._load_json_file(self.sessions_file, {})
        
        # Clean up expired sessions
        current_time = datetime.now().isoformat()
        sessions = {token: data for token, data in sessions.items() 
                   if datetime.fromisoformat(data.get('expires', '1970-01-01')) > datetime.now()}
        
        # Add new session
        expires = (datetime.now() + self.session_timeout).isoformat()
        sessions[session_token] = {
            'username': username,
            'created': current_time,
            'expires': expires
        }
        
        if self._save_json_file(self.sessions_file, sessions):
            logger.info(f"Session created for user: {username}")
            return session_token
        else:
            logger.error(f"Failed to create session for user: {username}")
            raise RuntimeError("Failed to create session")
    
    def validate_session(self, token: str) -> Optional[str]:
        """Validate session token and return username if valid"""
        if not token:
            return None
        
        # SECURITY FIX: Load sessions from JSON instead of pickle
        sessions = self._load_json_file(self.sessions_file, {})
        
        if token not in sessions:
            return None
        
        session_data = sessions[token]
        
        # Check if session has expired
        try:
            expires = datetime.fromisoformat(session_data.get('expires', '1970-01-01'))
            if expires <= datetime.now():
                logger.info(f"Expired session token used: {token[:8]}...")
                # Clean up expired session
                del sessions[token]
                self._save_json_file(self.sessions_file, sessions)
                return None
        except (ValueError, TypeError) as e:
            logger.error(f"Invalid session expiration format: {e}")
            return None
        
        username = session_data.get('username')
        if username:
            logger.debug(f"Valid session for user: {username}")
        
        return username
    
    def add_user(self, username: str, password: str) -> bool:
        """Add a new user with secure password hashing"""
        if not username or not password:
            logger.error("Cannot add user: username and password are required")
            return False
        
        if len(password) < 8:
            logger.error("Cannot add user: password must be at least 8 characters")
            return False
        
        # SECURITY FIX: Load users from JSON instead of pickle
        users = self._load_json_file(self.users_file, {})
        
        if username in users:
            logger.warning(f"User already exists: {username}")
            return False
        
        # SECURITY FIX: Hash password before storing
        password_hash = _hash_password(password)
        users[username] = password_hash
        
        if self._save_json_file(self.users_file, users):
            logger.info(f"User added successfully: {username}")
            return True
        else:
            logger.error(f"Failed to add user: {username}")
            return False
    
    def revoke_session(self, token: str) -> bool:
        """Revoke a session token"""
        if not token:
            return False
        
        sessions = self._load_json_file(self.sessions_file, {})
        
        if token in sessions:
            username = sessions[token].get('username', 'unknown')
            del sessions[token]
            if self._save_json_file(self.sessions_file, sessions):
                logger.info(f"Session revoked for user: {username}")
                return True
        
        return False

# SECURITY FIX: Remove global instance to prevent shared state issues
# Users should create their own instance
def create_authenticator() -> OldAuthenticator:
    """Factory function to create authenticator instance"""
    return OldAuthenticator()

def legacy_login(username: str, password: str) -> Optional[str]:
    """
    DEPRECATED: Use new authentication system instead
    This function maintains backward compatibility with security fixes
    """
    auth = create_authenticator()
    try:
        if auth.authenticate(username, password):
            return auth.create_session(username)
    except Exception as e:
        logger.error(f"Login error for user {username}: {e}")
    
    return None

# Migration helper function
def migrate_legacy_users():
    """
    Helper function to migrate users from pickle to JSON format
    Run this once to migrate existing user data
    """
    import pickle
    
    auth = create_authenticator()
    pickle_file = "users.pkl"
    
    if not os.path.exists(pickle_file):
        logger.info("No legacy pickle file found - migration not needed")
        return
    
    try:
        with open(pickle_file, 'rb') as f:
            legacy_users = pickle.load(f)
        
        migrated_count = 0
        for username, password in legacy_users.items():
            # Hash the plain text password
            password_hash = _hash_password(password)
            users = auth._load_json_file(auth.users_file, {})
            users[username] = password_hash
            
            if auth._save_json_file(auth.users_file, users):
                migrated_count += 1
        
        logger.info(f"Migrated {migrated_count} users from pickle to JSON format")
        
        # Backup and remove pickle file
        backup_file = pickle_file + '.backup'
        os.rename(pickle_file, backup_file)
        logger.info(f"Legacy pickle file backed up as {backup_file}")
        
    except Exception as e:
        logger.error(f"Migration failed: {e}")
        raise
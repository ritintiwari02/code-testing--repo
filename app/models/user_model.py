"""
User model with validation and business logic
"""

from dataclasses import dataclass, field
from typing import Optional, Dict, Any
import re
import argon2
from datetime import datetime, timedelta
import time
from threading import Lock

# Rate limiting storage (in production, use Redis or database)
_failed_attempts = {}
_attempt_lock = Lock()

@dataclass
class UserModel:
    id: Optional[int] = None
    username: str = ""
    email: str = ""
    password_hash: str = ""
    role: str = "user"
    created_at: Optional[datetime] = None
    is_active: bool = True
    profile_data: Dict[str, Any] = field(default_factory=dict)  # Fixed mutable default
    failed_login_attempts: int = 0
    locked_until: Optional[datetime] = None
    
    # Class-level constants
    ALLOWED_ROLES = {"user", "admin", "moderator", "guest"}
    MAX_FAILED_ATTEMPTS = 5
    LOCKOUT_DURATION_MINUTES = 15
    
    def __post_init__(self):
        # Initialize Argon2 hasher with secure parameters
        self._hasher = argon2.PasswordHasher(
            time_cost=3,      # Number of iterations
            memory_cost=65536,  # Memory usage in KiB (64MB)
            parallelism=1,    # Number of parallel threads
            hash_len=32,      # Length of hash in bytes
            salt_len=16       # Length of salt in bytes
        )
    
    def validate_email(self) -> bool:
        """Validate email format with enhanced pattern"""
        if not self.email or len(self.email) > 254:  # RFC 5321 limit
            return False
        pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        return re.match(pattern, self.email) is not None
    
    def validate_username(self) -> bool:
        """Validate username format with enhanced rules"""
        if not self.username:
            return False
        # Username: 3-30 chars, alphanumeric + underscore, no consecutive underscores
        if not (3 <= len(self.username) <= 30):
            return False
        if not re.match(r'^[a-zA-Z0-9_]+$', self.username):
            return False
        if '__' in self.username or self.username.startswith('_') or self.username.endswith('_'):
            return False
        return True
    
    def validate_password_strength(self, password: str) -> tuple[bool, str]:
        """Validate password strength according to security best practices"""
        if len(password) < 8:
            return False, "Password must be at least 8 characters long"
        
        if len(password) > 128:  # Prevent DoS attacks
            return False, "Password must not exceed 128 characters"
        
        # Check for required character types
        has_upper = any(c.isupper() for c in password)
        has_lower = any(c.islower() for c in password)
        has_digit = any(c.isdigit() for c in password)
        has_special = any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password)
        
        missing_types = []
        if not has_upper:
            missing_types.append("uppercase letter")
        if not has_lower:
            missing_types.append("lowercase letter")
        if not has_digit:
            missing_types.append("digit")
        if not has_special:
            missing_types.append("special character")
        
        if len(missing_types) > 1:  # Allow missing one type for flexibility
            return False, f"Password must contain at least 3 of: uppercase, lowercase, digit, special character"
        
        # Check for common weak patterns
        if password.lower() in ['password', '12345678', 'qwerty123', 'admin123']:
            return False, "Password is too common"
        
        return True, "Password strength is adequate"
    
    def validate_role(self) -> bool:
        """Validate role against allowed roles"""
        return self.role in self.ALLOWED_ROLES
    
    def validate_profile_data(self) -> tuple[bool, str]:
        """Validate profile data structure and content"""
        if not isinstance(self.profile_data, dict):
            return False, "Profile data must be a dictionary"
        
        # Check for reasonable size limits
        if len(str(self.profile_data)) > 10000:  # 10KB limit
            return False, "Profile data exceeds size limit"
        
        # Validate specific fields if they exist
        allowed_keys = {'first_name', 'last_name', 'phone', 'address', 'bio', 'preferences'}
        for key in self.profile_data.keys():
            if key not in allowed_keys:
                return False, f"Invalid profile field: {key}"
            
            # Validate string fields
            if key in {'first_name', 'last_name', 'bio'} and isinstance(self.profile_data[key], str):
                if len(self.profile_data[key]) > 255:
                    return False, f"{key} exceeds maximum length"
        
        return True, "Profile data is valid"
    
    def hash_password(self, password: str):
        """Hash password using Argon2 with secure parameters"""
        # Validate password strength first
        is_valid, message = self.validate_password_strength(password)
        if not is_valid:
            raise ValueError(f"Password validation failed: {message}")
        
        # Hash with Argon2
        self.password_hash = self._hasher.hash(password)
    
    def _is_account_locked(self) -> bool:
        """Check if account is currently locked"""
        if self.locked_until and datetime.now() < self.locked_until:
            return True
        elif self.locked_until and datetime.now() >= self.locked_until:
            # Unlock account and reset failed attempts
            self.locked_until = None
            self.failed_login_attempts = 0
        return False
    
    def _increment_failed_attempts(self):
        """Increment failed login attempts and lock account if necessary"""
        self.failed_login_attempts += 1
        if self.failed_login_attempts >= self.MAX_FAILED_ATTEMPTS:
            self.locked_until = datetime.now() + timedelta(minutes=self.LOCKOUT_DURATION_MINUTES)
    
    def _rate_limit_check(self, identifier: str) -> bool:
        """Check rate limiting for password verification attempts"""
        with _attempt_lock:
            current_time = time.time()
            
            # Clean old entries (older than 1 minute)
            _failed_attempts[identifier] = [
                timestamp for timestamp in _failed_attempts.get(identifier, [])
                if current_time - timestamp < 60
            ]
            
            # Check if too many attempts in the last minute
            recent_attempts = len(_failed_attempts.get(identifier, []))
            if recent_attempts >= 10:  # Max 10 attempts per minute
                return False
            
            return True
    
    def _record_failed_attempt(self, identifier: str):
        """Record a failed password verification attempt"""
        with _attempt_lock:
            current_time = time.time()
            if identifier not in _failed_attempts:
                _failed_attempts[identifier] = []
            _failed_attempts[identifier].append(current_time)
    
    def verify_password(self, password: str) -> bool:
        """Verify password against stored hash with rate limiting and account lockout"""
        # Create identifier for rate limiting (in production, use user ID + IP)
        identifier = f"user_{self.id or self.username}"
        
        # Check rate limiting
        if not self._rate_limit_check(identifier):
            self._record_failed_attempt(identifier)
            return False
        
        # Check if account is locked
        if self._is_account_locked():
            return False
        
        try:
            # Verify password using Argon2
            self._hasher.verify(self.password_hash, password)
            # Reset failed attempts on successful verification
            self.failed_login_attempts = 0
            self.locked_until = None
            return True
        except argon2.exceptions.VerifyMismatchError:
            # Record failed attempt
            self._record_failed_attempt(identifier)
            self._increment_failed_attempts()
            return False
        except Exception:
            # Handle other potential errors (invalid hash format, etc.)
            self._record_failed_attempt(identifier)
            return False
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for API responses (excluding sensitive data)"""
        return {
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'role': self.role,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'is_active': self.is_active,
            'profile_data': self.profile_data,
            'is_locked': self._is_account_locked()
        }
    
    def validate(self) -> tuple[bool, str]:
        """Comprehensive validation of all user data"""
        # Email validation
        if not self.validate_email():
            return False, "Invalid email format or length"
        
        # Username validation
        if not self.validate_username():
            return False, "Username must be 3-30 characters, alphanumeric with underscores, no consecutive underscores"
        
        # Role validation
        if not self.validate_role():
            return False, f"Invalid role. Must be one of: {', '.join(self.ALLOWED_ROLES)}"
        
        # Profile data validation
        is_valid_profile, profile_message = self.validate_profile_data()
        if not is_valid_profile:
            return False, f"Profile validation failed: {profile_message}"
        
        # Password hash validation (ensure it exists and looks like Argon2)
        if self.password_hash and not self.password_hash.startswith('$argon2'):
            return False, "Password hash format is invalid or uses insecure algorithm"
        
        return True, "All validations passed"
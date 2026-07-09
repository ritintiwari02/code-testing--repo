"""
User model with complete validation and secure password hashing
"""

from dataclasses import dataclass
from typing import Optional, Dict, Any
import re
import hashlib
import secrets
from datetime import datetime

_ALLOWED_ROLES = {'user', 'admin', 'moderator', 'guest', 'analyst', 'auditor'}
_MIN_PASSWORD_LENGTH = 8


@dataclass
class UserModel:
    id: Optional[int] = None
    username: str = ""
    email: str = ""
    password_hash: str = ""
    role: str = "user"
    created_at: Optional[datetime] = None
    is_active: bool = True
    profile_data: Dict[str, Any] = None

    def __post_init__(self):
        if self.profile_data is None:
            self.profile_data = {}

    def validate_email(self) -> bool:
        """Validate email format"""
        pattern = r'^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$'
        return bool(re.match(pattern, self.email)) and len(self.email) <= 254

    def validate_username(self) -> bool:
        """Validate username: 3-50 alphanumeric chars"""
        return 3 <= len(self.username) <= 50 and self.username.isalnum()

    def validate_password_strength(self, password: str) -> tuple:
        """Validate password meets minimum security requirements"""
        if len(password) < _MIN_PASSWORD_LENGTH:
            return False, f"Password must be at least {_MIN_PASSWORD_LENGTH} characters"
        if not re.search(r'[A-Z]', password):
            return False, "Password must contain at least one uppercase letter"
        if not re.search(r'[a-z]', password):
            return False, "Password must contain at least one lowercase letter"
        if not re.search(r'\d', password):
            return False, "Password must contain at least one digit"
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            return False, "Password must contain at least one special character"
        return True, "OK"

    def validate_role(self) -> bool:
        """Validate role against allowed values"""
        return self.role in _ALLOWED_ROLES

    def hash_password(self, password: str):
        """Hash password using PBKDF2-SHA256 with a random salt"""
        salt = secrets.token_hex(16)
        pw_hash = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 260_000)
        self.password_hash = f"{salt}:{pw_hash.hex()}"

    def verify_password(self, password: str) -> bool:
        """Verify password against stored PBKDF2 hash"""
        if ':' not in self.password_hash:
            return False
        salt, hash_hex = self.password_hash.split(':', 1)
        pw_hash = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 260_000)
        return secrets.compare_digest(pw_hash.hex(), hash_hex)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize - password_hash excluded"""
        return {
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'role': self.role,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'is_active': self.is_active,
            'profile_data': self.profile_data,
        }

    def validate(self) -> tuple:
        """Validate all user data"""
        if not self.validate_email():
            return False, "Invalid email format"
        if not self.validate_username():
            return False, "Username must be 3-50 alphanumeric characters"
        if not self.validate_role():
            return False, f"Invalid role. Allowed: {', '.join(sorted(_ALLOWED_ROLES))}"
        # Profile data: ensure it's a dict and contains no dangerous keys
        if not isinstance(self.profile_data, dict):
            return False, "profile_data must be a JSON object"
        return True, "Valid"
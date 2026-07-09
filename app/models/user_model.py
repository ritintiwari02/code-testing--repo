"""
User model with complete validation and secure password hashing.
"""

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, Optional, Tuple

# Allowed roles - validated on write to prevent privilege escalation.
ALLOWED_ROLES = frozenset({'user', 'moderator', 'admin'})

# Minimum password requirements.
_PASSWORD_MIN_LEN = 8
_PASSWORD_RE = re.compile(
    r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*(),.?":{}|<>]).{8,}$'
)


@dataclass
class UserModel:
    id: Optional[int] = None
    username: str = ''
    email: str = ''
    password_hash: str = ''
    role: str = 'user'
    created_at: Optional[datetime] = None
    is_active: bool = True
    profile_data: Dict[str, Any] = field(default_factory=dict)

    # ------------------------------------------------------------------
    # Validation helpers
    # ------------------------------------------------------------------

    def validate_email(self) -> bool:
        """Validate the email address format."""
        pattern = re.compile(
            r'^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$'
        )
        return bool(pattern.match(self.email)) and len(self.email) <= 254

    def validate_username(self) -> bool:
        """Validate the username: 3-64 alphanumeric characters."""
        return (
            3 <= len(self.username) <= 64
            and self.username.isalnum()
        )

    def validate_role(self) -> bool:
        """Validate that the role is in the allowed set."""
        return self.role in ALLOWED_ROLES

    # ------------------------------------------------------------------
    # Password management
    # ------------------------------------------------------------------

    def hash_password(self, password: str) -> None:
        """Hash *password* with PBKDF2-HMAC-SHA256 and a random salt."""
        salt = secrets.token_hex(16)
        digest = hashlib.pbkdf2_hmac(
            'sha256', password.encode(), salt.encode(), 200_000
        )
        self.password_hash = f"{salt}:{digest.hex()}"

    def verify_password(self, password: str) -> bool:
        """Verify *password* against the stored hash using a constant-time comparison."""
        try:
            salt, expected_hex = self.password_hash.split(':', 1)
        except ValueError:
            return False
        digest = hashlib.pbkdf2_hmac(
            'sha256', password.encode(), salt.encode(), 200_000
        )
        return hmac.compare_digest(digest.hex(), expected_hex)

    # ------------------------------------------------------------------
    # Full validation
    # ------------------------------------------------------------------

    def validate(self) -> Tuple[bool, str]:
        """Validate all user fields.  Returns (is_valid, message)."""
        if not self.validate_email():
            return False, "Invalid email format."

        if not self.validate_username():
            return False, "Username must be 3-64 alphanumeric characters."

        if not self.validate_role():
            return False, f"Role must be one of: {', '.join(sorted(ALLOWED_ROLES))}."

        if not isinstance(self.profile_data, dict):
            return False, "profile_data must be a JSON object."

        return True, "Valid."

    # ------------------------------------------------------------------
    # Serialisation
    # ------------------------------------------------------------------

    def to_dict(self) -> Dict[str, Any]:
        """Convert to a dictionary safe for API responses (no password hash)."""
        return {
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'role': self.role,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'is_active': self.is_active,
            'profile_data': self.profile_data,
        }

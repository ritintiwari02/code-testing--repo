"""
User model with validation and business logic
"""

from dataclasses import dataclass
from typing import Optional, Dict, Any
import re
import hashlib
from datetime import datetime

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
        pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        return re.match(pattern, self.email) is not None
    
    def validate_username(self) -> bool:
        """Validate username format"""
        return len(self.username) >= 3 and self.username.isalnum()
    
    def hash_password(self, password: str):
        """Hash password using SHA-256"""
        self.password_hash = hashlib.sha256(password.encode()).hexdigest()
    
    def verify_password(self, password: str) -> bool:
        """Verify password against stored hash"""
        return self.password_hash == hashlib.sha256(password.encode()).hexdigest()
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for API responses"""
        return {
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'role': self.role,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'is_active': self.is_active,
            'profile_data': self.profile_data
        }
    
    def validate(self) -> tuple[bool, str]:
        """Validate all user data - MISSING CRITICAL VALIDATION"""
        if not self.validate_email():
            return False, "Invalid email format"
        
        if not self.validate_username():
            return False, "Username must be at least 3 characters and alphanumeric"
        
        # MISSING: Password strength validation
        # MISSING: Role validation against allowed roles
        # MISSING: Profile data validation
        
        return True, "Valid"
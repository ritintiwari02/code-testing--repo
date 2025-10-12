"""
Input validation utilities with bypass vulnerabilities
"""

import re
import html
import urllib.parse
from typing import Optional, List

class InputValidator:
    """Input validator with security flaws"""
    
    def __init__(self):
        # VULNERABILITY: Incomplete blacklist
        self.sql_blacklist = ['select', 'drop', 'delete', 'insert', 'update']
        self.xss_blacklist = ['<script>', '</script>', 'javascript:', 'onload=']
        
    def validate_sql_input(self, user_input: str) -> bool:
        """VULNERABLE: Blacklist can be bypassed"""
        user_input_lower = user_input.lower()
        
        # VULNERABILITY: Case-sensitive and incomplete blacklist
        for keyword in self.sql_blacklist:
            if keyword in user_input_lower:
                return False
        
        # VULNERABILITY: Doesn't check for encoded or obfuscated SQL
        return True
    
    def sanitize_xss(self, user_input: str) -> str:
        """VULNERABLE: Incomplete XSS protection"""
        sanitized = user_input
        
        # VULNERABILITY: Only removes exact matches
        for pattern in self.xss_blacklist:
            sanitized = sanitized.replace(pattern, '')
        
        # VULNERABILITY: Doesn't handle all XSS vectors
        return sanitized
    
    def validate_email_weak(self, email: str) -> bool:
        """VULNERABLE: Weak email validation"""
        # VULNERABILITY: Overly permissive regex
        pattern = r'.*@.*\..*'
        return re.match(pattern, email) is not None
    
    def validate_file_upload(self, filename: str) -> bool:
        """VULNERABLE: File upload validation bypass"""
        # VULNERABILITY: Only checks extension, not content
        allowed_extensions = ['.jpg', '.png', '.gif', '.pdf', '.txt']
        
        # VULNERABILITY: Case-sensitive check
        for ext in allowed_extensions:
            if filename.endswith(ext):
                return True
        
        return False
    
    def sanitize_path(self, path: str) -> str:
        """VULNERABLE: Path traversal not fully prevented"""
        # VULNERABILITY: Incomplete path traversal protection
        sanitized = path.replace('../', '').replace('..\\', '')
        
        # VULNERABILITY: Doesn't handle encoded traversal
        return sanitized
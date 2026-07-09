"""
Input validation utilities - whitelist-based, parameterized query approach
"""

import re
import html
import os
from typing import Optional, List

# Allowed file extensions whitelist
_ALLOWED_EXTENSIONS = {'.jpg', '.jpeg', '.png', '.gif', '.pdf', '.txt'}


class InputValidator:
    """Secure input validator using whitelists and proper escaping"""

    def validate_sql_input(self, user_input: str) -> bool:
        """
        NOTE: Prefer parameterized queries over input validation for SQL.
        This method is a last-resort guard only.
        Rejects inputs containing common SQL metacharacters.
        """
        # Reject any input containing SQL metacharacters
        dangerous_pattern = re.compile(
            r"['\";\\]|--|\b(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|EXEC|UNION|CAST|CONVERT)\b",
            re.IGNORECASE,
        )
        return not dangerous_pattern.search(user_input)

    def sanitize_xss(self, user_input: str) -> str:
        """Escape HTML special characters to prevent XSS"""
        return html.escape(user_input, quote=True)

    def validate_email(self, email: str) -> bool:
        """Validate email using a strict RFC-compliant pattern"""
        pattern = r'^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$'
        return bool(re.match(pattern, email)) and len(email) <= 254

    def validate_file_upload(self, filename: str) -> bool:
        """Validate file upload using a case-insensitive whitelist of extensions"""
        if not filename or '.' not in filename:
            return False
        # Reject double-extension tricks (e.g., "shell.php.jpg")
        parts = filename.lower().split('.')
        if len(parts) > 2:
            return False
        ext = '.' + parts[-1]
        return ext in _ALLOWED_EXTENSIONS

    def sanitize_path(self, path: str) -> str:
        """
        Sanitize a path component.
        Prefer using os.path.realpath + prefix check instead of this method.
        """
        # Remove any path traversal sequences, including encoded forms
        sanitized = re.sub(r'\.\.[\\/]', '', path)
        sanitized = re.sub(r'%2e%2e[%2f%5c]', '', sanitized, flags=re.IGNORECASE)
        # Strip leading slashes to prevent absolute path injection
        sanitized = sanitized.lstrip('/\\')
        return sanitized
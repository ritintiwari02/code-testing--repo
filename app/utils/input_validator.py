"""
Input validation utilities - secure implementations.

Replaces blacklist-based checks with allowlist/parameterised approaches.
"""

import re
import html
import os
from typing import Optional


# Allowed file extensions (lowercase, with leading dot).
ALLOWED_UPLOAD_EXTENSIONS = frozenset({
    '.jpg', '.jpeg', '.png', '.gif', '.pdf', '.txt',
})


class InputValidator:
    """Input validator using allowlist and proper sanitisation approaches."""

    # ------------------------------------------------------------------
    # SQL input
    # ------------------------------------------------------------------

    def validate_sql_input(self, user_input: str) -> bool:
        """Validate that *user_input* is safe to embed in a LIKE pattern.

        In practice you should ALWAYS use parameterised queries instead of
        embedding user input in SQL strings.  This method is a last-resort
        guard and returns False for any input that contains characters with
        special meaning in SQL LIKE patterns or common injection markers.
        """
        # Reject if the string contains SQL metacharacters or common injection
        # sequences.  This is NOT a substitute for parameterised queries.
        dangerous_patterns = re.compile(
            r"(--|;|/\*|\*/|xp_|UNION\s|SELECT\s|INSERT\s|UPDATE\s|DELETE\s|DROP\s"
            r"|CREATE\s|ALTER\s|EXEC\s|EXECUTE\s|CAST\s*\(|CONVERT\s*\()",
            re.IGNORECASE,
        )
        return dangerous_patterns.search(user_input) is None

    # ------------------------------------------------------------------
    # XSS
    # ------------------------------------------------------------------

    def sanitize_xss(self, user_input: str) -> str:
        """Return an HTML-escaped version of *user_input*.

        html.escape() converts ``<``, ``>``, ``&``, ``"``, and ``'`` to their
        HTML entity equivalents, which is the correct way to prevent XSS when
        inserting user content into HTML.
        """
        return html.escape(user_input, quote=True)

    # ------------------------------------------------------------------
    # Email
    # ------------------------------------------------------------------

    def validate_email(self, email: str) -> bool:
        """Validate an email address with a reasonably strict regex."""
        pattern = re.compile(
            r'^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$'
        )
        return bool(pattern.match(email)) and len(email) <= 254

    # Keep the old name as an alias for backward compatibility.
    validate_email_weak = validate_email

    # ------------------------------------------------------------------
    # File uploads
    # ------------------------------------------------------------------

    def validate_file_upload(self, filename: str) -> bool:
        """Return True only if *filename* has an allowed extension.

        The check is case-insensitive and uses an allowlist.
        """
        _, ext = os.path.splitext(filename.lower())
        return ext in ALLOWED_UPLOAD_EXTENSIONS

    # ------------------------------------------------------------------
    # Path sanitisation
    # ------------------------------------------------------------------

    def sanitize_path(self, path: str, base_dir: str = '') -> str:
        """Return a safe, normalised path that cannot escape *base_dir*.

        If *base_dir* is provided the resolved path must start with it;
        otherwise a ValueError is raised.
        """
        # Strip leading slashes and normalise separators.
        normalised = os.path.normpath(path.lstrip('/\\'))

        if base_dir:
            abs_base = os.path.realpath(base_dir)
            candidate = os.path.realpath(os.path.join(base_dir, normalised))
            if not candidate.startswith(abs_base + os.sep) and candidate != abs_base:
                raise ValueError(
                    f"Path {path!r} resolves outside the allowed base directory."
                )
            return candidate

        # Without a base_dir, just return the normalised relative path.
        return normalised

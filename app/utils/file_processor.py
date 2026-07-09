"""
File processing utilities with security hardening.

Security configuration is loaded from environment variables or a dedicated
config file (see config/file_processor_config.py).
"""

import hashlib
import mimetypes
import os
import secrets
from typing import Any, Dict, Optional, Tuple
import logging

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Security configuration (allowlist-based)
# ---------------------------------------------------------------------------

ALLOWED_EXTENSIONS = frozenset(
    os.environ.get(
        'UPLOAD_ALLOWED_EXTENSIONS',
        '.jpg,.jpeg,.png,.gif,.pdf,.txt,.docx',
    ).split(',')
)

# Map of allowed extensions to their expected MIME type prefixes.
_EXTENSION_MIME_MAP: Dict[str, str] = {
    '.jpg': 'image/',
    '.jpeg': 'image/',
    '.png': 'image/',
    '.gif': 'image/',
    '.pdf': 'application/pdf',
    '.txt': 'text/',
    '.docx': 'application/vnd.openxmlformats',
}

MAX_FILE_SIZE: int = int(
    os.environ.get('UPLOAD_MAX_FILE_SIZE', str(10 * 1024 * 1024))  # 10 MB
)

UPLOAD_DIRECTORY: str = os.environ.get('UPLOAD_DIRECTORY', 'uploads')


class FileProcessor:
    """Process uploaded files with validation and security checks."""

    def __init__(self):
        self.allowed_extensions = ALLOWED_EXTENSIONS
        self.max_file_size = MAX_FILE_SIZE
        self.upload_directory = UPLOAD_DIRECTORY

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------

    def validate_file(self, filename: str, file_size: int) -> Tuple[bool, str]:
        """Validate the extension, size, and (basic) MIME type of a file."""
        try:
            _, ext = os.path.splitext(filename.lower())

            # Extension allowlist check.
            if ext not in self.allowed_extensions:
                return False, f"File type {ext!r} is not allowed."

            # Size check.
            if file_size > self.max_file_size:
                return False, (
                    f"File size {file_size} bytes exceeds the maximum of "
                    f"{self.max_file_size} bytes."
                )

            # Basic MIME-type consistency check.
            guessed_mime, _ = mimetypes.guess_type(filename)
            if guessed_mime:
                expected_prefix = _EXTENSION_MIME_MAP.get(ext, '')
                if expected_prefix and not guessed_mime.startswith(expected_prefix):
                    return False, (
                        f"MIME type {guessed_mime!r} is inconsistent with "
                        f"extension {ext!r}."
                    )

            return True, "File is valid."
        except Exception as exc:
            logger.error("File validation error: %s", exc)
            return False, "Validation failed."

    # ------------------------------------------------------------------
    # Upload processing
    # ------------------------------------------------------------------

    def process_upload(
        self, file_data: bytes, filename: str, user_id: int
    ) -> Optional[Dict[str, Any]]:
        """Validate and save an uploaded file.

        Returns a metadata dict on success, or None on failure.
        """
        try:
            is_valid, message = self.validate_file(filename, len(file_data))
            if not is_valid:
                logger.warning("Rejected upload from user %s: %s", user_id, message)
                return None

            # Build a safe filename: random prefix + sanitised original name.
            _, ext = os.path.splitext(filename.lower())
            random_prefix = secrets.token_hex(16)
            safe_filename = f"{user_id}_{random_prefix}{ext}"

            # Ensure the upload directory exists.
            abs_upload_dir = os.path.realpath(self.upload_directory)
            os.makedirs(abs_upload_dir, exist_ok=True)

            file_path = os.path.join(abs_upload_dir, safe_filename)

            with open(file_path, 'wb') as f:
                f.write(file_data)

            # Use SHA-256 (not MD5) for the content hash.
            file_hash = hashlib.sha256(file_data).hexdigest()
            mime_type, _ = mimetypes.guess_type(filename)

            return {
                'original_filename': filename,
                'safe_filename': safe_filename,
                'file_path': file_path,
                'file_size': len(file_data),
                'mime_type': mime_type or 'application/octet-stream',
                'file_hash': file_hash,
            }
        except Exception as exc:
            logger.error("File processing error: %s", exc)
            return None

    # ------------------------------------------------------------------
    # Deletion
    # ------------------------------------------------------------------

    def delete_file(self, file_path: str) -> bool:
        """Delete an uploaded file.

        The path must reside inside the configured upload directory.
        """
        try:
            abs_upload_dir = os.path.realpath(self.upload_directory)
            abs_file_path = os.path.realpath(file_path)

            # Prevent deletion of files outside the upload directory.
            if not abs_file_path.startswith(abs_upload_dir + os.sep):
                raise ValueError(
                    f"File path {file_path!r} is outside the upload directory."
                )

            if os.path.exists(abs_file_path):
                os.remove(abs_file_path)
                return True
            return False
        except Exception as exc:
            logger.error("File deletion error: %s", exc)
            return False

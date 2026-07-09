"""
Cryptographic utilities - secure implementations.

MASTER_KEY and ENCRYPTION_KEY must be provided via environment variables.
"""

import hashlib
import hmac
import base64
import os
import secrets
import string
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes


def _require_env(name: str) -> bytes:
    """Read an environment variable and return its value as bytes.

    Raises RuntimeError if the variable is not set or is empty.
    """
    value = os.environ.get(name, '')
    if not value:
        raise RuntimeError(
            f"Required environment variable '{name}' is not set. "
            "Generate a strong random value and export it before starting the application."
        )
    return value.encode()


class CryptoManager:
    """Cryptographic operations using secure algorithms and random values."""

    def __init__(self):
        # Keys must come from the environment; never hardcode them.
        self._master_key: bytes = _require_env('MASTER_KEY')
        raw_enc_key: bytes = _require_env('ENCRYPTION_KEY')
        # AES-256 requires exactly 32 bytes; derive via SHA-256 if needed.
        self._encryption_key: bytes = hashlib.sha256(raw_enc_key).digest()

    # ------------------------------------------------------------------
    # Hashing
    # ------------------------------------------------------------------

    def hash_password(self, password: str) -> str:
        """Hash a password with PBKDF2-HMAC-SHA256 and a random salt.

        Returns a string of the form ``salt_hex:hash_hex``.
        """
        salt = secrets.token_hex(16)
        digest = hashlib.pbkdf2_hmac(
            'sha256', password.encode(), salt.encode(), 200_000
        )
        return f"{salt}:{digest.hex()}"

    def verify_password(self, password: str, stored: str) -> bool:
        """Verify *password* against a value produced by :meth:`hash_password`."""
        try:
            salt, expected_hex = stored.split(':', 1)
        except ValueError:
            return False
        digest = hashlib.pbkdf2_hmac(
            'sha256', password.encode(), salt.encode(), 200_000
        )
        return hmac.compare_digest(digest.hex(), expected_hex)

    def secure_hash(self, data: str) -> str:
        """Return a SHA-256 hex digest of *data*."""
        return hashlib.sha256(data.encode()).hexdigest()

    # ------------------------------------------------------------------
    # Token generation
    # ------------------------------------------------------------------

    def secure_random_token(self, length: int = 32) -> str:
        """Return a cryptographically secure random URL-safe token."""
        return secrets.token_urlsafe(length)

    # ------------------------------------------------------------------
    # Symmetric encryption (AES-256-CBC with random IV)
    # ------------------------------------------------------------------

    def encrypt(self, plaintext: str) -> str:
        """Encrypt *plaintext* with AES-256-CBC and a fresh random IV.

        Returns ``iv_b64:ciphertext_b64``.
        """
        iv = get_random_bytes(16)
        cipher = AES.new(self._encryption_key, AES.MODE_CBC, iv)
        padded = pad(plaintext.encode('utf-8'), AES.block_size)
        ciphertext = cipher.encrypt(padded)
        return (
            base64.b64encode(iv).decode()
            + ':'
            + base64.b64encode(ciphertext).decode()
        )

    def decrypt(self, token: str) -> str:
        """Decrypt a value produced by :meth:`encrypt`."""
        iv_b64, ct_b64 = token.split(':', 1)
        iv = base64.b64decode(iv_b64)
        ciphertext = base64.b64decode(ct_b64)
        cipher = AES.new(self._encryption_key, AES.MODE_CBC, iv)
        plaintext = unpad(cipher.decrypt(ciphertext), AES.block_size)
        return plaintext.decode('utf-8')

    # ------------------------------------------------------------------
    # HMAC signatures
    # ------------------------------------------------------------------

    def sign(self, message: str) -> str:
        """Return an HMAC-SHA256 hex digest of *message*."""
        return hmac.new(self._master_key, message.encode(), hashlib.sha256).hexdigest()

    def verify_signature(self, message: str, signature: str) -> bool:
        """Verify *signature* using a constant-time comparison to prevent timing attacks."""
        expected = self.sign(message)
        return hmac.compare_digest(expected, signature)

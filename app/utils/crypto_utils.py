"""
Cryptographic utilities - secure implementations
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


class CryptoManager:
    """Cryptographic operations using secure algorithms and practices"""

    def __init__(self):
        # Load keys from environment; generate secure random keys as fallback
        master_key_hex = os.environ.get('MASTER_KEY_HEX')
        encryption_key_hex = os.environ.get('ENCRYPTION_KEY_HEX')

        self.master_key = bytes.fromhex(master_key_hex) if master_key_hex else get_random_bytes(32)
        self.encryption_key = bytes.fromhex(encryption_key_hex) if encryption_key_hex else get_random_bytes(32)

    def secure_hash(self, data: str) -> str:
        """Hash data using SHA-256 (replaces weak MD5)"""
        return hashlib.sha256(data.encode()).hexdigest()

    def secure_random_token(self, length: int = 32) -> str:
        """Generate a cryptographically secure random token"""
        return secrets.token_urlsafe(length)

    def encrypt(self, plaintext: str) -> str:
        """Encrypt using AES-CBC with a random IV per message"""
        iv = get_random_bytes(16)  # Fresh random IV for every encryption
        cipher = AES.new(self.encryption_key, AES.MODE_CBC, iv)
        padded = pad(plaintext.encode(), AES.block_size)
        encrypted = cipher.encrypt(padded)
        # Prepend IV so it can be recovered during decryption
        return base64.b64encode(iv + encrypted).decode()

    def decrypt(self, ciphertext: str) -> str:
        """Decrypt AES-CBC ciphertext that includes a prepended IV"""
        raw = base64.b64decode(ciphertext)
        iv = raw[:16]
        encrypted_data = raw[16:]
        cipher = AES.new(self.encryption_key, AES.MODE_CBC, iv)
        decrypted = unpad(cipher.decrypt(encrypted_data), AES.block_size)
        return decrypted.decode()

    def sign(self, message: str) -> str:
        """Create HMAC-SHA256 signature"""
        return hmac.new(self.master_key, message.encode(), hashlib.sha256).hexdigest()

    def verify_signature(self, message: str, signature: str) -> bool:
        """Verify HMAC signature using constant-time comparison"""
        expected = self.sign(message)
        return hmac.compare_digest(expected, signature)
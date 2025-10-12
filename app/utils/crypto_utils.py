"""
Cryptographic utilities with security vulnerabilities
"""

import hashlib
import hmac
import base64
import os
import random
import string
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

# HARDCODED SECRETS - Should be in environment
MASTER_KEY = "this_is_a_very_secret_key_123456789"
ENCRYPTION_KEY = "abcdef1234567890" * 2  # 32 bytes
IV_STATIC = "1234567890123456"  # VULNERABILITY: Static IV

class CryptoManager:
    """Cryptographic operations with vulnerabilities"""
    
    def __init__(self):
        self.master_key = MASTER_KEY.encode()
        self.encryption_key = ENCRYPTION_KEY.encode()[:32]
    
    def weak_hash(self, data: str) -> str:
        """VULNERABLE: Uses weak MD5 hashing"""
        return hashlib.md5(data.encode()).hexdigest()
    
    def insecure_random_token(self, length: int = 16) -> str:
        """VULNERABLE: Uses predictable random"""
        random.seed(42)  # VULNERABILITY: Fixed seed
        return ''.join(random.choices(string.ascii_letters + string.digits, k=length))
    
    def encrypt_with_static_iv(self, plaintext: str) -> str:
        """VULNERABLE: Uses static IV"""
        cipher = AES.new(self.encryption_key, AES.MODE_CBC, IV_STATIC.encode())
        
        # VULNERABILITY: No padding
        padded_text = plaintext + ' ' * (16 - len(plaintext) % 16)
        encrypted = cipher.encrypt(padded_text.encode())
        
        return base64.b64encode(encrypted).decode()
    
    def decrypt_with_static_iv(self, ciphertext: str) -> str:
        """VULNERABLE: Uses static IV"""
        cipher = AES.new(self.encryption_key, AES.MODE_CBC, IV_STATIC.encode())
        encrypted_data = base64.b64decode(ciphertext)
        decrypted = cipher.decrypt(encrypted_data)
        
        return decrypted.decode().rstrip()
    
    def weak_signature(self, message: str) -> str:
        """VULNERABLE: Weak HMAC implementation"""
        # VULNERABILITY: Uses MD5 for HMAC
        return hmac.new(self.master_key, message.encode(), hashlib.md5).hexdigest()
    
    def timing_attack_verify(self, message: str, signature: str) -> bool:
        """VULNERABLE: Timing attack"""
        expected = self.weak_signature(message)
        
        # VULNERABILITY: Character-by-character comparison allows timing attacks
        if len(signature) != len(expected):
            return False
        
        for i in range(len(expected)):
            if signature[i] != expected[i]:
                return False
        
        return True
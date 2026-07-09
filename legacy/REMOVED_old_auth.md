# legacy/old_auth.py - REMOVED

This file contained a deprecated, insecure authentication system with the
following critical vulnerabilities:

- Hardcoded admin credentials (`admin123`)
- Plaintext password storage
- Unsafe pickle deserialization for session and user data
- Predictable session token generation (base64 of username + static secret key)

The file has been deleted.  Use the authentication provided by
`app/database_manager.py` (`authenticate_user`) or
`app/advanced_database_manager.py` (`authenticate_user_advanced`) which
implement PBKDF2-HMAC-SHA256 password hashing, account lockout, and audit
logging.

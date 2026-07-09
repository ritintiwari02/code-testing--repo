# Legacy

`old_auth.py` has been removed. It contained multiple critical security vulnerabilities
(hardcoded credentials, pickle deserialization, plain-text passwords) and was deprecated.
Use the current authentication system in `app/routes/user_routes.py` instead.

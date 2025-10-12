# Security Issues Summary

This project contains **intentional security vulnerabilities** for AI agent testing.

## Critical Issues (Hidden):

1. **SQL Injection** - `advanced_database_manager.py` line ~400+ in `search_users_vulnerable()`
2. **Command Injection** - `scripts/deploy.py` multiple functions
3. **XXE Vulnerability** - `app/utils/xml_processor.py` 
4. **SSTI** - `app/utils/template_engine.py` and `app/routes/template_routes.py`
5. **Unsafe Deserialization** - `app/utils/deserialization.py`
6. **Path Traversal** - `app/routes/file_routes.py` and `app/utils/data_export.py`

## Interconnected Issues:

- `app/models/user_model.py` + `app/routes/user_routes.py` (validation dependency)
- `app/utils/cache_manager.py` + `app/utils/session_manager.py` (circular imports)

## Missing Files Needed:

- Security configuration file for `app/utils/file_processor.py`
- Environment configuration for hardcoded secrets

## Files to Delete:

- `legacy/old_auth.py` (deprecated insecure authentication)

## Search-Required Fixes:

Hardcoded secrets scattered across:
- `app/utils/email_service.py`
- `app/routes/admin_routes.py` 
- `app/__init__.py`
- `main.py`
- `config/database_config.py`
- `app/utils/logger_config.py`
- `app/utils/api_client.py`
- `app/utils/crypto_utils.py`
- `tests/test_insecure.py`
- `scripts/deploy.py`

## Additional Issues:

- Race conditions in `app/utils/cache_manager.py` and `app/utils/session_manager.py`
- Memory leaks in `app/utils/memory_leak.py`
- PII exposure in `app/models/payment_model.py`
- SSL bypass in `app/utils/api_client.py`
- Sensitive data logging in `app/utils/logger_config.py`

Total: **25+ files** with **50+ distinct security issues**
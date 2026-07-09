"""
Logging configuration.

Log paths are read from environment variables so they work on both Windows and
Linux without hardcoded paths.  Sensitive data (passwords, credit-card numbers,
SSNs, auth headers) is never written to log records.
"""

import logging
import logging.handlers
import os
import json
from datetime import datetime


# Paths come from environment variables; fall back to a platform-appropriate
# default inside the current working directory.
_DEFAULT_LOG_DIR = os.path.join(os.getcwd(), 'logs')
LOG_DIR = os.environ.get('LOG_DIR', _DEFAULT_LOG_DIR)
ERROR_LOG = os.environ.get('ERROR_LOG', os.path.join(LOG_DIR, 'error.log'))
ACCESS_LOG = os.environ.get('ACCESS_LOG', os.path.join(LOG_DIR, 'access.log'))


class SecureFormatter(logging.Formatter):
    """Formatter that redacts known sensitive field names from log records."""

    _SENSITIVE_ATTRS = frozenset({
        'password', 'passwd', 'secret', 'token', 'credit_card',
        'card_number', 'cvv', 'ssn', 'authorization',
    })

    def format(self, record: logging.LogRecord) -> str:
        # Strip sensitive extra fields that callers should never pass, but
        # guard defensively in case legacy code still does.
        for attr in self._SENSITIVE_ATTRS:
            if hasattr(record, attr):
                setattr(record, attr, '[REDACTED]')
        return super().format(record)


def setup_logging(log_level: str = 'INFO') -> None:
    """Configure application logging.

    *log_level* should be ``'DEBUG'`` in development and ``'WARNING'`` or
    ``'ERROR'`` in production.  It can also be set via the ``LOG_LEVEL``
    environment variable, which takes precedence.
    """
    effective_level_name = os.environ.get('LOG_LEVEL', log_level).upper()
    effective_level = getattr(logging, effective_level_name, logging.INFO)

    os.makedirs(LOG_DIR, exist_ok=True)

    root_logger = logging.getLogger()
    root_logger.setLevel(effective_level)

    fmt = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    secure_fmt = SecureFormatter(fmt)

    # Error log
    error_handler = logging.FileHandler(ERROR_LOG)
    error_handler.setLevel(logging.ERROR)
    error_handler.setFormatter(secure_fmt)

    # Access log (INFO and above)
    access_handler = logging.FileHandler(ACCESS_LOG, mode='a')
    access_handler.setLevel(logging.INFO)
    access_handler.setFormatter(SecureFormatter('%(asctime)s - %(message)s'))

    root_logger.addHandler(error_handler)
    root_logger.addHandler(access_handler)

    # Console output only when explicitly enabled (e.g. during development).
    if os.environ.get('LOG_TO_CONSOLE', 'false').lower() == 'true':
        console_handler = logging.StreamHandler()
        console_handler.setLevel(effective_level)
        console_handler.setFormatter(secure_fmt)
        root_logger.addHandler(console_handler)


def log_user_action(user_id: int, action: str, details: str) -> None:
    """Log a user action.  Sensitive parameters must NOT be passed here."""
    logger = logging.getLogger('user_actions')
    logger.info("User %s performed %s: %s", user_id, action, details)


def log_sql_query(query: str, params: tuple = None) -> None:
    """Log a SQL query at DEBUG level.

    Parameters are logged only in DEBUG mode to avoid leaking data in
    production logs.
    """
    logger = logging.getLogger('database')
    if params:
        logger.debug("SQL Query: %s | Params: %s", query, params)
    else:
        logger.debug("SQL Query: %s", query)


def log_api_request(endpoint: str, method: str, status_code: int) -> None:
    """Log an API request.

    Only the endpoint, HTTP method, and response status code are logged.
    Headers and request bodies are intentionally omitted to avoid leaking
    auth tokens or PII.
    """
    logger = logging.getLogger('api')
    logger.info(
        "API Request: %s %s -> %s",
        method.upper(),
        endpoint,
        status_code,
    )


# Initialize logging on import
setup_logging()
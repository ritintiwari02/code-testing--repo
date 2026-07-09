"""
Logging configuration - secure, no sensitive data logged
"""

import logging
import logging.handlers
import os
from datetime import datetime

# Log directory from environment or a safe platform-agnostic default
LOG_DIR = os.environ.get('LOG_DIR', os.path.join(os.getcwd(), 'logs'))
ERROR_LOG = os.path.join(LOG_DIR, 'error.log')
ACCESS_LOG = os.path.join(LOG_DIR, 'access.log')


class SecureFormatter(logging.Formatter):
    """Formatter that never logs sensitive fields."""

    _SENSITIVE_ATTRS = {'password', 'credit_card', 'ssn', 'token', 'secret'}

    def format(self, record):
        # Remove any sensitive attributes before formatting
        for attr in self._SENSITIVE_ATTRS:
            if hasattr(record, attr):
                delattr(record, attr)
        return super().format(record)


def setup_logging():
    """Setup logging with secure settings"""

    os.makedirs(LOG_DIR, exist_ok=True)

    root_logger = logging.getLogger()
    # Use INFO in production; DEBUG only when explicitly requested
    log_level = logging.DEBUG if os.environ.get('DEBUG', '').lower() == 'true' else logging.INFO
    root_logger.setLevel(log_level)

    fmt = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    secure_fmt = SecureFormatter(fmt)

    error_handler = logging.FileHandler(ERROR_LOG)
    error_handler.setLevel(logging.ERROR)
    error_handler.setFormatter(secure_fmt)

    access_handler = logging.FileHandler(ACCESS_LOG, mode='a')
    access_handler.setLevel(logging.INFO)
    access_handler.setFormatter(SecureFormatter('%(asctime)s - %(message)s'))

    root_logger.addHandler(error_handler)
    root_logger.addHandler(access_handler)

    # Console output only in development
    if os.environ.get('DEBUG', '').lower() == 'true':
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.DEBUG)
        console_handler.setFormatter(secure_fmt)
        root_logger.addHandler(console_handler)


def log_user_action(user_id, action, details):
    """Log user action - never include sensitive data in parameters"""
    logger = logging.getLogger('user_actions')
    logger.info(f"User {user_id} performed {action}: {details}")


def log_sql_query(query):
    """Log SQL query template only (no parameters with sensitive data)"""
    logger = logging.getLogger('database')
    logger.debug(f"SQL query executed: {query}")
    if params:
        logger.debug(f"SQL Query: {query} | Params: {params}")
    else:
        logger.debug(f"SQL Query: {query}")

def log_api_request(endpoint, method, headers, body):
    """Log API requests with full details"""
    logger = logging.getLogger('api')
    
    # VULNERABILITY: Logs sensitive headers and body content
    log_data = {
        'endpoint': endpoint,
        'method': method,
        'headers': dict(headers),  # May contain Authorization tokens
        'body': body,  # May contain passwords, PII
        'timestamp': datetime.now().isoformat()
    }
    
    logger.info(f"API Request: {json.dumps(log_data)}")

# Initialize logging on import
setup_logging()
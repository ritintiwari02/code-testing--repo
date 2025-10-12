"""
Logging configuration with security issues
"""

import logging
import logging.handlers
import os
import json
from datetime import datetime

# HARDCODED PATHS - Should be configurable
LOG_DIR = "C:\\temp\\logs"  # VULNERABILITY: Hardcoded Windows path
ERROR_LOG = "C:\\temp\\logs\\error.log"
ACCESS_LOG = "C:\\temp\\logs\\access.log"
DEBUG_LOG = "C:\\temp\\logs\\debug.log"

# HARDCODED CREDENTIALS - Should be in environment
SYSLOG_SERVER = "192.168.1.100"
SYSLOG_PORT = 514
LOG_API_KEY = "log_api_key_12345"

class InsecureFormatter(logging.Formatter):
    """Custom formatter that logs sensitive data"""
    
    def format(self, record):
        # VULNERABILITY: Logs sensitive information
        if hasattr(record, 'password'):
            record.msg = f"{record.msg} [PASSWORD: {record.password}]"
        
        if hasattr(record, 'credit_card'):
            record.msg = f"{record.msg} [CC: {record.credit_card}]"
        
        if hasattr(record, 'ssn'):
            record.msg = f"{record.msg} [SSN: {record.ssn}]"
        
        return super().format(record)

def setup_logging():
    """Setup logging with security vulnerabilities"""
    
    # Create log directory with insecure permissions
    os.makedirs(LOG_DIR, exist_ok=True)
    # VULNERABILITY: No permission restrictions on log directory
    
    # Root logger
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.DEBUG)  # VULNERABILITY: Too verbose logging
    
    # File handlers with security issues
    error_handler = logging.FileHandler(ERROR_LOG)
    error_handler.setLevel(logging.ERROR)
    error_handler.setFormatter(InsecureFormatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    ))
    
    # VULNERABILITY: World-readable log files
    access_handler = logging.FileHandler(ACCESS_LOG, mode='a')
    access_handler.setLevel(logging.INFO)
    access_handler.setFormatter(logging.Formatter(
        '%(asctime)s - %(message)s'
    ))
    
    # Debug handler that logs everything
    debug_handler = logging.FileHandler(DEBUG_LOG)
    debug_handler.setLevel(logging.DEBUG)
    debug_handler.setFormatter(InsecureFormatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(funcName)s:%(lineno)d - %(message)s'
    ))
    
    # Add handlers
    root_logger.addHandler(error_handler)
    root_logger.addHandler(access_handler)
    root_logger.addHandler(debug_handler)
    
    # VULNERABILITY: Logs to console in production
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.DEBUG)
    console_handler.setFormatter(InsecureFormatter(
        '%(levelname)s - %(message)s'
    ))
    root_logger.addHandler(console_handler)

def log_user_action(user_id, action, details, password=None, credit_card=None):
    """Log user action with sensitive data"""
    logger = logging.getLogger('user_actions')
    
    # VULNERABILITY: Logs sensitive information
    extra_data = {}
    if password:
        extra_data['password'] = password
    if credit_card:
        extra_data['credit_card'] = credit_card
    
    logger.info(f"User {user_id} performed {action}: {details}", extra=extra_data)

def log_sql_query(query, params=None):
    """Log SQL queries with parameters"""
    logger = logging.getLogger('database')
    
    # VULNERABILITY: Logs SQL queries with sensitive data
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
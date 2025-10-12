"""
Security validation helper for user routes
This file provides additional security validation functions to ensure
all security measures are properly implemented in user_routes.py
"""

import re
from typing import Dict, List, Optional
from flask import request, session
import logging

# Configure security logger
security_logger = logging.getLogger('security_validation')

def validate_password_strength(password: str) -> Dict[str, bool]:
    """
    Validate password strength according to security best practices
    
    Args:
        password (str): Password to validate
        
    Returns:
        Dict[str, bool]: Validation results for different criteria
    """
    validation_results = {
        'min_length': len(password) >= 8,
        'max_length': len(password) <= 128,
        'has_uppercase': bool(re.search(r'[A-Z]', password)),
        'has_lowercase': bool(re.search(r'[a-z]', password)),
        'has_digit': bool(re.search(r'\d', password)),
        'has_special': bool(re.search(r'[!@#$%^&*(),.?":{}|<>]', password)),
        'no_common_patterns': not bool(re.search(r'(123|abc|password|admin)', password.lower()))
    }
    
    validation_results['is_strong'] = all([
        validation_results['min_length'],
        validation_results['max_length'],
        validation_results['has_uppercase'],
        validation_results['has_lowercase'],
        validation_results['has_digit'],
        validation_results['has_special'],
        validation_results['no_common_patterns']
    ])
    
    return validation_results

def validate_session_security(session_data: Dict) -> bool:
    """
    Validate session security parameters
    
    Args:
        session_data (Dict): Session data to validate
        
    Returns:
        bool: True if session is secure, False otherwise
    """
    required_fields = ['user_id', 'username', 'role', 'created_at']
    
    # Check required fields
    for field in required_fields:
        if field not in session_data:
            security_logger.warning(f"Missing required session field: {field}")
            return False
    
    # Validate session age (should be handled by Flask config, but double-check)
    import time
    if 'created_at' in session_data:
        session_age = time.time() - session_data['created_at']
        if session_age > 3600:  # 1 hour max
            security_logger.warning(f"Session expired: age {session_age} seconds")
            return False
    
    return True

def validate_admin_operation(user_role: str, operation: str) -> bool:
    """
    Validate if user has permission for admin operations
    
    Args:
        user_role (str): User's role
        operation (str): Operation being attempted
        
    Returns:
        bool: True if authorized, False otherwise
    """
    admin_operations = [
        'role_change', 'user_activation', 'user_deactivation', 
        'system_config', 'user_deletion', 'bulk_operations'
    ]
    
    if operation in admin_operations and user_role != 'admin':
        security_logger.warning(f"Unauthorized admin operation attempt: {operation} by role {user_role}")
        return False
    
    return True

def sanitize_user_input(data: Dict) -> Dict:
    """
    Sanitize user input to prevent injection attacks
    
    Args:
        data (Dict): Input data to sanitize
        
    Returns:
        Dict: Sanitized data
    """
    sanitized = {}
    
    for key, value in data.items():
        if isinstance(value, str):
            # Remove potentially dangerous characters
            sanitized_value = re.sub(r'[<>"\']', '', value)
            # Limit length to prevent DoS
            sanitized_value = sanitized_value[:1000]
            sanitized[key] = sanitized_value
        elif isinstance(value, dict):
            # Recursively sanitize nested dictionaries
            sanitized[key] = sanitize_user_input(value)
        else:
            sanitized[key] = value
    
    return sanitized

def log_security_event(event_type: str, details: Dict, severity: str = 'INFO'):
    """
    Log security events with structured format
    
    Args:
        event_type (str): Type of security event
        details (Dict): Event details
        severity (str): Log severity level
    """
    log_entry = {
        'event_type': event_type,
        'timestamp': time.time(),
        'ip_address': request.remote_addr if request else 'unknown',
        'user_agent': request.headers.get('User-Agent', 'unknown') if request else 'unknown',
        'user_id': session.get('user_id', 'anonymous') if session else 'anonymous',
        'details': details
    }
    
    log_message = f"SECURITY_EVENT: {event_type} - {details}"
    
    if severity == 'WARNING':
        security_logger.warning(log_message)
    elif severity == 'ERROR':
        security_logger.error(log_message)
    else:
        security_logger.info(log_message)

def check_rate_limit_bypass_attempt(ip_address: str, endpoint: str) -> bool:
    """
    Check for potential rate limit bypass attempts
    
    Args:
        ip_address (str): Client IP address
        endpoint (str): Endpoint being accessed
        
    Returns:
        bool: True if suspicious activity detected
    """
    # This is a basic implementation - in production, use Redis or similar
    # to track cross-instance attempts
    
    suspicious_patterns = [
        'X-Forwarded-For' in request.headers,
        'X-Real-IP' in request.headers,
        len(request.headers.get('User-Agent', '')) < 10,
        request.headers.get('User-Agent', '').lower() in ['curl', 'wget', 'python-requests']
    ]
    
    if any(suspicious_patterns):
        log_security_event(
            'RATE_LIMIT_BYPASS_ATTEMPT',
            {
                'ip': ip_address,
                'endpoint': endpoint,
                'headers': dict(request.headers)
            },
            'WARNING'
        )
        return True
    
    return False

# Security validation checklist for user_routes.py
SECURITY_CHECKLIST = {
    'input_validation': 'Marshmallow schemas implemented',
    'rate_limiting': 'Rate limiting decorators applied',
    'session_security': 'Session validation and timeout configured',
    'access_control': 'Admin authorization decorators implemented',
    'error_handling': 'Error sanitization implemented',
    'logging': 'Security event logging configured',
    'password_security': 'Password strength validation implemented',
    'csrf_protection': 'Session-based CSRF protection via SameSite cookies',
    'xss_prevention': 'Input sanitization and output encoding',
    'sql_injection_prevention': 'Parameterized queries and ORM usage'
}
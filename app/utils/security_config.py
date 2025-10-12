"""
Security configuration utilities for Flask application
"""

import secrets
from datetime import timedelta
from flask import Flask

def configure_app_security(app: Flask) -> None:
    """
    Configure comprehensive security settings for Flask application
    
    Args:
        app: Flask application instance
    """
    
    # Session Security Configuration
    app.config.update({
        # Session cookie security
        'SESSION_COOKIE_SECURE': True,  # HTTPS only
        'SESSION_COOKIE_HTTPONLY': True,  # No JavaScript access
        'SESSION_COOKIE_SAMESITE': 'Lax',  # CSRF protection
        'PERMANENT_SESSION_LIFETIME': timedelta(hours=1),  # 1 hour timeout
        
        # Generate secure secret key if not already set
        'SECRET_KEY': app.config.get('SECRET_KEY') or secrets.token_hex(32),
        
        # Security headers
        'SECURITY_HEADERS': {
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': 'DENY',
            'X-XSS-Protection': '1; mode=block',
            'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
            'Content-Security-Policy': "default-src 'self'",
            'Referrer-Policy': 'strict-origin-when-cross-origin'
        },
        
        # Rate limiting configuration
        'RATE_LIMIT_STORAGE_URL': 'memory://',  # Use Redis in production
        'RATE_LIMIT_DEFAULT': '100 per hour',
        
        # Additional security settings
        'WTF_CSRF_ENABLED': True,
        'WTF_CSRF_TIME_LIMIT': 3600,  # 1 hour
        'MAX_CONTENT_LENGTH': 16 * 1024 * 1024,  # 16MB max request size
    })
    
    # Apply security headers to all responses
    @app.after_request
    def add_security_headers(response):
        """Add security headers to all responses"""
        headers = app.config.get('SECURITY_HEADERS', {})
        for header, value in headers.items():
            response.headers[header] = value
        return response
    
    # Configure logging for security events
    import logging
    security_logger = logging.getLogger('security')
    security_logger.setLevel(logging.INFO)
    
    if not security_logger.handlers:
        handler = logging.StreamHandler()
        formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        handler.setFormatter(formatter)
        security_logger.addHandler(handler)
    
    app.logger.info("Security configuration applied successfully")

def get_secure_session_config() -> dict:
    """
    Get secure session configuration dictionary
    
    Returns:
        dict: Session configuration settings
    """
    return {
        'SESSION_COOKIE_SECURE': True,
        'SESSION_COOKIE_HTTPONLY': True,
        'SESSION_COOKIE_SAMESITE': 'Lax',
        'PERMANENT_SESSION_LIFETIME': timedelta(hours=1),
        'SESSION_REFRESH_EACH_REQUEST': True,
    }

def validate_security_config(app: Flask) -> list:
    """
    Validate that security configuration is properly set
    
    Args:
        app: Flask application instance
        
    Returns:
        list: List of security warnings/issues found
    """
    warnings = []
    
    # Check secret key
    if not app.config.get('SECRET_KEY'):
        warnings.append("SECRET_KEY not configured")
    elif len(app.config['SECRET_KEY']) < 32:
        warnings.append("SECRET_KEY should be at least 32 characters long")
    
    # Check session security
    if not app.config.get('SESSION_COOKIE_SECURE'):
        warnings.append("SESSION_COOKIE_SECURE should be True in production")
    
    if not app.config.get('SESSION_COOKIE_HTTPONLY'):
        warnings.append("SESSION_COOKIE_HTTPONLY should be True")
    
    # Check HTTPS enforcement
    if app.config.get('ENV') == 'production':
        if not app.config.get('PREFERRED_URL_SCHEME') == 'https':
            warnings.append("PREFERRED_URL_SCHEME should be 'https' in production")
    
    return warnings
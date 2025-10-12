"""
Comprehensive security configuration for Flask sessions and application security
"""

from datetime import timedelta
import os

class SecurityConfig:
    """Security configuration class with secure defaults"""
    
    # Session Security Configuration
    SESSION_COOKIE_SECURE = True  # Only send cookies over HTTPS
    SESSION_COOKIE_HTTPONLY = True  # Prevent XSS access to cookies
    SESSION_COOKIE_SAMESITE = 'Lax'  # CSRF protection
    PERMANENT_SESSION_LIFETIME = timedelta(hours=1)  # Session timeout
    SESSION_COOKIE_NAME = 'secure_session'  # Custom session cookie name
    
    # Additional Security Headers
    SECURITY_HEADERS = {
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'X-XSS-Protection': '1; mode=block',
        'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
        'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline';"
    }
    
    # Rate Limiting Configuration
    RATE_LIMIT_STORAGE_URL = os.getenv('REDIS_URL', 'memory://')
    RATE_LIMIT_DEFAULT = "100 per hour"
    RATE_LIMIT_LOGIN = "5 per minute"
    RATE_LIMIT_REGISTER = "3 per minute"
    
    # Password Security
    MIN_PASSWORD_LENGTH = 8
    MAX_PASSWORD_LENGTH = 128
    REQUIRE_PASSWORD_COMPLEXITY = True
    
    # Session Validation
    SESSION_REGENERATE_ON_LOGIN = True
    SESSION_VALIDATE_IP = True  # Optional: validate IP consistency
    SESSION_VALIDATE_USER_AGENT = False  # Optional: validate user agent consistency

def configure_session_security(app):
    """Configure Flask app with secure session settings"""
    
    # Apply session security settings
    app.config.update({
        'SESSION_COOKIE_SECURE': SecurityConfig.SESSION_COOKIE_SECURE,
        'SESSION_COOKIE_HTTPONLY': SecurityConfig.SESSION_COOKIE_HTTPONLY,
        'SESSION_COOKIE_SAMESITE': SecurityConfig.SESSION_COOKIE_SAMESITE,
        'PERMANENT_SESSION_LIFETIME': SecurityConfig.PERMANENT_SESSION_LIFETIME,
        'SESSION_COOKIE_NAME': SecurityConfig.SESSION_COOKIE_NAME,
    })
    
    # Add security headers middleware
    @app.after_request
    def add_security_headers(response):
        """Add security headers to all responses"""
        for header, value in SecurityConfig.SECURITY_HEADERS.items():
            response.headers[header] = value
        return response
    
    return app

def get_rate_limit_config():
    """Get rate limiting configuration"""
    return {
        'default': SecurityConfig.RATE_LIMIT_DEFAULT,
        'login': SecurityConfig.RATE_LIMIT_LOGIN,
        'register': SecurityConfig.RATE_LIMIT_REGISTER,
        'storage_url': SecurityConfig.RATE_LIMIT_STORAGE_URL
    }
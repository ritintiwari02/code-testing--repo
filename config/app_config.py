"""
Secure Flask Application Configuration
"""

import os
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()


class Config:
    """Base configuration class with security best practices"""
    
    # Security Configuration
    SECRET_KEY = os.environ.get('FLASK_SECRET_KEY') or os.urandom(32).hex()
    
    # Application Configuration
    DEBUG = os.environ.get('DEBUG_MODE', 'false').lower() == 'true'
    HOST = os.environ.get('HOST', '127.0.0.1')
    PORT = int(os.environ.get('PORT', 5000))
    
    # Database Configuration
    DATABASE_URL = os.environ.get('DATABASE_URL', 'sqlite:///app.db')
    
    # Security Headers Configuration
    SECURITY_HEADERS = {
        'force_https': os.environ.get('FORCE_HTTPS', 'true').lower() == 'true',
        'strict_transport_security': True,
        'content_security_policy': {
            'default-src': "'self'",
            'script-src': "'self' 'unsafe-inline'",
            'style-src': "'self' 'unsafe-inline'",
            'img-src': "'self' data:",
        },
        'referrer_policy': 'strict-origin-when-cross-origin',
        'feature_policy': {
            'geolocation': "'none'",
            'camera': "'none'",
            'microphone': "'none'",
        }
    }
    
    # Session Configuration
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    
    # CSRF Protection
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600  # 1 hour


class DevelopmentConfig(Config):
    """Development configuration with relaxed security for local development"""
    DEBUG = True
    SECURITY_HEADERS = {
        'force_https': False,  # Allow HTTP in development
        'strict_transport_security': False,
        'content_security_policy': Config.SECURITY_HEADERS['content_security_policy'],
        'referrer_policy': 'strict-origin-when-cross-origin',
    }
    SESSION_COOKIE_SECURE = False  # Allow non-HTTPS cookies in development


class ProductionConfig(Config):
    """Production configuration with maximum security"""
    DEBUG = False
    # Inherit all security settings from base Config class


class TestingConfig(Config):
    """Testing configuration"""
    TESTING = True
    DEBUG = False
    WTF_CSRF_ENABLED = False  # Disable CSRF for testing
    SESSION_COOKIE_SECURE = False


# Configuration mapping
config = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'testing': TestingConfig,
    'default': DevelopmentConfig
}


def get_config():
    """Get configuration based on FLASK_ENV environment variable"""
    env = os.environ.get('FLASK_ENV', 'development')
    return config.get(env, config['default'])
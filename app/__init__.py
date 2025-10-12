"""
Flask application factory with security enhancements
"""

import os
import logging
from flask import Flask
from flask_talisman import Talisman
from config.app_config import get_config
from app.routes.user_routes import user_bp
from app.routes.admin_routes import admin_bp
from app.routes.file_routes import file_bp
from app.routes.template_routes import template_bp
from app.routes.data_routes import data_bp


def create_app(config_name=None):
    """
    Create Flask application with security enhancements
    
    Args:
        config_name (str): Configuration environment name
        
    Returns:
        Flask: Configured Flask application instance
    """
    app = Flask(__name__)
    
    # Load configuration
    if config_name:
        from config.app_config import config
        app.config.from_object(config[config_name])
    else:
        app.config.from_object(get_config())
    
    # Security: Ensure secret key is set
    if not app.config.get('SECRET_KEY'):
        app.logger.error("SECRET_KEY not configured! Application security is compromised.")
        raise ValueError("SECRET_KEY must be configured for security")
    
    # Configure security headers with Flask-Talisman
    security_config = app.config.get('SECURITY_HEADERS', {})
    
    # Apply security headers
    Talisman(
        app,
        force_https=security_config.get('force_https', True),
        strict_transport_security=security_config.get('strict_transport_security', True),
        content_security_policy=security_config.get('content_security_policy', {
            'default-src': "'self'",
            'script-src': "'self'",
            'style-src': "'self'",
        }),
        referrer_policy=security_config.get('referrer_policy', 'strict-origin-when-cross-origin'),
        feature_policy=security_config.get('feature_policy', {})
    )
    
    # Configure session security
    app.config.update(
        SESSION_COOKIE_SECURE=app.config.get('SESSION_COOKIE_SECURE', True),
        SESSION_COOKIE_HTTPONLY=app.config.get('SESSION_COOKIE_HTTPONLY', True),
        SESSION_COOKIE_SAMESITE=app.config.get('SESSION_COOKIE_SAMESITE', 'Lax'),
    )
    
    # Configure logging for security events
    if not app.debug:
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s %(levelname)s: %(message)s [in %(pathname)s:%(lineno)d]'
        )
        app.logger.info('Flask application startup with security enhancements')
    
    # Register blueprints
    app.register_blueprint(user_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(file_bp)
    app.register_blueprint(template_bp)
    app.register_blueprint(data_bp)
    
    # Security event logging
    @app.before_request
    def log_security_events():
        """Log security-relevant events"""
        if app.config.get('DEBUG'):
            return  # Skip logging in debug mode
            
        # Log suspicious activities (this is a basic example)
        from flask import request
        if request.method in ['POST', 'PUT', 'DELETE']:
            app.logger.info(f'Security Event: {request.method} request to {request.path} from {request.remote_addr}')
    
    return app
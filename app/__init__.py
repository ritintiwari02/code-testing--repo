"""
Flask application factory with comprehensive security enhancements
"""

import os
import logging
from flask import Flask
from flask_talisman import Talisman
from config.app_config import get_config
from app.config.security_config import configure_session_security, SecurityConfig
from app.routes.user_routes import user_bp
from app.routes.admin_routes import admin_bp
from app.routes.file_routes import file_bp
from app.routes.template_routes import template_bp
from app.routes.data_routes import data_bp


def create_app(config_name=None):
    """
    Create Flask application with comprehensive security enhancements
    
    Args:
        config_name (str): Configuration environment name
        
    Returns:
        Flask: Configured Flask application instance with security hardening
    """
    app = Flask(__name__)
    
    # Load configuration
    if config_name:
        from config.app_config import config
        app.config.from_object(config[config_name])
    else:
        app.config.from_object(get_config())
    
    # Security: Ensure secret key is set and strong
    if not app.config.get('SECRET_KEY'):
        app.logger.error("SECRET_KEY not configured! Application security is compromised.")
        raise ValueError("SECRET_KEY must be configured for security")
    
    # Validate secret key strength
    secret_key = app.config.get('SECRET_KEY')
    if len(secret_key) < 32:
        app.logger.warning("SECRET_KEY should be at least 32 characters for optimal security")
    
    # Apply comprehensive session security configuration
    app = configure_session_security(app)
    
    # Configure security headers with Flask-Talisman
    security_config = app.config.get('SECURITY_HEADERS', SecurityConfig.SECURITY_HEADERS)
    
    # Enhanced security headers with Talisman
    Talisman(
        app,
        force_https=app.config.get('FORCE_HTTPS', not app.debug),
        strict_transport_security=True,
        strict_transport_security_max_age=31536000,  # 1 year
        content_security_policy={
            'default-src': "'self'",
            'script-src': "'self' 'unsafe-inline'",  # Consider removing unsafe-inline in production
            'style-src': "'self' 'unsafe-inline'",   # Consider removing unsafe-inline in production
            'img-src': "'self' data:",
            'font-src': "'self'",
            'connect-src': "'self'",
            'frame-ancestors': "'none'",
        },
        referrer_policy='strict-origin-when-cross-origin',
        feature_policy={
            'geolocation': "'none'",
            'microphone': "'none'",
            'camera': "'none'",
        }
    )
    
    # Configure secure logging for security events
    if not app.debug:
        # Create security-specific logger
        security_logger = logging.getLogger('security')
        security_handler = logging.StreamHandler()
        security_handler.setFormatter(logging.Formatter(
            '%(asctime)s SECURITY %(levelname)s: %(message)s [%(pathname)s:%(lineno)d]'
        ))
        security_logger.addHandler(security_handler)
        security_logger.setLevel(logging.INFO)
        
        # General application logging
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s %(levelname)s: %(message)s [in %(pathname)s:%(lineno)d]'
        )
        app.logger.info('Flask application startup with comprehensive security enhancements')
    
    # Register blueprints
    app.register_blueprint(user_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(file_bp)
    app.register_blueprint(template_bp)
    app.register_blueprint(data_bp)
    
    # Enhanced security event logging and monitoring
    @app.before_request
    def security_monitoring():
        """Enhanced security monitoring and logging"""
        if app.config.get('DEBUG'):
            return  # Skip in debug mode
            
        from flask import request, session
        
        # Log authentication-related requests
        if request.endpoint and any(endpoint in request.endpoint for endpoint in ['login', 'register', 'admin']):
            security_logger = logging.getLogger('security')
            security_logger.info(
                f'AUTH_REQUEST: {request.method} {request.path} from {request.remote_addr} '
                f'User-Agent: {request.headers.get("User-Agent", "Unknown")}'
            )
        
        # Log privileged operations
        if request.method in ['POST', 'PUT', 'DELETE', 'PATCH']:
            app.logger.info(
                f'PRIVILEGED_OP: {request.method} {request.path} from {request.remote_addr} '
                f'User: {session.get("user_id", "Anonymous")}'
            )
    
    @app.after_request
    def security_response_headers(response):
        """Add additional security response headers"""
        # Remove server information disclosure
        response.headers.pop('Server', None)
        
        # Add custom security headers not covered by Talisman
        response.headers['X-Robots-Tag'] = 'noindex, nofollow'
        
        # Cache control for sensitive endpoints
        if request.endpoint and any(endpoint in request.endpoint for endpoint in ['login', 'admin', 'profile']):
            response.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
            response.headers['Pragma'] = 'no-cache'
            response.headers['Expires'] = '0'
        
        return response
    
    @app.errorhandler(404)
    def not_found_error(error):
        """Secure 404 error handler"""
        app.logger.warning(f'404 Error: {request.path} from {request.remote_addr}')
        return {'error': 'Resource not found'}, 404
    
    @app.errorhandler(500)
    def internal_error(error):
        """Secure 500 error handler"""
        app.logger.error(f'500 Error: {str(error)} at {request.path}')
        return {'error': 'Internal server error'}, 500
    
    @app.errorhandler(403)
    def forbidden_error(error):
        """Secure 403 error handler"""
        security_logger = logging.getLogger('security')
        security_logger.warning(
            f'FORBIDDEN_ACCESS: {request.path} from {request.remote_addr} '
            f'User: {session.get("user_id", "Anonymous")}'
        )
        return {'error': 'Access forbidden'}, 403
    
    return app
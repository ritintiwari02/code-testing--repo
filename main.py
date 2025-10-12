"""
Main application entry point with enhanced security
"""

import os
from app import create_app
from app.utils.email_service import EmailService


def main():
    """Main function with security enhancements"""
    
    # Create app with secure configuration
    app = create_app()
    
    # Get configuration from app config (already loaded securely)
    debug_mode = app.config.get('DEBUG', False)
    host = app.config.get('HOST', '127.0.0.1')
    port = app.config.get('PORT', 5000)
    database_url = app.config.get('DATABASE_URL', 'sqlite:///app.db')
    
    # Security validations
    environment = os.getenv('FLASK_ENV', 'development')
    
    # Security: Prevent debug mode in production
    if environment == 'production' and debug_mode:
        raise ValueError("Debug mode cannot be enabled in production environment!")
    
    # Security: Warn about debug mode
    if debug_mode:
        app.logger.warning("DEBUG MODE ENABLED: This should NEVER be used in production!")
    
    # Security: Warn about binding to all interfaces
    if host == '0.0.0.0':
        app.logger.warning("SECURITY WARNING: Binding to all interfaces (0.0.0.0). Ensure proper firewall rules are in place.")
    
    # Security: Validate secret key is properly configured
    if not app.config.get('SECRET_KEY') or app.config.get('SECRET_KEY') == 'your-super-secret-key-here-change-this-in-production':
        app.logger.error("SECURITY CRITICAL: Default or missing SECRET_KEY detected!")
        if environment == 'production':
            raise ValueError("Production environment requires a secure SECRET_KEY!")
    
    # Log startup information
    app.logger.info(f"Starting Flask application")
    app.logger.info(f"Environment: {environment}")
    app.logger.info(f"Host: {host}:{port}")
    app.logger.info(f"Debug mode: {debug_mode}")
    app.logger.info(f"Database: {database_url}")
    app.logger.info(f"Security headers: Enabled via Flask-Talisman")
    
    # Start the application
    app.run(host=host, port=port, debug=debug_mode)


if __name__ == "__main__":
    main()
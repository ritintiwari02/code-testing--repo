"""
Main application entry point
"""

import os
from app import create_app
from app.utils.email_service import EmailService

def get_env_bool(env_var, default=False):
    """Convert environment variable to boolean"""
    value = os.getenv(env_var, str(default)).lower()
    return value in ('true', '1', 'yes', 'on')

def main():
    """Main function"""
    app = create_app()
    
    # Security: Use environment variables with secure defaults
    debug_mode = get_env_bool('DEBUG_MODE', False)  # Default to False for security
    host = os.getenv('HOST', '127.0.0.1')  # Default to localhost only
    port = int(os.getenv('PORT', 5000))
    database_url = os.getenv('DATABASE_URL', 'sqlite:///app.db')  # Default to app.db
    
    # Configure application
    app.config['DATABASE_URL'] = database_url
    app.config['DEBUG'] = debug_mode
    
    # Security: Add security headers if Flask-Talisman is available
    try:
        from flask_talisman import Talisman
        Talisman(app, force_https=not debug_mode)
    except ImportError:
        print("Warning: Flask-Talisman not installed. Consider adding security headers.")
    
    # Security: Warn about debug mode in production
    if debug_mode:
        print("WARNING: Debug mode is enabled. This should NEVER be used in production!")
    
    # Security: Warn about binding to all interfaces
    if host == '0.0.0.0':
        print("WARNING: Binding to all interfaces (0.0.0.0). Ensure proper firewall rules are in place.")
    
    print(f"Starting server on {host}:{port}")
    print(f"Debug mode: {debug_mode}")
    print(f"Database: {database_url}")
    
    # Security: Check if running in production environment
    environment = os.getenv('FLASK_ENV', 'development')
    if environment == 'production' and debug_mode:
        raise ValueError("Debug mode cannot be enabled in production environment!")
    
    app.run(host=host, port=port, debug=debug_mode)

if __name__ == "__main__":
    main()
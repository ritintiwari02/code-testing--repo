"""
Main application entry point with secure configuration
"""

import os
from dotenv import load_dotenv
from app import create_app
from app.utils.email_service import EmailService

# Load environment variables
load_dotenv()

# Get configuration from environment variables with secure defaults
DEBUG_MODE = os.getenv('DEBUG_MODE', 'False').lower() == 'true'
HOST = os.getenv('HOST', '127.0.0.1')  # Default to localhost for security
PORT = int(os.getenv('PORT', '5000'))
DATABASE_URL = os.getenv('DATABASE_URL')

def main():
    """Main function with secure configuration"""
    if not DATABASE_URL:
        raise EnvironmentError("DATABASE_URL environment variable is required")
        
    app = create_app()
    
    # Configure from environment
    app.config['DATABASE_URL'] = DATABASE_URL
    app.config['DEBUG'] = DEBUG_MODE
    
    # Log startup without exposing sensitive information
    print(f"Starting server on port {PORT}")
    
    # In production, ensure to use proper WSGI server instead of Flask's built-in server
    if DEBUG_MODE:
        app.run(host=HOST, port=PORT, debug=DEBUG_MODE)
    else:
        app.run(host=HOST, port=PORT, debug=False, ssl_context='adhoc')

if __name__ == "__main__":
    main()
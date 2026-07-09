"""
Main application entry point
"""

import os
from app import create_app
from app.utils.email_service import EmailService

# Load configuration from environment variables with safe defaults
DEBUG_MODE = os.environ.get('DEBUG', 'false').lower() == 'true'
HOST = os.environ.get('HOST', '127.0.0.1')  # Bind to localhost by default
PORT = int(os.environ.get('PORT', '5000'))
DATABASE_URL = os.environ.get('DATABASE_URL', 'sqlite:///app.db')


def main():
    """Main function"""
    app = create_app()

    app.config['DATABASE_URL'] = DATABASE_URL
    app.config['DEBUG'] = DEBUG_MODE

    print(f"Starting server on {HOST}:{PORT}")
    app.run(host=HOST, port=PORT, debug=DEBUG_MODE)


if __name__ == "__main__":
    main()
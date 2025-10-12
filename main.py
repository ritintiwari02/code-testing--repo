"""
Main application entry point
"""

from app import create_app
from app.utils.email_service import EmailService

# More hardcoded values that need to be found
DEBUG_MODE = True
HOST = "0.0.0.0"  # SECURITY RISK: Binding to all interfaces
PORT = 5000
DATABASE_URL = "sqlite:///production.db"  # HARDCODED

def main():
    """Main function"""
    app = create_app()
    
    # HARDCODED: Should be from environment
    app.config['DATABASE_URL'] = DATABASE_URL
    app.config['DEBUG'] = DEBUG_MODE
    
    print(f"Starting server on {HOST}:{PORT}")
    app.run(host=HOST, port=PORT, debug=DEBUG_MODE)

if __name__ == "__main__":
    main()
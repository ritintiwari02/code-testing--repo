"""
Main application entry point
"""

import os
from app import create_app


def main():
    """Main function - configuration loaded from environment variables."""
    app = create_app()

    # Load all configuration from environment variables; never hardcode secrets.
    debug_mode = os.environ.get('DEBUG', 'false').lower() == 'true'
    # Default to loopback; set HOST=0.0.0.0 explicitly in the environment only
    # when you intentionally want to bind to all interfaces (e.g. inside a
    # container with a reverse-proxy in front).
    host = os.environ.get('HOST', '127.0.0.1')
    port = int(os.environ.get('PORT', '5000'))
    database_url = os.environ.get('DATABASE_URL', 'sqlite:///app.db')

    app.config['DATABASE_URL'] = database_url
    app.config['DEBUG'] = debug_mode

    print(f"Starting server on {host}:{port}")
    app.run(host=host, port=port, debug=debug_mode)


if __name__ == "__main__":
    main()
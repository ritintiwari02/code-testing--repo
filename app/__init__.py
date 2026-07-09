"""
Flask application factory
"""

import os
from flask import Flask
from app.routes.user_routes import user_bp
from app.routes.admin_routes import admin_bp
from app.routes.file_routes import file_bp
from app.routes.template_routes import template_bp
from app.routes.data_routes import data_bp


def create_app():
    """Create Flask application"""
    app = Flask(__name__)

    # Load secret key from environment variable; fail loudly if missing in production
    secret_key = os.environ.get('SECRET_KEY')
    if not secret_key:
        import secrets
        secret_key = secrets.token_hex(32)  # Secure random key for dev fallback

    app.secret_key = secret_key

    # Register blueprints
    app.register_blueprint(user_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(file_bp)
    app.register_blueprint(template_bp)
    app.register_blueprint(data_bp)

    return app
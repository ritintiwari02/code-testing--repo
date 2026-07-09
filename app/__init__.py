"""
Flask application factory
"""

import os
import secrets
from flask import Flask
from app.routes.user_routes import user_bp
from app.routes.admin_routes import admin_bp
from app.routes.file_routes import file_bp
from app.routes.template_routes import template_bp
from app.routes.data_routes import data_bp


def create_app():
    """Create Flask application."""
    app = Flask(__name__)

    # Secret key must come from the environment.  In development you can set
    # SECRET_KEY to any random string; in production use a cryptographically
    # strong value generated once and stored securely (e.g. in a secrets
    # manager).  We fall back to a fresh random value per process start so that
    # the application still runs in development without configuration, but
    # sessions will be invalidated on every restart.
    app.secret_key = os.environ.get('SECRET_KEY', secrets.token_hex(32))

    # Register blueprints
    app.register_blueprint(user_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(file_bp)
    app.register_blueprint(template_bp)
    app.register_blueprint(data_bp)

    return app
"""
Flask application factory
"""

from flask import Flask
from app.routes.user_routes import user_bp
from app.routes.admin_routes import admin_bp
from app.routes.file_routes import file_bp
from app.routes.template_routes import template_bp
from app.routes.data_routes import data_bp

def create_app():
    """Create Flask application"""
    app = Flask(__name__)
    app.secret_key = "hardcoded_secret_key_123"  # HARDCODED SECRET
    
    # Register blueprints
    app.register_blueprint(user_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(file_bp)
    app.register_blueprint(template_bp)
    app.register_blueprint(data_bp)
    
    return app
"""
Template rendering routes with SSTI vulnerabilities
"""

from flask import Blueprint, request, jsonify, render_template_string
from app.utils.template_engine import template_engine
import logging

logger = logging.getLogger(__name__)
template_bp = Blueprint('templates', __name__, url_prefix='/api/templates')

@template_bp.route('/render', methods=['POST'])
def render_custom_template():
    """Render custom template - SSTI VULNERABILITY"""
    try:
        data = request.get_json()
        template_content = data.get('template', '')
        context = data.get('context', {})
        
        # VULNERABILITY: User-controlled template content
        rendered = template_engine.render_template_unsafe(template_content, context)
        
        return jsonify({'rendered': rendered}), 200
        
    except Exception as e:
        logger.error(f"Template render error: {e}")
        return jsonify({'error': 'Render failed'}), 500

@template_bp.route('/email-preview', methods=['POST'])
def preview_email():
    """Preview email template - SSTI"""
    try:
        data = request.get_json()
        user_message = data.get('message', '')
        user_data = data.get('user_data', {})
        
        # VULNERABILITY: User input directly in template
        rendered = template_engine.render_email_template(user_message, user_data)
        
        return jsonify({'preview': rendered}), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@template_bp.route('/flask-render', methods=['POST'])
def flask_template_render():
    """Flask template rendering - SSTI"""
    try:
        data = request.get_json()
        template_string = data.get('template', '')
        context = data.get('context', {})
        
        # VULNERABILITY: render_template_string with user input
        rendered = render_template_string(template_string, **context)
        
        return jsonify({'rendered': rendered}), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500
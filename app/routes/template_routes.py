"""
Template rendering routes - SSTI mitigated via Jinja2 sandbox
"""

from flask import Blueprint, request, jsonify
from app.utils.template_engine import template_engine
import logging

logger = logging.getLogger(__name__)
template_bp = Blueprint('templates', __name__, url_prefix='/api/templates')


@template_bp.route('/render', methods=['POST'])
def render_custom_template():
    """Render a template using the sandboxed Jinja2 engine"""
    try:
        data = request.get_json()
        template_content = data.get('template', '')
        context = data.get('context', {})

        # Sandboxed renderer - no eval/exec
        rendered = template_engine.render_template(template_content, context)

        return jsonify({'rendered': rendered}), 200

    except Exception as e:
        logger.error(f"Template render error: {e}")
        return jsonify({'error': 'Render failed'}), 500


@template_bp.route('/email-preview', methods=['POST'])
def preview_email():
    """Preview email template - user message is escaped, not evaluated"""
    try:
        data = request.get_json()
        user_message = data.get('message', '')
        user_data = data.get('user_data', {})

        rendered = template_engine.render_email_template(user_message, user_data)

        return jsonify({'preview': rendered}), 200

    except Exception as e:
        return jsonify({'error': 'Preview failed'}), 500


@template_bp.route('/flask-render', methods=['POST'])
def flask_template_render():
    """Render a Jinja2 template string safely via sandbox"""
    try:
        data = request.get_json()
        template_string = data.get('template', '')
        context = data.get('context', {})

        # Use sandboxed engine instead of render_template_string with raw user input
        rendered = template_engine.render_template(template_string, context)

        return jsonify({'rendered': rendered}), 200

    except Exception as e:
        return jsonify({'error': 'Render failed'}), 500
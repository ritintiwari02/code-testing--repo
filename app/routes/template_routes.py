"""
Template rendering routes - SSTI fixes.

User-supplied content is never used as a template string.  Only static,
application-defined templates are rendered; user data is passed as context
variables.
"""

from flask import Blueprint, request, jsonify
from app.utils.template_engine import template_engine
import logging

logger = logging.getLogger(__name__)
template_bp = Blueprint('templates', __name__, url_prefix='/api/templates')


@template_bp.route('/render', methods=['POST'])
def render_custom_template():
    """Render a named application template with caller-supplied context.

    The template *name* (not content) is accepted from the request.  The
    template file must exist in the server-side template directory.  This
    prevents SSTI because the template content is never user-controlled.
    """
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': 'JSON body required'}), 400

        template_name = data.get('template_name', '')
        context = data.get('context', {})

        if not template_name:
            return jsonify({'error': 'template_name is required'}), 400

        # load_and_render_template validates the name and prevents path traversal.
        rendered = template_engine.load_and_render_template(template_name, context)
        return jsonify({'rendered': rendered}), 200

    except ValueError as exc:
        logger.warning("Template render rejected: %s", exc)
        return jsonify({'error': str(exc)}), 400
    except Exception as exc:
        logger.error("Template render error: %s", exc)
        return jsonify({'error': 'Render failed'}), 500


@template_bp.route('/email-preview', methods=['POST'])
def preview_email():
    """Preview an email template.

    The template is defined server-side; only the user_data context dict is
    accepted from the caller.
    """
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': 'JSON body required'}), 400

        user_data = data.get('user_data', {})

        # Static template defined by the application - NOT user-controlled.
        static_template = (
            "Hello {{user_data.name}},\n\n"
            "Thank you for using our service.\n\n"
            "Best regards,\nThe Team"
        )

        rendered = template_engine.render_email_template(static_template, user_data)
        return jsonify({'preview': rendered}), 200

    except Exception as exc:
        logger.error("Email preview error: %s", exc)
        return jsonify({'error': 'Preview failed'}), 500

"""
Secure template rendering routes with proper validation and error handling
"""

from flask import Blueprint, request, jsonify
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from app.utils.template_engine import template_engine
from jinja2.exceptions import TemplateError, SecurityError
from cerberus import Validator
import logging

logger = logging.getLogger(__name__)
template_bp = Blueprint('templates', __name__, url_prefix='/api/templates')

# Rate limiting setup (requires Flask-Limiter to be configured in app)
# limiter = Limiter(key_func=get_remote_address)

# Input validation schemas
template_render_schema = {
    'template': {
        'type': 'string',
        'required': True,
        'minlength': 1,
        'maxlength': 100000,  # 100KB limit
        'regex': r'^[^<>]*$'  # Basic XSS prevention
    },
    'context': {
        'type': 'dict',
        'required': False,
        'default': {},
        'schema': {
            'type': ['string', 'integer', 'float', 'boolean', 'list', 'dict']
        }
    }
}

email_preview_schema = {
    'message': {
        'type': 'string',
        'required': True,
        'minlength': 1,
        'maxlength': 10000,  # 10KB limit
    },
    'user_data': {
        'type': 'dict',
        'required': False,
        'default': {},
        'schema': {
            'name': {'type': 'string', 'maxlength': 100},
            'email': {'type': 'string', 'regex': r'^[^@]+@[^@]+\.[^@]+$'},
            'id': {'type': 'integer', 'min': 1}
        }
    }
}

def validate_request_data(data, schema):
    """Validate request data against schema"""
    if not data:
        return False, "Request data is required"
    
    validator = Validator(schema)
    if not validator.validate(data):
        return False, f"Validation errors: {validator.errors}"
    
    return True, validator.document

def handle_template_error(error, operation="template rendering"):
    """Securely handle template errors with proper logging"""
    if isinstance(error, SecurityError):
        logger.warning(f"Security error in {operation}: {error}")
        return jsonify({'error': 'Security validation failed'}), 400
    elif isinstance(error, TemplateError):
        logger.error(f"Template error in {operation}: {error}")
        return jsonify({'error': 'Template processing failed'}), 400
    else:
        logger.error(f"Unexpected error in {operation}: {error}")
        return jsonify({'error': 'Internal server error'}), 500

@template_bp.route('/render', methods=['POST'])
# @limiter.limit("10 per minute")  # Uncomment when Flask-Limiter is configured
def render_custom_template():
    """Securely render custom template with validation and sandboxing"""
    try:
        # Get and validate request data
        data = request.get_json()
        is_valid, result = validate_request_data(data, template_render_schema)
        
        if not is_valid:
            logger.warning(f"Invalid request data: {result}")
            return jsonify({'error': 'Invalid request data'}), 400
        
        template_content = result['template']
        context = result['context']
        
        # Use secure template engine
        rendered = template_engine.render_template_safe(template_content, context)
        
        logger.info("Template rendered successfully")
        return jsonify({'rendered': rendered}), 200
        
    except (SecurityError, TemplateError) as e:
        return handle_template_error(e, "custom template rendering")
    except Exception as e:
        return handle_template_error(e, "custom template rendering")

@template_bp.route('/email-preview', methods=['POST'])
# @limiter.limit("5 per minute")  # Uncomment when Flask-Limiter is configured
def preview_email():
    """Securely preview email template with validation"""
    try:
        # Get and validate request data
        data = request.get_json()
        is_valid, result = validate_request_data(data, email_preview_schema)
        
        if not is_valid:
            logger.warning(f"Invalid email preview data: {result}")
            return jsonify({'error': 'Invalid request data'}), 400
        
        user_message = result['message']
        user_data = result['user_data']
        
        # Use secure email template rendering
        rendered = template_engine.render_email_template(user_message, user_data)
        
        logger.info("Email template rendered successfully")
        return jsonify({'preview': rendered}), 200
        
    except (SecurityError, TemplateError) as e:
        return handle_template_error(e, "email template rendering")
    except Exception as e:
        return handle_template_error(e, "email template rendering")

@template_bp.route('/flask-render', methods=['POST'])
# @limiter.limit("5 per minute")  # Uncomment when Flask-Limiter is configured
def flask_template_render():
    """Securely render template using sandboxed Jinja2 environment"""
    try:
        # Get and validate request data
        data = request.get_json()
        is_valid, result = validate_request_data(data, template_render_schema)
        
        if not is_valid:
            logger.warning(f"Invalid Flask template data: {result}")
            return jsonify({'error': 'Invalid request data'}), 400
        
        template_string = result['template']
        context = result['context']
        
        # Use secure template engine instead of render_template_string
        rendered = template_engine.render_template_safe(template_string, context)
        
        logger.info("Flask template rendered successfully")
        return jsonify({'rendered': rendered}), 200
        
    except (SecurityError, TemplateError) as e:
        return handle_template_error(e, "Flask template rendering")
    except Exception as e:
        return handle_template_error(e, "Flask template rendering")

@template_bp.route('/load-template', methods=['POST'])
# @limiter.limit("10 per minute")  # Uncomment when Flask-Limiter is configured
def load_template():
    """Securely load and render template file"""
    try:
        data = request.get_json()
        
        # Validate template name
        template_name = data.get('template_name', '').strip()
        if not template_name:
            return jsonify({'error': 'Template name is required'}), 400
        
        if len(template_name) > 100:
            return jsonify({'error': 'Template name too long'}), 400
        
        # Validate context
        context = data.get('context', {})
        if not isinstance(context, dict):
            return jsonify({'error': 'Context must be a dictionary'}), 400
        
        # Load and render template securely
        rendered = template_engine.load_and_render_template(template_name, context)
        
        logger.info(f"Template file '{template_name}' rendered successfully")
        return jsonify({'rendered': rendered}), 200
        
    except (SecurityError, TemplateError) as e:
        return handle_template_error(e, "template file loading")
    except Exception as e:
        return handle_template_error(e, "template file loading")

@template_bp.errorhandler(400)
def bad_request(error):
    """Handle bad request errors"""
    return jsonify({'error': 'Bad request'}), 400

@template_bp.errorhandler(429)
def ratelimit_handler(error):
    """Handle rate limit errors"""
    return jsonify({'error': 'Rate limit exceeded. Please try again later.'}), 429

@template_bp.errorhandler(500)
def internal_error(error):
    """Handle internal server errors"""
    logger.error(f"Internal server error: {error}")
    return jsonify({'error': 'Internal server error'}), 500
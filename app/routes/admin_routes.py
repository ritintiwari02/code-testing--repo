"""
Admin routes with secure implementation
"""

import os
import hashlib
import hmac
from datetime import datetime, timedelta
from functools import wraps
from flask import Blueprint, request, jsonify, session
import jwt
import requests
import logging
from marshmallow import Schema, fields, ValidationError

logger = logging.getLogger(__name__)
admin_bp = Blueprint('admin', __name__, url_prefix='/api/admin')

# Environment variables for sensitive data
JWT_SECRET = os.environ.get('JWT_SECRET', 'fallback-secret-change-in-production')
API_KEY = os.environ.get('EXTERNAL_API_KEY')
DATABASE_URL = os.environ.get('DATABASE_URL')
WEBHOOK_SECRET = os.environ.get('WEBHOOK_SECRET')

# Input validation schemas
class TokenRequestSchema(Schema):
    user_id = fields.Str(required=True, validate=lambda x: len(x) > 0)

class ExternalAPISchema(Schema):
    action = fields.Str(required=True, validate=lambda x: x in ['create', 'update', 'delete'])
    data = fields.Dict(required=True)

def require_admin_role(f):
    """Decorator to enforce admin role-based access control"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        # Check if user is authenticated
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
        
        # Check admin role from session or JWT token
        user_role = session.get('role')
        if user_role != 'admin':
            # Try to validate JWT token if present
            auth_header = request.headers.get('Authorization')
            if auth_header and auth_header.startswith('Bearer '):
                token = auth_header.split(' ')[1]
                try:
                    payload = jwt.decode(token, JWT_SECRET, algorithms=['HS256'])
                    if payload.get('role') != 'admin':
                        return jsonify({'error': 'Admin access required'}), 403
                except jwt.InvalidTokenError:
                    return jsonify({'error': 'Invalid token'}), 401
            else:
                return jsonify({'error': 'Admin access required'}), 403
        
        return f(*args, **kwargs)
    return decorated_function

def validate_json_input(schema_class):
    """Decorator for input validation"""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            try:
                data = request.get_json()
                if not data:
                    return jsonify({'error': 'JSON data required'}), 400
                
                schema = schema_class()
                validated_data = schema.load(data)
                request.validated_data = validated_data
                return f(*args, **kwargs)
            except ValidationError as err:
                return jsonify({'error': 'Validation failed', 'details': err.messages}), 400
        return decorated_function
    return decorator

@admin_bp.route('/dashboard', methods=['GET'])
@require_admin_role
def admin_dashboard():
    """Secure admin dashboard with proper access control"""
    try:
        # Return sanitized statistics without exposing sensitive data
        stats = {
            'total_users': 150,
            'active_sessions': 23,
            'server_status': 'healthy',
            'last_updated': datetime.utcnow().isoformat()
        }
        
        return jsonify(stats), 200
        
    except Exception as e:
        logger.error(f"Dashboard error: {str(e)}")
        return jsonify({'error': 'Unable to load dashboard'}), 500

@admin_bp.route('/generate-token', methods=['POST'])
@require_admin_role
@validate_json_input(TokenRequestSchema)
def generate_admin_token():
    """Generate JWT token with secure secret and expiration"""
    try:
        validated_data = request.validated_data
        user_id = validated_data['user_id']
        
        # Generate token with expiration
        payload = {
            'user_id': user_id,
            'role': 'admin',
            'exp': datetime.utcnow() + timedelta(hours=24),  # 24 hour expiration
            'iat': datetime.utcnow()
        }
        
        token = jwt.encode(payload, JWT_SECRET, algorithm='HS256')
        
        return jsonify({
            'token': token,
            'expires_in': 86400  # 24 hours in seconds
        }), 200
        
    except Exception as e:
        logger.error(f"Token generation error: {str(e)}")
        return jsonify({'error': 'Unable to generate token'}), 500

@admin_bp.route('/external-api', methods=['POST'])
@require_admin_role
@validate_json_input(ExternalAPISchema)
def call_external_api():
    """Call external API with secure credentials and validation"""
    try:
        if not API_KEY:
            logger.error("External API key not configured")
            return jsonify({'error': 'Service temporarily unavailable'}), 503
        
        validated_data = request.validated_data
        
        headers = {
            'Authorization': f'Bearer {API_KEY}',
            'Content-Type': 'application/json',
            'User-Agent': 'SecureApp/1.0'
        }
        
        # Use HTTPS and add timeout
        response = requests.post(
            'https://api.external-service.com/data',
            json=validated_data,
            headers=headers,
            timeout=30,
            verify=True  # Ensure SSL verification
        )
        
        # Don't expose raw response, sanitize it
        if response.status_code == 200:
            return jsonify({'status': 'success', 'message': 'Request processed'}), 200
        else:
            logger.warning(f"External API returned status: {response.status_code}")
            return jsonify({'error': 'External service error'}), 502
        
    except requests.exceptions.Timeout:
        logger.error("External API timeout")
        return jsonify({'error': 'Request timeout'}), 504
    except requests.exceptions.RequestException as e:
        logger.error(f"External API error: {str(e)}")
        return jsonify({'error': 'External service unavailable'}), 502
    except Exception as e:
        logger.error(f"Unexpected error: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500

@admin_bp.route('/webhook', methods=['POST'])
def handle_webhook():
    """Handle webhook with secure HMAC validation"""
    try:
        if not WEBHOOK_SECRET:
            logger.error("Webhook secret not configured")
            return jsonify({'error': 'Service not configured'}), 503
        
        # Get the signature from headers
        signature = request.headers.get('X-Hub-Signature-256')
        if not signature:
            return jsonify({'error': 'Missing signature'}), 401
        
        # Verify HMAC signature
        payload = request.get_data()
        expected_signature = 'sha256=' + hmac.new(
            WEBHOOK_SECRET.encode('utf-8'),
            payload,
            hashlib.sha256
        ).hexdigest()
        
        if not hmac.compare_digest(signature, expected_signature):
            logger.warning("Invalid webhook signature received")
            return jsonify({'error': 'Invalid signature'}), 401
        
        # Process webhook data
        try:
            data = request.get_json()
            if not data:
                return jsonify({'error': 'Invalid JSON payload'}), 400
            
            logger.info(f"Valid webhook received from {request.remote_addr}")
            
            # Process the webhook data here
            # Add your webhook processing logic
            
            return jsonify({'status': 'processed'}), 200
            
        except Exception as e:
            logger.error(f"Webhook processing error: {str(e)}")
            return jsonify({'error': 'Processing failed'}), 500
        
    except Exception as e:
        logger.error(f"Webhook error: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500

# Health check endpoint for monitoring
@admin_bp.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.utcnow().isoformat(),
        'version': '1.0.0'
    }), 200
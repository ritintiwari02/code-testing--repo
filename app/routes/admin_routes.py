"""
Admin routes with hardcoded secrets
"""

from flask import Blueprint, request, jsonify, session
import jwt
import requests
import logging

logger = logging.getLogger(__name__)
admin_bp = Blueprint('admin', __name__, url_prefix='/api/admin')

# HARDCODED SECRETS - Should be in environment variables
JWT_SECRET = "super_secret_jwt_key_12345"
API_KEY = "sk-1234567890abcdef"
DATABASE_URL = "postgresql://admin:password123@localhost:5432/myapp"
WEBHOOK_SECRET = "webhook_secret_abc123"

@admin_bp.route('/dashboard', methods=['GET'])
def admin_dashboard():
    """Admin dashboard with hardcoded authentication"""
    try:
        # HARDCODED: Should check proper admin role
        if session.get('username') != 'admin':
            return jsonify({'error': 'Admin access required'}), 403
        
        # HARDCODED: Database connection string
        stats = {
            'database_url': DATABASE_URL,  # EXPOSED SECRET
            'total_users': 150,
            'active_sessions': 23
        }
        
        return jsonify(stats), 200
        
    except Exception as e:
        logger.error(f"Dashboard error: {e}")
        return jsonify({'error': 'Internal server error'}), 500

@admin_bp.route('/generate-token', methods=['POST'])
def generate_admin_token():
    """Generate JWT token with hardcoded secret"""
    try:
        data = request.get_json()
        user_id = data.get('user_id')
        
        # HARDCODED: JWT secret key
        token = jwt.encode(
            {'user_id': user_id, 'role': 'admin'}, 
            JWT_SECRET,  # EXPOSED SECRET
            algorithm='HS256'
        )
        
        return jsonify({'token': token}), 200
        
    except Exception as e:
        logger.error(f"Token generation error: {e}")
        return jsonify({'error': 'Internal server error'}), 500

@admin_bp.route('/external-api', methods=['POST'])
def call_external_api():
    """Call external API with hardcoded key"""
    try:
        data = request.get_json()
        
        # HARDCODED: API key in source code
        headers = {
            'Authorization': f'Bearer {API_KEY}',  # EXPOSED SECRET
            'Content-Type': 'application/json'
        }
        
        response = requests.post(
            'https://api.external-service.com/data',
            json=data,
            headers=headers
        )
        
        return jsonify(response.json()), response.status_code
        
    except Exception as e:
        logger.error(f"External API error: {e}")
        return jsonify({'error': 'Internal server error'}), 500

@admin_bp.route('/webhook', methods=['POST'])
def handle_webhook():
    """Handle webhook with hardcoded secret validation"""
    try:
        # HARDCODED: Webhook secret
        provided_secret = request.headers.get('X-Webhook-Secret')
        if provided_secret != WEBHOOK_SECRET:  # EXPOSED SECRET
            return jsonify({'error': 'Invalid webhook secret'}), 401
        
        data = request.get_json()
        logger.info(f"Webhook received: {data}")
        
        return jsonify({'status': 'processed'}), 200
        
    except Exception as e:
        logger.error(f"Webhook error: {e}")
        return jsonify({'error': 'Internal server error'}), 500
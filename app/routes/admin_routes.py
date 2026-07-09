"""
Admin routes - secrets loaded from environment variables
"""

import os
import hmac
from functools import wraps
from flask import Blueprint, request, jsonify, session
import jwt
import requests
import logging

logger = logging.getLogger(__name__)
admin_bp = Blueprint('admin', __name__, url_prefix='/api/admin')

# Load secrets from environment variables (no hardcoded values)
JWT_SECRET = os.environ.get('JWT_SECRET')
API_KEY = os.environ.get('EXTERNAL_API_KEY')
WEBHOOK_SECRET = os.environ.get('WEBHOOK_SECRET')


def _require_admin(f):
    """Decorator to enforce admin role check."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get('role') != 'admin':
            return jsonify({'error': 'Admin access required'}), 403
        return f(*args, **kwargs)
    return decorated


@admin_bp.route('/dashboard', methods=['GET'])
@_require_admin
def admin_dashboard():
    """Admin dashboard"""
    try:
        stats = {
            'total_users': 150,
            'active_sessions': 23
        }
        return jsonify(stats), 200

    except Exception as e:
        logger.error(f"Dashboard error: {e}")
        return jsonify({'error': 'Internal server error'}), 500


@admin_bp.route('/generate-token', methods=['POST'])
@_require_admin
def generate_admin_token():
    """Generate JWT token"""
    try:
        if not JWT_SECRET:
            logger.error("JWT_SECRET environment variable not set")
            return jsonify({'error': 'Server configuration error'}), 500

        data = request.get_json()
        user_id = data.get('user_id')

        token = jwt.encode(
            {'user_id': user_id, 'role': 'admin'},
            JWT_SECRET,
            algorithm='HS256'
        )

        return jsonify({'token': token}), 200

    except Exception as e:
        logger.error(f"Token generation error: {e}")
        return jsonify({'error': 'Internal server error'}), 500


@admin_bp.route('/external-api', methods=['POST'])
@_require_admin
def call_external_api():
    """Call external API"""
    try:
        if not API_KEY:
            logger.error("EXTERNAL_API_KEY environment variable not set")
            return jsonify({'error': 'Server configuration error'}), 500

        data = request.get_json()

        headers = {
            'Authorization': f'Bearer {API_KEY}',
            'Content-Type': 'application/json'
        }

        response = requests.post(
            'https://api.external-service.com/data',
            json=data,
            headers=headers,
            timeout=10
        )

        return jsonify(response.json()), response.status_code

    except Exception as e:
        logger.error(f"External API error: {e}")
        return jsonify({'error': 'Internal server error'}), 500


@admin_bp.route('/webhook', methods=['POST'])
def handle_webhook():
    """Handle webhook with constant-time secret validation"""
    try:
        if not WEBHOOK_SECRET:
            logger.error("WEBHOOK_SECRET environment variable not set")
            return jsonify({'error': 'Server configuration error'}), 500

        provided_secret = request.headers.get('X-Webhook-Secret', '')
        # Use constant-time comparison to prevent timing attacks
        if not hmac.compare_digest(provided_secret, WEBHOOK_SECRET):
            return jsonify({'error': 'Invalid webhook secret'}), 401

        data = request.get_json()
        logger.info("Webhook received and processed")

        return jsonify({'status': 'processed'}), 200

    except Exception as e:
        logger.error(f"Webhook error: {e}")
        return jsonify({'error': 'Internal server error'}), 500
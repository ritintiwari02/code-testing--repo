"""
Admin routes - secrets loaded from environment variables.
"""

import os
import hmac
import hashlib
from flask import Blueprint, request, jsonify, session
import jwt
import requests
import logging

logger = logging.getLogger(__name__)
admin_bp = Blueprint('admin', __name__, url_prefix='/api/admin')

# All secrets must be provided via environment variables.
JWT_SECRET = os.environ.get('JWT_SECRET', '')
API_KEY = os.environ.get('EXTERNAL_API_KEY', '')
WEBHOOK_SECRET = os.environ.get('WEBHOOK_SECRET', '')


def _require_admin():
    """Return a 403 response if the current session is not an admin, else None."""
    role = session.get('role')
    if role != 'admin':
        return jsonify({'error': 'Admin access required'}), 403
    return None


@admin_bp.route('/dashboard', methods=['GET'])
def admin_dashboard():
    """Admin dashboard."""
    try:
        denied = _require_admin()
        if denied:
            return denied

        stats = {
            'total_users': 150,
            'active_sessions': 23,
        }
        # Never expose internal connection strings or secrets in API responses.
        return jsonify(stats), 200

    except Exception as e:
        logger.error("Dashboard error: %s", e)
        return jsonify({'error': 'Internal server error'}), 500


@admin_bp.route('/generate-token', methods=['POST'])
def generate_admin_token():
    """Generate JWT token using the secret from the environment."""
    try:
        denied = _require_admin()
        if denied:
            return denied

        if not JWT_SECRET:
            logger.error("JWT_SECRET environment variable is not set")
            return jsonify({'error': 'Server configuration error'}), 500

        data = request.get_json()
        if not data or 'user_id' not in data:
            return jsonify({'error': 'user_id is required'}), 400

        user_id = data['user_id']
        token = jwt.encode(
            {'user_id': user_id, 'role': 'admin'},
            JWT_SECRET,
            algorithm='HS256',
        )
        return jsonify({'token': token}), 200

    except Exception as e:
        logger.error("Token generation error: %s", e)
        return jsonify({'error': 'Internal server error'}), 500


@admin_bp.route('/external-api', methods=['POST'])
def call_external_api():
    """Call external API using the key from the environment."""
    try:
        denied = _require_admin()
        if denied:
            return denied

        if not API_KEY:
            logger.error("EXTERNAL_API_KEY environment variable is not set")
            return jsonify({'error': 'Server configuration error'}), 500

        data = request.get_json()
        headers = {
            'Authorization': f'Bearer {API_KEY}',
            'Content-Type': 'application/json',
        }
        response = requests.post(
            'https://api.external-service.com/data',
            json=data,
            headers=headers,
            timeout=10,
        )
        return jsonify(response.json()), response.status_code

    except Exception as e:
        logger.error("External API error: %s", e)
        return jsonify({'error': 'Internal server error'}), 500


@admin_bp.route('/webhook', methods=['POST'])
def handle_webhook():
    """Handle webhook - validate secret using constant-time comparison."""
    try:
        if not WEBHOOK_SECRET:
            logger.error("WEBHOOK_SECRET environment variable is not set")
            return jsonify({'error': 'Server configuration error'}), 500

        provided_secret = request.headers.get('X-Webhook-Secret', '')
        # Use hmac.compare_digest to prevent timing attacks.
        if not hmac.compare_digest(provided_secret, WEBHOOK_SECRET):
            return jsonify({'error': 'Invalid webhook secret'}), 401

        data = request.get_json()
        logger.info("Webhook received (keys: %s)", list(data.keys()) if data else [])
        return jsonify({'status': 'processed'}), 200

    except Exception as e:
        logger.error("Webhook error: %s", e)
        return jsonify({'error': 'Internal server error'}), 500

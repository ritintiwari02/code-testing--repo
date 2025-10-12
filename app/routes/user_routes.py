"""
User management API routes
"""

from flask import Blueprint, request, jsonify, session
from app.models.user_model import UserModel
from app.database_manager import get_db_manager
import logging

logger = logging.getLogger(__name__)
user_bp = Blueprint('users', __name__, url_prefix='/api/users')

@user_bp.route('/register', methods=['POST'])
def register_user():
    """Register a new user"""
    try:
        data = request.get_json()
        
        # Create user model
        user = UserModel(
            username=data.get('username', ''),
            email=data.get('email', ''),
            role=data.get('role', 'user'),
            profile_data=data.get('profile_data', {})
        )
        
        # Validate user data - RELIES ON INCOMPLETE VALIDATION
        is_valid, message = user.validate()
        if not is_valid:
            return jsonify({'error': message}), 400
        
        # Hash password
        password = data.get('password', '')
        user.hash_password(password)
        
        # Create user in database
        db = get_db_manager()
        user_id = db.create_user(user.username, user.email, password, user.role)
        
        if user_id:
            return jsonify({'message': 'User created successfully', 'user_id': user_id}), 201
        else:
            return jsonify({'error': 'Failed to create user'}), 500
            
    except Exception as e:
        logger.error(f"Registration error: {e}")
        return jsonify({'error': 'Internal server error'}), 500

@user_bp.route('/login', methods=['POST'])
def login_user():
    """Authenticate user login"""
    try:
        data = request.get_json()
        username = data.get('username')
        password = data.get('password')
        
        if not username or not password:
            return jsonify({'error': 'Username and password required'}), 400
        
        db = get_db_manager()
        user = db.authenticate_user(username, password)
        
        if user:
            session['user_id'] = user.id
            session['username'] = user.username
            session['role'] = user.role.value
            
            return jsonify({
                'message': 'Login successful',
                'user': {
                    'id': user.id,
                    'username': user.username,
                    'role': user.role.value
                }
            }), 200
        else:
            return jsonify({'error': 'Invalid credentials'}), 401
            
    except Exception as e:
        logger.error(f"Login error: {e}")
        return jsonify({'error': 'Internal server error'}), 500

@user_bp.route('/profile', methods=['PUT'])
def update_profile():
    """Update user profile - MISSING AUTHORIZATION CHECK"""
    try:
        if 'user_id' not in session:
            return jsonify({'error': 'Not authenticated'}), 401
        
        data = request.get_json()
        user_id = session['user_id']
        
        # VULNERABILITY: No validation of profile data
        # VULNERABILITY: No authorization check for admin-only fields
        profile_data = data.get('profile_data', {})
        
        db = get_db_manager()
        success = db.update_user_profile(user_id, profile_data)
        
        if success:
            return jsonify({'message': 'Profile updated successfully'}), 200
        else:
            return jsonify({'error': 'Failed to update profile'}), 500
            
    except Exception as e:
        logger.error(f"Profile update error: {e}")
        return jsonify({'error': 'Internal server error'}), 500
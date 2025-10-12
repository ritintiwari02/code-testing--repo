"""
User management API routes with comprehensive security improvements
"""

from flask import Blueprint, request, jsonify, session, current_app
from marshmallow import Schema, fields, ValidationError, validate
from functools import wraps
import logging
import time
import re
from datetime import datetime, timedelta
from typing import Dict, Any, Optional
import secrets
import hashlib
import bcrypt

from app.models.user_model import UserModel
from app.database_manager import get_db_manager

# Configure secure logging
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

# Security logger for authentication events
security_logger = logging.getLogger('security')

# Rate limiting storage (in production, use Redis)
_rate_limit_storage = {}
_rate_limit_lock = {}

user_bp = Blueprint('users', __name__, url_prefix='/api/users')

# ============================================================================
# SECURITY SCHEMAS FOR INPUT VALIDATION
# ============================================================================

class UserRegistrationSchema(Schema):
    """Comprehensive validation schema for user registration"""
    username = fields.Str(
        required=True,
        validate=[
            validate.Length(min=3, max=30),
            validate.Regexp(
                r'^[a-zA-Z0-9_]+$',
                error="Username can only contain letters, numbers, and underscores"
            )
        ]
    )
    email = fields.Email(
        required=True,
        validate=validate.Length(max=254)  # RFC 5321 limit
    )
    password = fields.Str(
        required=True,
        validate=validate.Length(min=8, max=128)
    )
    role = fields.Str(
        missing='user',
        validate=validate.OneOf(['user', 'admin', 'moderator', 'guest'])
    )
    profile_data = fields.Dict(
        missing=dict,
        validate=validate.Length(max=50)  # Limit number of profile fields
    )

class UserLoginSchema(Schema):
    """Validation schema for user login"""
    username = fields.Str(
        required=True,
        validate=validate.Length(min=1, max=30)
    )
    password = fields.Str(
        required=True,
        validate=validate.Length(min=1, max=128)
    )

class ProfileUpdateSchema(Schema):
    """Validation schema for profile updates"""
    profile_data = fields.Dict(
        required=True,
        validate=validate.Length(max=20)
    )
    
    # Admin-only fields that require special authorization
    role = fields.Str(
        validate=validate.OneOf(['user', 'admin', 'moderator', 'guest'])
    )
    is_active = fields.Bool()

# ============================================================================
# SECURITY DECORATORS AND UTILITIES
# ============================================================================

def rate_limit(max_requests: int = 5, window_seconds: int = 60, key_func=None):
    """
    Rate limiting decorator with sliding window
    """
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            # Generate rate limit key
            if key_func:
                key = key_func()
            else:
                key = f"{request.remote_addr}:{f.__name__}"
            
            current_time = time.time()
            
            # Initialize storage for this key if needed
            if key not in _rate_limit_storage:
                _rate_limit_storage[key] = []
            
            # Clean old entries
            _rate_limit_storage[key] = [
                timestamp for timestamp in _rate_limit_storage[key]
                if current_time - timestamp < window_seconds
            ]
            
            # Check rate limit
            if len(_rate_limit_storage[key]) >= max_requests:
                security_logger.warning(f"Rate limit exceeded for key: {key}")
                return jsonify({
                    'error': 'Too many requests. Please try again later.',
                    'retry_after': window_seconds
                }), 429
            
            # Record this request
            _rate_limit_storage[key].append(current_time)
            
            return f(*args, **kwargs)
        return decorated_function
    return decorator

def require_auth(f):
    """Authentication required decorator"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
        
        # Validate session integrity
        if not _validate_session():
            session.clear()
            return jsonify({'error': 'Invalid session. Please log in again.'}), 401
            
        return f(*args, **kwargs)
    return decorated_function

def require_admin(f):
    """Admin authorization required decorator"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
        
        if session.get('role') != 'admin':
            security_logger.warning(f"Unauthorized admin access attempt by user {session.get('user_id')}")
            return jsonify({'error': 'Admin privileges required'}), 403
            
        return f(*args, **kwargs)
    return decorated_function

def validate_json_input(schema_class):
    """Decorator for JSON input validation using marshmallow"""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            try:
                if not request.is_json:
                    return jsonify({'error': 'Content-Type must be application/json'}), 400
                
                data = request.get_json()
                if data is None:
                    return jsonify({'error': 'Invalid JSON payload'}), 400
                
                # Validate using schema
                schema = schema_class()
                validated_data = schema.load(data)
                
                # Add validated data to request context
                request.validated_data = validated_data
                
                return f(*args, **kwargs)
                
            except ValidationError as e:
                logger.info(f"Validation error in {f.__name__}: {e.messages}")
                return jsonify({
                    'error': 'Validation failed',
                    'details': e.messages
                }), 400
            except Exception as e:
                logger.error(f"Unexpected error in validation: {str(e)}")
                return jsonify({'error': 'Invalid request format'}), 400
                
        return decorated_function
    return decorator

def _validate_session() -> bool:
    """Validate session integrity and freshness"""
    try:
        # Check session age
        if 'created_at' in session:
            session_age = time.time() - session['created_at']
            if session_age > current_app.config.get('PERMANENT_SESSION_LIFETIME', 3600):
                return False
        
        # Validate required session fields
        required_fields = ['user_id', 'username', 'role']
        for field in required_fields:
            if field not in session:
                return False
        
        return True
    except Exception:
        return False

def _sanitize_error_message(error: Exception) -> str:
    """Sanitize error messages to prevent information disclosure"""
    # Log the full error for debugging
    logger.error(f"Internal error: {str(error)}", exc_info=True)
    
    # Return generic message to client
    return "An internal error occurred. Please try again later."

def _validate_password_strength(password: str) -> tuple[bool, str]:
    """Validate password strength according to security policy"""
    if len(password) < 8:
        return False, "Password must be at least 8 characters long"
    
    if len(password) > 128:
        return False, "Password must not exceed 128 characters"
    
    # Check for complexity requirements
    has_upper = bool(re.search(r'[A-Z]', password))
    has_lower = bool(re.search(r'[a-z]', password))
    has_digit = bool(re.search(r'\d', password))
    has_special = bool(re.search(r'[!@#$%^&*(),.?":{}|<>]', password))
    
    complexity_count = sum([has_upper, has_lower, has_digit, has_special])
    
    if complexity_count < 3:
        return False, "Password must contain at least 3 of: uppercase, lowercase, digits, special characters"
    
    return True, "Password meets security requirements"

def _hash_password(password: str) -> str:
    """Securely hash password using bcrypt"""
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

def _verify_password(password: str, hashed: str) -> bool:
    """Verify password against hash"""
    try:
        return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))
    except Exception:
        return False

# ============================================================================
# SECURE SESSION MANAGEMENT
# ============================================================================

def _create_secure_session(user_data: Dict[str, Any]) -> None:
    """Create a secure session with proper configuration"""
    # Clear any existing session data
    session.clear()
    
    # Set session data
    session['user_id'] = user_data['id']
    session['username'] = user_data['username']
    session['role'] = user_data.get('role', 'user')
    session['created_at'] = time.time()
    session['last_activity'] = time.time()
    
    # Generate session token for additional security
    session['session_token'] = secrets.token_urlsafe(32)
    
    # Make session permanent with configured timeout
    session.permanent = True
    
    security_logger.info(f"Secure session created for user {user_data['username']} (ID: {user_data['id']})")

def _update_session_activity() -> None:
    """Update session activity timestamp"""
    if 'user_id' in session:
        session['last_activity'] = time.time()

# ============================================================================
# API ROUTES WITH COMPREHENSIVE SECURITY
# ============================================================================

@user_bp.route('/register', methods=['POST'])
@rate_limit(max_requests=3, window_seconds=300)  # 3 attempts per 5 minutes
@validate_json_input(UserRegistrationSchema)
def register():
    """
    User registration endpoint with comprehensive security validation
    """
    try:
        data = request.validated_data
        
        # Additional password strength validation
        is_strong, message = _validate_password_strength(data['password'])
        if not is_strong:
            return jsonify({'error': message}), 400
        
        # Check if user already exists
        db_manager = get_db_manager()
        existing_user = db_manager.get_user_by_username(data['username'])
        if existing_user:
            security_logger.warning(f"Registration attempt with existing username: {data['username']}")
            return jsonify({'error': 'Username already exists'}), 409
        
        existing_email = db_manager.get_user_by_email(data['email'])
        if existing_email:
            security_logger.warning(f"Registration attempt with existing email: {data['email']}")
            return jsonify({'error': 'Email already registered'}), 409
        
        # Hash password securely
        hashed_password = _hash_password(data['password'])
        
        # Create user with validated data
        user_data = {
            'username': data['username'],
            'email': data['email'],
            'password_hash': hashed_password,
            'role': data['role'],
            'profile_data': data['profile_data'],
            'is_active': True,
            'created_at': datetime.utcnow(),
            'last_login': None
        }
        
        user_id = db_manager.create_user(user_data)
        
        security_logger.info(f"New user registered: {data['username']} (ID: {user_id})")
        
        return jsonify({
            'message': 'User registered successfully',
            'user_id': user_id
        }), 201
        
    except Exception as e:
        error_message = _sanitize_error_message(e)
        return jsonify({'error': error_message}), 500

@user_bp.route('/login', methods=['POST'])
@rate_limit(max_requests=5, window_seconds=300)  # 5 attempts per 5 minutes
@validate_json_input(UserLoginSchema)
def login():
    """
    User login endpoint with secure authentication
    """
    try:
        data = request.validated_data
        
        # Get user from database
        db_manager = get_db_manager()
        user = db_manager.get_user_by_username(data['username'])
        
        if not user or not _verify_password(data['password'], user.get('password_hash', '')):
            security_logger.warning(f"Failed login attempt for username: {data['username']} from IP: {request.remote_addr}")
            # Use generic error message to prevent username enumeration
            return jsonify({'error': 'Invalid credentials'}), 401
        
        # Check if user is active
        if not user.get('is_active', False):
            security_logger.warning(f"Login attempt for inactive user: {data['username']}")
            return jsonify({'error': 'Account is disabled'}), 403
        
        # Update last login timestamp
        db_manager.update_user_last_login(user['id'])
        
        # Create secure session
        _create_secure_session(user)
        
        security_logger.info(f"Successful login for user: {data['username']} (ID: {user['id']})")
        
        return jsonify({
            'message': 'Login successful',
            'user': {
                'id': user['id'],
                'username': user['username'],
                'role': user['role'],
                'email': user['email']
            }
        }), 200
        
    except Exception as e:
        error_message = _sanitize_error_message(e)
        return jsonify({'error': error_message}), 500

@user_bp.route('/logout', methods=['POST'])
@require_auth
def logout():
    """
    User logout endpoint with secure session cleanup
    """
    try:
        user_id = session.get('user_id')
        username = session.get('username')
        
        # Clear session
        session.clear()
        
        security_logger.info(f"User logged out: {username} (ID: {user_id})")
        
        return jsonify({'message': 'Logout successful'}), 200
        
    except Exception as e:
        error_message = _sanitize_error_message(e)
        return jsonify({'error': error_message}), 500

@user_bp.route('/profile', methods=['GET'])
@require_auth
def get_profile():
    """
    Get user profile with secure data filtering
    """
    try:
        _update_session_activity()
        
        user_id = session['user_id']
        db_manager = get_db_manager()
        user = db_manager.get_user_by_id(user_id)
        
        if not user:
            return jsonify({'error': 'User not found'}), 404
        
        # Return sanitized user data (exclude sensitive fields)
        profile_data = {
            'id': user['id'],
            'username': user['username'],
            'email': user['email'],
            'role': user['role'],
            'profile_data': user.get('profile_data', {}),
            'is_active': user.get('is_active', False),
            'created_at': user.get('created_at'),
            'last_login': user.get('last_login')
        }
        
        return jsonify({'profile': profile_data}), 200
        
    except Exception as e:
        error_message = _sanitize_error_message(e)
        return jsonify({'error': error_message}), 500

@user_bp.route('/profile', methods=['PUT'])
@require_auth
@validate_json_input(ProfileUpdateSchema)
def update_profile():
    """
    Update user profile with proper authorization checks
    """
    try:
        _update_session_activity()
        
        data = request.validated_data
        user_id = session['user_id']
        user_role = session['role']
        
        # Check for admin-only fields
        admin_only_fields = ['role', 'is_active']
        has_admin_fields = any(field in data for field in admin_only_fields)
        
        if has_admin_fields and user_role != 'admin':
            security_logger.warning(f"Non-admin user {user_id} attempted to modify admin-only fields")
            return jsonify({'error': 'Insufficient privileges to modify these fields'}), 403
        
        # Prepare update data
        update_data = {}
        
        # Always allow profile_data updates
        if 'profile_data' in data:
            # Validate profile data content
            profile_data = data['profile_data']
            if not isinstance(profile_data, dict):
                return jsonify({'error': 'Profile data must be a dictionary'}), 400
            
            # Sanitize profile data keys and values
            sanitized_profile = {}
            for key, value in profile_data.items():
                if isinstance(key, str) and len(key) <= 50 and isinstance(value, (str, int, float, bool)):
                    if isinstance(value, str) and len(value) <= 500:
                        sanitized_profile[key] = value
                    elif not isinstance(value, str):
                        sanitized_profile[key] = value
            
            update_data['profile_data'] = sanitized_profile
        
        # Admin-only field updates
        if user_role == 'admin':
            if 'role' in data:
                update_data['role'] = data['role']
            if 'is_active' in data:
                update_data['is_active'] = data['is_active']
        
        # Update user in database
        db_manager = get_db_manager()
        success = db_manager.update_user(user_id, update_data)
        
        if not success:
            return jsonify({'error': 'Failed to update profile'}), 500
        
        # Update session if role changed
        if 'role' in update_data:
            session['role'] = update_data['role']
        
        security_logger.info(f"Profile updated for user {user_id} by user {session['user_id']}")
        
        return jsonify({'message': 'Profile updated successfully'}), 200
        
    except Exception as e:
        error_message = _sanitize_error_message(e)
        return jsonify({'error': error_message}), 500

@user_bp.route('/users', methods=['GET'])
@require_admin
def list_users():
    """
    List all users (admin only) with secure data filtering
    """
    try:
        _update_session_activity()
        
        db_manager = get_db_manager()
        users = db_manager.get_all_users()
        
        # Filter sensitive data
        safe_users = []
        for user in users:
            safe_user = {
                'id': user['id'],
                'username': user['username'],
                'email': user['email'],
                'role': user['role'],
                'is_active': user.get('is_active', False),
                'created_at': user.get('created_at'),
                'last_login': user.get('last_login')
            }
            safe_users.append(safe_user)
        
        return jsonify({'users': safe_users}), 200
        
    except Exception as e:
        error_message = _sanitize_error_message(e)
        return jsonify({'error': error_message}), 500

@user_bp.route('/users/<int:user_id>', methods=['DELETE'])
@require_admin
def delete_user(user_id: int):
    """
    Delete user (admin only) with proper authorization
    """
    try:
        _update_session_activity()
        
        # Prevent admin from deleting themselves
        if user_id == session['user_id']:
            return jsonify({'error': 'Cannot delete your own account'}), 400
        
        db_manager = get_db_manager()
        
        # Check if user exists
        user = db_manager.get_user_by_id(user_id)
        if not user:
            return jsonify({'error': 'User not found'}), 404
        
        # Delete user
        success = db_manager.delete_user(user_id)
        if not success:
            return jsonify({'error': 'Failed to delete user'}), 500
        
        security_logger.info(f"User {user_id} deleted by admin {session['user_id']}")
        
        return jsonify({'message': 'User deleted successfully'}), 200
        
    except Exception as e:
        error_message = _sanitize_error_message(e)
        return jsonify({'error': error_message}), 500

# ============================================================================
# SESSION VALIDATION ENDPOINT
# ============================================================================

@user_bp.route('/validate-session', methods=['GET'])
@require_auth
def validate_session():
    """
    Validate current session and return user info
    """
    try:
        _update_session_activity()
        
        return jsonify({
            'valid': True,
            'user': {
                'id': session['user_id'],
                'username': session['username'],
                'role': session['role']
            }
        }), 200
        
    except Exception as e:
        error_message = _sanitize_error_message(e)
        return jsonify({'error': error_message}), 500
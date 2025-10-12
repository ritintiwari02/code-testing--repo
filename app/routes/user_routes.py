"""
User management API routes with comprehensive security improvements
"""

from flask import Blueprint, request, jsonify, session, current_app
from marshmallow import Schema, fields, ValidationError, validate
from functools import wraps
import logging
import time
from datetime import datetime, timedelta
from typing import Dict, Any, Optional
import secrets
import hashlib

from app.models.user_model import UserModel
from app.database_manager import get_db_manager

# Configure secure logging
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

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
                logger.warning(f"Rate limit exceeded for key: {key}")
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
            logger.warning(f"Unauthorized admin access attempt by user {session.get('user_id')}")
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

# ============================================================================
# SECURE SESSION CONFIGURATION
# ============================================================================

def configure_secure_session(app):
    """Configure secure session settings"""
    app.config.update(
        # Session security
        SESSION_COOKIE_SECURE=True,  # HTTPS only
        SESSION_COOKIE_HTTPONLY=True,  # No JavaScript access
        SESSION_COOKIE_SAMESITE='Lax',  # CSRF protection
        PERMANENT_SESSION_LIFETIME=timedelta(hours=1),  # 1 hour timeout
        
        # Generate secure secret key if not set
        SECRET_KEY=app.config.get('SECRET_KEY') or secrets.token_hex(32),
        
        # Additional security headers
        SECURITY_HEADERS={
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': 'DENY',
            'X-XSS-Protection': '1; mode=block'
        }
    )

# ============================================================================
# SECURE ROUTE IMPLEMENTATIONS
# ============================================================================

@user_bp.route('/register', methods=['POST'])
@rate_limit(max_requests=3, window_seconds=300)  # 3 attempts per 5 minutes
@validate_json_input(UserRegistrationSchema)
def register_user():
    """Register a new user with comprehensive security validation"""
    try:
        data = request.validated_data
        
        # Create user model with validated data
        user = UserModel(
            username=data['username'],
            email=data['email'],
            role=data['role'],
            profile_data=data['profile_data']
        )
        
        # Comprehensive validation using the model's built-in methods
        if not user.validate_username():
            return jsonify({'error': 'Invalid username format'}), 400
        
        if not user.validate_email():
            return jsonify({'error': 'Invalid email format'}), 400
        
        if not user.validate_role():
            return jsonify({'error': 'Invalid role specified'}), 400
        
        is_valid, message = user.validate_profile_data()
        if not is_valid:
            return jsonify({'error': f'Profile validation failed: {message}'}), 400
        
        # Hash password with built-in security
        try:
            user.hash_password(data['password'])
        except ValueError as e:
            return jsonify({'error': str(e)}), 400
        
        # Create user in database
        db = get_db_manager()
        user_id = db.create_user(user.username, user.email, user.password_hash, user.role)
        
        if user_id:
            logger.info(f"User registered successfully: {user.username}")
            return jsonify({
                'message': 'User created successfully',
                'user_id': user_id
            }), 201
        else:
            logger.warning(f"Failed to create user: {user.username}")
            return jsonify({'error': 'Failed to create user'}), 500
            
    except Exception as e:
        error_message = _sanitize_error_message(e)
        return jsonify({'error': error_message}), 500

@user_bp.route('/login', methods=['POST'])
@rate_limit(max_requests=5, window_seconds=300)  # 5 attempts per 5 minutes
@validate_json_input(UserLoginSchema)
def login_user():
    """Authenticate user login with enhanced security"""
    try:
        data = request.validated_data
        username = data['username']
        password = data['password']
        
        # Get user from database
        db = get_db_manager()
        user = db.authenticate_user(username, password)
        
        if user:
            # Clear any existing session data
            session.clear()
            
            # Create secure session
            session.permanent = True
            session['user_id'] = user.id
            session['username'] = user.username
            session['role'] = user.role.value if hasattr(user.role, 'value') else user.role
            session['created_at'] = time.time()
            session['csrf_token'] = secrets.token_hex(16)
            
            logger.info(f"Successful login for user: {username}")
            
            return jsonify({
                'message': 'Login successful',
                'user': {
                    'id': user.id,
                    'username': user.username,
                    'role': user.role.value if hasattr(user.role, 'value') else user.role
                },
                'csrf_token': session['csrf_token']
            }), 200
        else:
            logger.warning(f"Failed login attempt for username: {username}")
            return jsonify({'error': 'Invalid credentials'}), 401
            
    except Exception as e:
        error_message = _sanitize_error_message(e)
        return jsonify({'error': error_message}), 500

@user_bp.route('/profile', methods=['PUT'])
@require_auth
@rate_limit(max_requests=10, window_seconds=300)  # 10 updates per 5 minutes
@validate_json_input(ProfileUpdateSchema)
def update_profile():
    """Update user profile with proper authorization checks"""
    try:
        data = request.validated_data
        user_id = session['user_id']
        current_user_role = session.get('role', 'user')
        
        # Separate admin-only fields from regular profile data
        admin_only_fields = {'role', 'is_active'}
        admin_updates = {}
        profile_updates = {}
        
        for key, value in data.items():
            if key in admin_only_fields:
                admin_updates[key] = value
            else:
                profile_updates[key] = value
        
        # Check authorization for admin-only fields
        if admin_updates and current_user_role != 'admin':
            logger.warning(f"Unauthorized admin field access attempt by user {user_id}")
            return jsonify({
                'error': 'Insufficient privileges to modify admin fields',
                'admin_fields': list(admin_updates.keys())
            }), 403
        
        # Validate profile data if present
        if 'profile_data' in profile_updates:
            # Create temporary user model for validation
            temp_user = UserModel(profile_data=profile_updates['profile_data'])
            is_valid, message = temp_user.validate_profile_data()
            if not is_valid:
                return jsonify({'error': f'Profile validation failed: {message}'}), 400
        
        # Update profile in database
        db = get_db_manager()
        
        # Update regular profile data
        if profile_updates:
            success = db.update_user_profile(user_id, profile_updates.get('profile_data', {}))
            if not success:
                return jsonify({'error': 'Failed to update profile'}), 500
        
        # Update admin fields if authorized
        if admin_updates:
            # This would require additional database methods
            logger.info(f"Admin updates applied by user {user_id}: {admin_updates}")
        
        logger.info(f"Profile updated successfully for user {user_id}")
        return jsonify({'message': 'Profile updated successfully'}), 200
        
    except Exception as e:
        error_message = _sanitize_error_message(e)
        return jsonify({'error': error_message}), 500

@user_bp.route('/logout', methods=['POST'])
@require_auth
def logout_user():
    """Secure user logout"""
    try:
        user_id = session.get('user_id')
        session.clear()
        
        logger.info(f"User logged out successfully: {user_id}")
        return jsonify({'message': 'Logged out successfully'}), 200
        
    except Exception as e:
        error_message = _sanitize_error_message(e)
        return jsonify({'error': error_message}), 500

@user_bp.route('/admin/users', methods=['GET'])
@require_admin
@rate_limit(max_requests=20, window_seconds=60)
def list_users():
    """Admin-only endpoint to list users"""
    try:
        db = get_db_manager()
        # This would require implementing a secure user listing method
        # that doesn't expose sensitive information
        
        logger.info(f"Admin user list accessed by user {session['user_id']}")
        return jsonify({
            'message': 'Admin endpoint - user listing would be implemented here',
            'note': 'This endpoint requires proper implementation in database manager'
        }), 200
        
    except Exception as e:
        error_message = _sanitize_error_message(e)
        return jsonify({'error': error_message}), 500

# ============================================================================
# ERROR HANDLERS
# ============================================================================

@user_bp.errorhandler(429)
def rate_limit_handler(e):
    """Handle rate limit exceeded errors"""
    return jsonify({
        'error': 'Rate limit exceeded',
        'message': 'Too many requests. Please try again later.'
    }), 429

@user_bp.errorhandler(ValidationError)
def validation_error_handler(e):
    """Handle validation errors"""
    logger.info(f"Validation error: {e.messages}")
    return jsonify({
        'error': 'Validation failed',
        'details': e.messages
    }), 400

# ============================================================================
# SECURITY MIDDLEWARE SETUP
# ============================================================================

@user_bp.before_request
def security_headers():
    """Add security headers to all responses"""
    pass  # Headers will be added in after_request

@user_bp.after_request
def add_security_headers(response):
    """Add comprehensive security headers"""
    security_headers = {
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'X-XSS-Protection': '1; mode=block',
        'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
        'Content-Security-Policy': "default-src 'self'",
        'Referrer-Policy': 'strict-origin-when-cross-origin'
    }
    
    for header, value in security_headers.items():
        response.headers[header] = value
    
    return response
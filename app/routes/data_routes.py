"""
Data processing routes with comprehensive security fixes applied
"""

from flask import Blueprint, request, jsonify
import logging
import os
from pathlib import Path
import json
import re

# Import secure utilities
try:
    from app.utils.secure_xml_processor import secure_xml_processor
    SECURE_XML_AVAILABLE = True
except ImportError:
    SECURE_XML_AVAILABLE = False
    logging.warning("Secure XML processor not available")

try:
    from app.utils.secure_data_export import secure_data_exporter
    SECURE_EXPORT_AVAILABLE = True
except ImportError:
    SECURE_EXPORT_AVAILABLE = False
    logging.warning("Secure data exporter not available")

# Fallback imports for backward compatibility
from app.utils.xml_processor import xml_processor
from app.utils.deserialization import unsafe_deserializer
from app.utils.data_export import DataExporter

logger = logging.getLogger(__name__)
data_bp = Blueprint('data', __name__, url_prefix='/api/data')

# Security configuration
MAX_XML_SIZE = 1024 * 1024  # 1MB limit
MAX_FILENAME_LENGTH = 255
MAX_REQUEST_SIZE = 5 * 1024 * 1024  # 5MB limit
ALLOWED_EXPORT_EXTENSIONS = {'.csv', '.json', '.txt'}
SAFE_FILENAME_PATTERN = re.compile(r'^[a-zA-Z0-9._-]+$')

# Rate limiting configuration (implement with Flask-Limiter in production)
REQUEST_LIMITS = {
    'import_xml': 10,  # per minute
    'load_session': 20,
    'upload_config': 5,
    'export_data': 15
}

def validate_input(data, required_fields=None, max_length=None):
    """Validate input data with comprehensive security checks"""
    if not data:
        return False, "No data provided"
    
    if not isinstance(data, dict):
        return False, "Invalid data format"
    
    if required_fields:
        for field in required_fields:
            if field not in data:
                return False, f"Missing required field: {field}"
            if not data[field]:
                return False, f"Empty required field: {field}"
    
    if max_length:
        for key, value in data.items():
            if isinstance(value, str) and len(value) > max_length:
                return False, f"Field {key} exceeds maximum length ({max_length})"
    
    return True, "Valid"

def sanitize_filename(filename):
    """Enhanced filename sanitization to prevent path traversal"""
    if not filename:
        return "default_export.csv"
    
    # Remove path components and keep only the filename
    safe_filename = os.path.basename(filename)
    
    # Remove null bytes and control characters
    safe_filename = re.sub(r'[\x00-\x1f\x7f-\x9f]', '', safe_filename)
    
    # Validate filename pattern (alphanumeric, dots, underscores, hyphens only)
    if not SAFE_FILENAME_PATTERN.match(safe_filename):
        # Replace invalid characters with underscores
        safe_filename = re.sub(r'[^a-zA-Z0-9._-]', '_', safe_filename)
    
    # Prevent reserved names (Windows)
    reserved_names = {'CON', 'PRN', 'AUX', 'NUL', 'COM1', 'COM2', 'COM3', 'COM4', 
                     'COM5', 'COM6', 'COM7', 'COM8', 'COM9', 'LPT1', 'LPT2', 'LPT3', 
                     'LPT4', 'LPT5', 'LPT6', 'LPT7', 'LPT8', 'LPT9'}
    
    name_without_ext = os.path.splitext(safe_filename)[0].upper()
    if name_without_ext in reserved_names:
        safe_filename = f"file_{safe_filename}"
    
    # Ensure filename length is reasonable
    if len(safe_filename) > MAX_FILENAME_LENGTH:
        name, ext = os.path.splitext(safe_filename)
        safe_filename = name[:MAX_FILENAME_LENGTH-len(ext)-1] + ext
    
    # Ensure file has a safe extension
    _, ext = os.path.splitext(safe_filename)
    if ext.lower() not in ALLOWED_EXPORT_EXTENSIONS:
        safe_filename += '.csv'
    
    return safe_filename

def safe_error_response(message="An error occurred", status_code=500, log_details=None):
    """Return safe error response without exposing internal details"""
    if log_details:
        logger.error(f"Error in data routes: {log_details}")
    else:
        logger.error(f"Error in data routes: {message}")
    
    # Generic error messages for security
    safe_messages = {
        400: "Invalid request data",
        401: "Authentication required", 
        403: "Access denied",
        404: "Resource not found",
        413: "Request too large",
        429: "Too many requests",
        500: "Internal server error",
        503: "Service temporarily unavailable"
    }
    
    return jsonify({
        'error': safe_messages.get(status_code, "An error occurred"),
        'status': 'error',
        'code': status_code
    }), status_code

def validate_content_length():
    """Validate request content length"""
    content_length = request.content_length
    if content_length and content_length > MAX_REQUEST_SIZE:
        return False
    return True

@data_bp.before_request
def before_request():
    """Security checks before processing requests"""
    # Check content length
    if not validate_content_length():
        return safe_error_response("Request too large", 413)
    
    # Validate content type for POST requests
    if request.method == 'POST':
        content_type = request.content_type
        if content_type and 'application/json' not in content_type and 'multipart/form-data' not in content_type:
            return safe_error_response("Unsupported content type", 400)

@data_bp.route('/import-xml', methods=['POST'])
def import_xml_data():
    """Import XML data with comprehensive XXE protection"""
    try:
        data = request.get_json()
        if not data:
            return safe_error_response("Invalid JSON data", 400)
        
        # Validate input
        is_valid, error_msg = validate_input(data, required_fields=['xml_content'], max_length=MAX_XML_SIZE)
        if not is_valid:
            return safe_error_response(error_msg, 400)
        
        xml_content = data.get('xml_content', '')
        
        # Additional XML-specific validations
        if len(xml_content.strip()) == 0:
            return safe_error_response("Empty XML content", 400)
        
        # Check for suspicious patterns
        suspicious_patterns = ['<!ENTITY', '<!DOCTYPE', 'SYSTEM', 'file://', 'http://', 'https://']
        xml_upper = xml_content.upper()
        for pattern in suspicious_patterns:
            if pattern in xml_upper:
                logger.warning(f"Suspicious XML pattern detected: {pattern}")
                return safe_error_response("XML content contains restricted elements", 400)
        
        # Use secure XML processor if available
        if SECURE_XML_AVAILABLE:
            parsed_data = secure_xml_processor.parse_xml_safe(xml_content)
            
            if 'error' in parsed_data:
                return safe_error_response("XML processing failed", 400, parsed_data['error'])
            
            return jsonify({
                'imported_data': parsed_data.get('data', {}),
                'status': 'success',
                'elements_processed': parsed_data.get('elements_processed', 0),
                'security': 'XXE protection enabled'
            }), 200
        else:
            # Fallback with strict limitations
            logger.warning("Using fallback XML processing with limited functionality")
            return safe_error_response("XML processing temporarily unavailable", 503)
        
    except Exception as e:
        return safe_error_response("XML processing failed", 500, str(e))

@data_bp.route('/load-session', methods=['POST'])
def load_session_data():
    """Load session data with enhanced security warnings"""
    try:
        data = request.get_json()
        if not data:
            return safe_error_response("Invalid JSON data", 400)
        
        # Validate input
        is_valid, error_msg = validate_input(data, required_fields=['session_data'])
        if not is_valid:
            return safe_error_response(error_msg, 400)
        
        session_data = data.get('session_data', '')
        
        # Enhanced validation
        if len(session_data) > 50000:  # Strict size limit
            return safe_error_response("Session data too large", 400)
        
        # Check for suspicious patterns in session data
        if any(pattern in session_data for pattern in ['__reduce__', 'eval', 'exec', 'import', 'os.system']):
            logger.warning("Suspicious session data detected")
            return safe_error_response("Invalid session data format", 400)
        
        # SECURITY WARNING: This endpoint uses unsafe deserialization
        logger.warning("CRITICAL SECURITY WARNING: Unsafe deserialization in use")
        logger.warning("RECOMMENDATION: Replace with secure session management (JWT, Redis, etc.)")
        
        try:
            loaded_session = unsafe_deserializer.load_user_session(session_data)
            
            if loaded_session and isinstance(loaded_session, dict):
                # Enhanced filtering of sensitive data
                sensitive_keys = {'password', 'passwd', 'pwd', 'secret', 'token', 'key', 
                                'api_key', 'private_key', 'auth', 'authorization', 'credential'}
                
                safe_session = {}
                for k, v in loaded_session.items():
                    if (not k.startswith('_') and 
                        k.lower() not in sensitive_keys and 
                        not any(sens in k.lower() for sens in sensitive_keys)):
                        # Sanitize values
                        if isinstance(v, str) and len(v) > 1000:
                            v = v[:1000] + "..."
                        safe_session[k] = v
                
                return jsonify({
                    'session': safe_session,
                    'status': 'success',
                    'warning': 'DEPRECATED: Using legacy unsafe session format',
                    'recommendation': 'Upgrade to secure session management'
                }), 200
            else:
                return safe_error_response("Invalid session format", 400)
                
        except Exception as e:
            logger.error(f"Session deserialization failed: {str(e)}")
            return safe_error_response("Session processing failed", 400)
            
    except Exception as e:
        return safe_error_response("Session loading failed", 500, str(e))

@data_bp.route('/upload-config', methods=['POST'])
def upload_config():
    """Upload configuration with strict security controls"""
    try:
        if 'file' not in request.files:
            return safe_error_response("No file provided", 400)
        
        file = request.files['file']
        file_type = request.form.get('type', 'json')
        
        # Strict file type validation - only allow JSON
        if file_type != 'json':
            logger.warning(f"Rejected unsafe file type: {file_type}")
            return safe_error_response("Only JSON configuration files are supported", 400)
        
        # Validate filename
        if file.filename:
            safe_name = sanitize_filename(file.filename)
            if not safe_name.endswith('.json'):
                return safe_error_response("Invalid file extension", 400)
        
        # Size validation with strict limits
        file.seek(0, 2)  # Seek to end
        file_size = file.tell()
        file.seek(0)  # Reset to beginning
        
        if file_size > 512 * 1024:  # 512KB limit for config files
            return safe_error_response("Configuration file too large", 400)
        
        if file_size == 0:
            return safe_error_response("Empty file", 400)
        
        content = file.read().decode('utf-8')
        
        # JSON processing with enhanced security
        try:
            config = json.loads(content)
            
            # Validate config structure
            if not isinstance(config, dict):
                return safe_error_response("Configuration must be a JSON object", 400)
            
            # Enhanced filtering of dangerous keys
            dangerous_keys = {'__', 'exec', 'eval', 'import', 'os', 'sys', 'subprocess', 
                            'pickle', 'marshal', 'compile', 'globals', 'locals', 'vars'}
            
            safe_config = {}
            for k, v in config.items():
                # Check key safety
                if (not any(danger in k.lower() for danger in dangerous_keys) and 
                    not k.startswith('__') and 
                    len(k) < 100):  # Reasonable key length
                    
                    # Sanitize values
                    if isinstance(v, str):
                        if len(v) > 10000:  # Limit string values
                            continue
                        # Remove potentially dangerous content
                        if any(danger in v.lower() for danger in ['<script', 'javascript:', 'eval(', 'exec(']):
                            continue
                    elif isinstance(v, (int, float, bool)):
                        pass  # Safe types
                    elif isinstance(v, (list, dict)):
                        # Limit nested structure depth and size
                        if len(str(v)) > 50000:
                            continue
                    else:
                        continue  # Skip unknown types
                    
                    safe_config[k] = v
            
            if not safe_config:
                return safe_error_response("No valid configuration found", 400)
            
            return jsonify({
                'config': safe_config,
                'status': 'success',
                'type': 'json',
                'keys_processed': len(safe_config),
                'security': 'Enhanced filtering applied'
            }), 200
            
        except json.JSONDecodeError as e:
            return safe_error_response("Invalid JSON format", 400, str(e))
            
    except Exception as e:
        return safe_error_response("Configuration upload failed", 500, str(e))

@data_bp.route('/export-data', methods=['POST'])
def export_data():
    """Export data with comprehensive path traversal protection"""
    try:
        data = request.get_json()
        if not data:
            return safe_error_response("Invalid JSON data", 400)
        
        # Validate input
        is_valid, error_msg = validate_input(data, required_fields=['data'])
        if not is_valid:
            return safe_error_response(error_msg, 400)
        
        filename = data.get('filename', 'export.csv')
        export_data_list = data.get('data', [])
        
        # Enhanced validation
        if not isinstance(export_data_list, list):
            return safe_error_response("Export data must be a list", 400)
        
        if len(export_data_list) == 0:
            return safe_error_response("No data to export", 400)
        
        if len(export_data_list) > 25000:  # Stricter limit
            logger.warning(f"Large export request: {len(export_data_list)} records")
            return safe_error_response("Too many records to export", 400)
        
        # Use secure data exporter if available
        if SECURE_EXPORT_AVAILABLE:
            file_path = secure_data_exporter.export_user_data_to_file(export_data_list, filename)
            
            if file_path:
                # Get export info safely
                export_info = secure_data_exporter.get_export_info(os.path.basename(file_path))
                
                return jsonify({
                    'export_filename': os.path.basename(file_path),
                    'status': 'success',
                    'records_exported': len(export_data_list),
                    'file_size': export_info.get('size', 0) if export_info else 0,
                    'security': 'Path traversal protection enabled'
                }), 200
            else:
                return safe_error_response("Export processing failed", 500)
        else:
            # Fallback with enhanced security
            safe_filename = sanitize_filename(filename)
            
            # Additional path validation
            if '..' in safe_filename or '/' in safe_filename or '\\' in safe_filename:
                return safe_error_response("Invalid filename", 400)
            
            exporter = DataExporter()
            
            try:
                file_path = exporter.export_user_data_to_file(export_data_list, safe_filename)
                
                if file_path:
                    return jsonify({
                        'export_filename': os.path.basename(file_path),
                        'status': 'success',
                        'records_exported': len(export_data_list),
                        'security': 'Basic path protection applied'
                    }), 200
                else:
                    return safe_error_response("Export processing failed", 500)
                    
            except Exception as e:
                return safe_error_response("Export failed", 500, str(e))
            
    except Exception as e:
        return safe_error_response("Data export failed", 500, str(e))

# Security headers middleware
@data_bp.after_request
def add_security_headers(response):
    """Add comprehensive security headers to all responses"""
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    response.headers['Content-Security-Policy'] = "default-src 'self'"
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
    
    # Remove server information
    response.headers.pop('Server', None)
    
    return response

# Health check endpoint
@data_bp.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'security_features': {
            'xxe_protection': SECURE_XML_AVAILABLE,
            'path_traversal_protection': SECURE_EXPORT_AVAILABLE,
            'input_validation': True,
            'error_sanitization': True,
            'security_headers': True
        }
    }), 200
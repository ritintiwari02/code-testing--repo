"""
Data processing routes with security fixes applied
"""

from flask import Blueprint, request, jsonify
import logging
import os
from pathlib import Path
import json
import re

# Import secure XML processing
try:
    import defusedxml.ElementTree as ET
    XML_PARSER_AVAILABLE = True
except ImportError:
    # Fallback to standard library with warnings
    import xml.etree.ElementTree as ET
    XML_PARSER_AVAILABLE = False
    logging.warning("defusedxml not available. Using standard XML parser with limited security.")

from app.utils.xml_processor import xml_processor
from app.utils.deserialization import unsafe_deserializer
from app.utils.data_export import DataExporter

logger = logging.getLogger(__name__)
data_bp = Blueprint('data', __name__, url_prefix='/api/data')

# Security configuration
MAX_XML_SIZE = 1024 * 1024  # 1MB limit
MAX_FILENAME_LENGTH = 255
ALLOWED_EXPORT_EXTENSIONS = {'.csv', '.json', '.txt'}
SAFE_FILENAME_PATTERN = re.compile(r'^[a-zA-Z0-9._-]+$')

def validate_input(data, required_fields=None, max_length=None):
    """Validate input data with security checks"""
    if not data:
        return False, "No data provided"
    
    if required_fields:
        for field in required_fields:
            if field not in data:
                return False, f"Missing required field: {field}"
    
    if max_length:
        for key, value in data.items():
            if isinstance(value, str) and len(value) > max_length:
                return False, f"Field {key} exceeds maximum length"
    
    return True, "Valid"

def sanitize_filename(filename):
    """Sanitize filename to prevent path traversal"""
    if not filename:
        return "default_export.csv"
    
    # Remove path components and keep only the filename
    safe_filename = os.path.basename(filename)
    
    # Validate filename pattern
    if not SAFE_FILENAME_PATTERN.match(safe_filename):
        # Replace invalid characters with underscores
        safe_filename = re.sub(r'[^a-zA-Z0-9._-]', '_', safe_filename)
    
    # Ensure filename length is reasonable
    if len(safe_filename) > MAX_FILENAME_LENGTH:
        name, ext = os.path.splitext(safe_filename)
        safe_filename = name[:MAX_FILENAME_LENGTH-len(ext)] + ext
    
    # Ensure file has a safe extension
    _, ext = os.path.splitext(safe_filename)
    if ext.lower() not in ALLOWED_EXPORT_EXTENSIONS:
        safe_filename += '.csv'
    
    return safe_filename

def safe_error_response(message="An error occurred", status_code=500):
    """Return safe error response without exposing internal details"""
    logger.error(f"Error in data routes: {message}")
    
    # Generic error messages for security
    safe_messages = {
        400: "Invalid request data",
        401: "Authentication required", 
        403: "Access denied",
        404: "Resource not found",
        500: "Internal server error"
    }
    
    return jsonify({
        'error': safe_messages.get(status_code, "An error occurred"),
        'status': 'error'
    }), status_code

@data_bp.route('/import-xml', methods=['POST'])
def import_xml_data():
    """Import XML data with XXE protection"""
    try:
        data = request.get_json()
        if not data:
            return safe_error_response("Invalid JSON data", 400)
        
        # Validate input
        is_valid, error_msg = validate_input(data, required_fields=['xml_content'], max_length=MAX_XML_SIZE)
        if not is_valid:
            return safe_error_response(error_msg, 400)
        
        xml_content = data.get('xml_content', '')
        
        # Size validation
        if len(xml_content) > MAX_XML_SIZE:
            return safe_error_response("XML content too large", 400)
        
        # SECURITY FIX: Use defusedxml for safe XML parsing
        if XML_PARSER_AVAILABLE:
            try:
                # Safe XML parsing with defusedxml
                root = ET.fromstring(xml_content)
                parsed_data = {}
                
                # Limit processing to prevent DoS
                element_count = 0
                for child in root:
                    if element_count > 100:  # Limit number of elements
                        break
                    parsed_data[child.tag] = child.text
                    element_count += 1
                
                return jsonify({
                    'imported_data': parsed_data,
                    'status': 'success',
                    'elements_processed': element_count
                }), 200
                
            except ET.ParseError:
                return safe_error_response("Invalid XML format", 400)
        else:
            # Fallback with warning
            logger.warning("Using unsafe XML parser - install defusedxml for better security")
            return safe_error_response("XML processing temporarily unavailable", 503)
        
    except Exception as e:
        logger.error(f"XML import error: {str(e)}")
        return safe_error_response("XML processing failed", 500)

@data_bp.route('/load-session', methods=['POST'])
def load_session_data():
    """Load session data with deserialization warnings"""
    try:
        data = request.get_json()
        if not data:
            return safe_error_response("Invalid JSON data", 400)
        
        # Validate input
        is_valid, error_msg = validate_input(data, required_fields=['session_data'])
        if not is_valid:
            return safe_error_response(error_msg, 400)
        
        session_data = data.get('session_data', '')
        
        # SECURITY WARNING: This endpoint uses unsafe deserialization
        # In production, this should be replaced with secure session management
        logger.warning("SECURITY: Unsafe deserialization in use - replace with secure session management")
        
        # Add basic validation before deserialization
        if not session_data or len(session_data) > 10000:  # Limit size
            return safe_error_response("Invalid session data", 400)
        
        # Attempt to load session with error handling
        try:
            loaded_session = unsafe_deserializer.load_user_session(session_data)
            
            if loaded_session and isinstance(loaded_session, dict):
                # Filter sensitive data before returning
                safe_session = {k: v for k, v in loaded_session.items() 
                              if not k.startswith('_') and k not in ['password', 'token', 'secret']}
                
                return jsonify({
                    'session': safe_session,
                    'status': 'success',
                    'warning': 'Using legacy session format - upgrade recommended'
                }), 200
            else:
                return safe_error_response("Invalid session format", 400)
                
        except Exception:
            return safe_error_response("Session processing failed", 400)
            
    except Exception as e:
        logger.error(f"Session load error: {str(e)}")
        return safe_error_response("Session loading failed", 500)

@data_bp.route('/upload-config', methods=['POST'])
def upload_config():
    """Upload configuration with safer processing"""
    try:
        if 'file' not in request.files:
            return safe_error_response("No file provided", 400)
        
        file = request.files['file']
        file_type = request.form.get('type', 'json')
        
        # Validate file type
        allowed_types = {'json'}  # Restrict to safe formats only
        if file_type not in allowed_types:
            return safe_error_response("Unsupported file type", 400)
        
        # Size validation
        file.seek(0, 2)  # Seek to end
        file_size = file.tell()
        file.seek(0)  # Reset to beginning
        
        if file_size > 1024 * 1024:  # 1MB limit
            return safe_error_response("File too large", 400)
        
        content = file.read().decode('utf-8')
        
        # SECURITY FIX: Only allow safe JSON processing
        if file_type == 'json':
            try:
                config = json.loads(content)
                
                # Validate config structure
                if not isinstance(config, dict):
                    return safe_error_response("Invalid config format", 400)
                
                # Filter out potentially dangerous keys
                safe_config = {k: v for k, v in config.items() 
                             if not k.startswith('__') and k not in ['exec', 'eval', 'import']}
                
                return jsonify({
                    'config': safe_config,
                    'status': 'success',
                    'type': 'json'
                }), 200
                
            except json.JSONDecodeError:
                return safe_error_response("Invalid JSON format", 400)
        else:
            # SECURITY: Removed unsafe deserialization for pickle/yaml
            return safe_error_response("File type not supported for security reasons", 400)
            
    except Exception as e:
        logger.error(f"Config upload error: {str(e)}")
        return safe_error_response("Configuration upload failed", 500)

@data_bp.route('/export-data', methods=['POST'])
def export_data():
    """Export data with path traversal protection"""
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
        
        # Validate export data
        if not isinstance(export_data_list, list):
            return safe_error_response("Export data must be a list", 400)
        
        if len(export_data_list) > 10000:  # Limit number of records
            return safe_error_response("Too many records to export", 400)
        
        # SECURITY FIX: Sanitize filename to prevent path traversal
        safe_filename = sanitize_filename(filename)
        
        exporter = DataExporter()
        
        # Use sanitized filename for export
        try:
            file_path = exporter.export_user_data_to_file(export_data_list, safe_filename)
            
            if file_path:
                # Return only the filename, not the full path for security
                return jsonify({
                    'export_filename': os.path.basename(file_path),
                    'status': 'success',
                    'records_exported': len(export_data_list)
                }), 200
            else:
                return safe_error_response("Export processing failed", 500)
                
        except Exception:
            return safe_error_response("Export failed", 500)
            
    except Exception as e:
        logger.error(f"Data export error: {str(e)}")
        return safe_error_response("Data export failed", 500)

# Add security headers middleware
@data_bp.after_request
def add_security_headers(response):
    """Add security headers to all responses"""
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return response
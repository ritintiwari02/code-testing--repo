"""
File handling routes with security fixes applied
"""

import os
import shutil
from flask import Blueprint, request, jsonify, send_file, session
from werkzeug.utils import secure_filename
from app.utils.input_validator import InputValidator
from app.utils.file_processor import FileProcessor
import logging
import mimetypes
from pathlib import Path

logger = logging.getLogger(__name__)
file_bp = Blueprint('files', __name__, url_prefix='/api/files')

validator = InputValidator()
processor = FileProcessor()

# Security constants
MAX_FILE_SIZE = 10 * 1024 * 1024  # 10MB
ALLOWED_EXTENSIONS = {'.jpg', '.jpeg', '.png', '.gif', '.pdf', '.txt', '.docx'}
ALLOWED_MIME_TYPES = {
    'image/jpeg', 'image/png', 'image/gif', 
    'application/pdf', 'text/plain', 
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
}
UPLOAD_BASE_DIR = 'uploads'

def safe_path_join(base_dir: str, user_path: str) -> str:
    """
    Safely join paths to prevent directory traversal attacks
    """
    # Normalize and resolve the base directory
    base = Path(base_dir).resolve()
    
    # Sanitize user input - remove any path traversal attempts
    sanitized = user_path.replace('..', '').replace('/', '').replace('\\', '')
    
    # Join paths and resolve
    target = (base / sanitized).resolve()
    
    # Ensure the target is within the base directory
    if not str(target).startswith(str(base)):
        raise ValueError("Path traversal attempt detected")
    
    return str(target)

def validate_file_type(filename: str, file_data: bytes) -> bool:
    """
    Strict file type validation using extension and MIME type
    """
    # Check extension
    _, ext = os.path.splitext(filename.lower())
    if ext not in ALLOWED_EXTENSIONS:
        return False
    
    # Check MIME type from content
    mime_type, _ = mimetypes.guess_type(filename)
    if mime_type not in ALLOWED_MIME_TYPES:
        return False
    
    # Additional content-based validation for images
    if ext in {'.jpg', '.jpeg', '.png', '.gif'}:
        # Check for image magic bytes
        image_signatures = {
            b'\xff\xd8\xff': '.jpg',  # JPEG
            b'\x89PNG\r\n\x1a\n': '.png',  # PNG
            b'GIF87a': '.gif',  # GIF87a
            b'GIF89a': '.gif',  # GIF89a
        }
        
        for signature, expected_ext in image_signatures.items():
            if file_data.startswith(signature):
                return ext in {expected_ext, '.jpeg'} if expected_ext == '.jpg' else ext == expected_ext
        
        return False
    
    return True

def verify_file_ownership(filename: str, user_id: str) -> bool:
    """
    Verify that the user owns the file they're trying to access
    """
    # In a real implementation, this would check a database
    # For now, we'll check if the filename contains the user_id
    safe_filename = secure_filename(filename)
    return safe_filename.startswith(f"{user_id}_")

def get_user_upload_dir(user_id: str) -> str:
    """
    Get user-specific upload directory
    """
    return safe_path_join(UPLOAD_BASE_DIR, user_id)

@file_bp.route('/upload', methods=['POST'])
def upload_file():
    """Secure file upload with proper validation"""
    try:
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
        
        user_id = session['user_id']
        
        if 'file' not in request.files:
            return jsonify({'error': 'Invalid request'}), 400
        
        file = request.files['file']
        if file.filename == '':
            return jsonify({'error': 'Invalid request'}), 400
        
        # Check content length before reading
        content_length = request.content_length
        if content_length and content_length > MAX_FILE_SIZE:
            return jsonify({'error': 'Request too large'}), 413
        
        # Read file data with size limit
        file_data = file.read(MAX_FILE_SIZE + 1)
        if len(file_data) > MAX_FILE_SIZE:
            return jsonify({'error': 'File too large'}), 413
        
        # Validate file type strictly
        if not validate_file_type(file.filename, file_data):
            return jsonify({'error': 'File type not allowed'}), 400
        
        # Create secure filename
        filename = secure_filename(file.filename)
        if not filename:
            return jsonify({'error': 'Invalid filename'}), 400
        
        # Get user-specific upload directory
        user_upload_dir = get_user_upload_dir(user_id)
        os.makedirs(user_upload_dir, exist_ok=True)
        
        # Create unique filename to prevent conflicts
        import time
        timestamp = int(time.time())
        unique_filename = f"{timestamp}_{filename}"
        file_path = os.path.join(user_upload_dir, unique_filename)
        
        # Save file
        with open(file_path, 'wb') as f:
            f.write(file_data)
        
        return jsonify({
            'message': 'File uploaded successfully',
            'filename': unique_filename
        }), 200
        
    except ValueError as e:
        logger.warning(f"Security violation in upload: {e}")
        return jsonify({'error': 'Invalid request'}), 400
    except Exception as e:
        logger.error(f"Upload error: {e}")
        return jsonify({'error': 'Upload failed'}), 500

@file_bp.route('/download/<filename>')
def download_file(filename):
    """Secure file download with path validation and ownership check"""
    try:
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
        
        user_id = session['user_id']
        
        # Verify file ownership
        if not verify_file_ownership(filename, user_id):
            return jsonify({'error': 'Access denied'}), 403
        
        # Secure filename
        safe_filename = secure_filename(filename)
        if not safe_filename:
            return jsonify({'error': 'Invalid request'}), 400
        
        # Build safe file path
        user_upload_dir = get_user_upload_dir(user_id)
        file_path = os.path.join(user_upload_dir, safe_filename)
        
        # Verify the path is within allowed directory
        resolved_path = os.path.abspath(file_path)
        allowed_base = os.path.abspath(user_upload_dir)
        
        if not resolved_path.startswith(allowed_base):
            logger.warning(f"Path traversal attempt: {filename}")
            return jsonify({'error': 'Access denied'}), 403
        
        if os.path.exists(file_path) and os.path.isfile(file_path):
            return send_file(file_path, as_attachment=True)
        else:
            return jsonify({'error': 'File not found'}), 404
            
    except Exception as e:
        logger.error(f"Download error: {e}")
        return jsonify({'error': 'Download failed'}), 500

@file_bp.route('/delete', methods=['DELETE'])
def delete_file():
    """Secure file deletion with ownership verification"""
    try:
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
        
        user_id = session['user_id']
        
        data = request.get_json()
        if not data or 'filename' not in data:
            return jsonify({'error': 'Invalid request'}), 400
        
        filename = data.get('filename')
        
        # Verify file ownership
        if not verify_file_ownership(filename, user_id):
            return jsonify({'error': 'Access denied'}), 403
        
        # Secure filename
        safe_filename = secure_filename(filename)
        if not safe_filename:
            return jsonify({'error': 'Invalid request'}), 400
        
        # Build safe file path
        user_upload_dir = get_user_upload_dir(user_id)
        file_path = os.path.join(user_upload_dir, safe_filename)
        
        # Verify the path is within allowed directory
        resolved_path = os.path.abspath(file_path)
        allowed_base = os.path.abspath(user_upload_dir)
        
        if not resolved_path.startswith(allowed_base):
            logger.warning(f"Path traversal attempt in delete: {filename}")
            return jsonify({'error': 'Access denied'}), 403
        
        if os.path.exists(file_path) and os.path.isfile(file_path):
            os.remove(file_path)
            return jsonify({'message': 'File deleted successfully'}), 200
        else:
            return jsonify({'error': 'File not found'}), 404
            
    except Exception as e:
        logger.error(f"Delete error: {e}")
        return jsonify({'error': 'Delete failed'}), 500
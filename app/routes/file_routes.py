"""
File handling routes with multiple vulnerabilities
"""

import os
import shutil
from flask import Blueprint, request, jsonify, send_file, session
from werkzeug.utils import secure_filename
from app.utils.input_validator import InputValidator
from app.utils.file_processor import FileProcessor
import logging

logger = logging.getLogger(__name__)
file_bp = Blueprint('files', __name__, url_prefix='/api/files')

validator = InputValidator()
processor = FileProcessor()

@file_bp.route('/upload', methods=['POST'])
def upload_file():
    """File upload with vulnerabilities"""
    try:
        if 'user_id' not in session:
            return jsonify({'error': 'Not authenticated'}), 401
        
        if 'file' not in request.files:
            return jsonify({'error': 'No file provided'}), 400
        
        file = request.files['file']
        if file.filename == '':
            return jsonify({'error': 'No file selected'}), 400
        
        # VULNERABILITY: Weak validation
        if not validator.validate_file_upload(file.filename):
            return jsonify({'error': 'File type not allowed'}), 400
        
        # VULNERABILITY: Directory traversal possible
        upload_dir = request.form.get('directory', 'uploads')
        sanitized_dir = validator.sanitize_path(upload_dir)
        
        # VULNERABILITY: No size limit check
        file_data = file.read()
        
        # Save file
        filename = secure_filename(file.filename)
        file_path = os.path.join(sanitized_dir, filename)
        
        os.makedirs(os.path.dirname(file_path), exist_ok=True)
        
        with open(file_path, 'wb') as f:
            f.write(file_data)
        
        return jsonify({
            'message': 'File uploaded successfully',
            'filename': filename,
            'path': file_path
        }), 200
        
    except Exception as e:
        logger.error(f"Upload error: {e}")
        return jsonify({'error': 'Upload failed'}), 500

@file_bp.route('/download/<path:filename>')
def download_file(filename):
    """VULNERABLE: Path traversal in file download"""
    try:
        # VULNERABILITY: No path validation
        file_path = f"uploads/{filename}"
        
        if os.path.exists(file_path):
            return send_file(file_path, as_attachment=True)
        else:
            return jsonify({'error': 'File not found'}), 404
            
    except Exception as e:
        logger.error(f"Download error: {e}")
        return jsonify({'error': 'Download failed'}), 500

@file_bp.route('/delete', methods=['DELETE'])
def delete_file():
    """VULNERABLE: File deletion without proper authorization"""
    try:
        data = request.get_json()
        filename = data.get('filename')
        
        if not filename:
            return jsonify({'error': 'Filename required'}), 400
        
        # VULNERABILITY: No ownership check
        file_path = f"uploads/{filename}"
        
        if os.path.exists(file_path):
            os.remove(file_path)
            return jsonify({'message': 'File deleted successfully'}), 200
        else:
            return jsonify({'error': 'File not found'}), 404
            
    except Exception as e:
        logger.error(f"Delete error: {e}")
        return jsonify({'error': 'Delete failed'}), 500
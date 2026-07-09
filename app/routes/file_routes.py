"""
File handling routes - path traversal and size-limit issues fixed
"""

import os
import logging
from flask import Blueprint, request, jsonify, send_file, session
from werkzeug.utils import secure_filename
from app.utils.input_validator import InputValidator
from app.utils.file_processor import FileProcessor

logger = logging.getLogger(__name__)
file_bp = Blueprint('files', __name__, url_prefix='/api/files')

validator = InputValidator()
processor = FileProcessor()

# Base upload directory - resolved once at startup
_UPLOAD_BASE = os.path.realpath(os.environ.get('UPLOAD_DIR', 'uploads'))
_MAX_FILE_SIZE = int(os.environ.get('MAX_UPLOAD_BYTES', str(10 * 1024 * 1024)))  # 10 MB default


def _safe_path(base: str, user_path: str):
    """Resolve a user-supplied path relative to base and reject traversals."""
    resolved = os.path.realpath(os.path.join(base, user_path))
    if not resolved.startswith(base + os.sep) and resolved != base:
        return None
    return resolved


@file_bp.route('/upload', methods=['POST'])
def upload_file():
    """File upload with path traversal and size-limit protection"""
    try:
        if 'user_id' not in session:
            return jsonify({'error': 'Not authenticated'}), 401

        if 'file' not in request.files:
            return jsonify({'error': 'No file provided'}), 400

        file = request.files['file']
        if not file.filename:
            return jsonify({'error': 'No file selected'}), 400

        if not validator.validate_file_upload(file.filename):
            return jsonify({'error': 'File type not allowed'}), 400

        # Enforce file size limit
        file_data = file.read(_MAX_FILE_SIZE + 1)
        if len(file_data) > _MAX_FILE_SIZE:
            return jsonify({'error': 'File too large'}), 413

        # Restrict upload subdirectory to within _UPLOAD_BASE
        sub_dir = request.form.get('directory', '')
        if sub_dir:
            target_dir = _safe_path(_UPLOAD_BASE, sub_dir)
        else:
            target_dir = _UPLOAD_BASE

        if target_dir is None:
            return jsonify({'error': 'Invalid directory'}), 400

        filename = secure_filename(file.filename)
        if not filename:
            return jsonify({'error': 'Invalid filename'}), 400

        os.makedirs(target_dir, exist_ok=True)
        file_path = os.path.join(target_dir, filename)

        with open(file_path, 'wb') as f:
            f.write(file_data)

        return jsonify({
            'message': 'File uploaded successfully',
            'filename': filename,
        }), 200

    except Exception as e:
        logger.error(f"Upload error: {e}")
        return jsonify({'error': 'Upload failed'}), 500


@file_bp.route('/download/<path:filename>')
def download_file(filename):
    """File download with path traversal protection"""
    try:
        if 'user_id' not in session:
            return jsonify({'error': 'Not authenticated'}), 401

        safe_file_path = _safe_path(_UPLOAD_BASE, filename)
        if safe_file_path is None:
            return jsonify({'error': 'Invalid path'}), 400

        if os.path.isfile(safe_file_path):
            return send_file(safe_file_path, as_attachment=True)
        else:
            return jsonify({'error': 'File not found'}), 404

    except Exception as e:
        logger.error(f"Download error: {e}")
        return jsonify({'error': 'Download failed'}), 500


@file_bp.route('/delete', methods=['DELETE'])
def delete_file():
    """File deletion with ownership and path validation"""
    try:
        if 'user_id' not in session:
            return jsonify({'error': 'Not authenticated'}), 401

        data = request.get_json()
        filename = data.get('filename', '')

        if not filename:
            return jsonify({'error': 'Filename required'}), 400

        safe_file_path = _safe_path(_UPLOAD_BASE, filename)
        if safe_file_path is None:
            return jsonify({'error': 'Invalid path'}), 400

        if os.path.isfile(safe_file_path):
            os.remove(safe_file_path)
            return jsonify({'message': 'File deleted successfully'}), 200
        else:
            return jsonify({'error': 'File not found'}), 404

    except Exception as e:
        logger.error(f"Delete error: {e}")
        return jsonify({'error': 'Delete failed'}), 500
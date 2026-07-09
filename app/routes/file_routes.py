"""
File handling routes - path traversal and authorization fixes.
"""

import os
from flask import Blueprint, request, jsonify, send_file, session
from werkzeug.utils import secure_filename
from app.utils.input_validator import InputValidator
from app.utils.file_processor import FileProcessor, UPLOAD_DIRECTORY, MAX_FILE_SIZE
import logging

logger = logging.getLogger(__name__)
file_bp = Blueprint('files', __name__, url_prefix='/api/files')

validator = InputValidator()
processor = FileProcessor()

_ABS_UPLOAD_DIR = os.path.realpath(UPLOAD_DIRECTORY)


def _safe_upload_path(filename: str) -> str:
    """Return an absolute path inside the upload directory for *filename*.

    Raises ValueError if the resolved path would escape the directory.
    """
    safe_name = secure_filename(filename)
    if not safe_name:
        raise ValueError("Filename is empty after sanitisation.")
    candidate = os.path.realpath(os.path.join(_ABS_UPLOAD_DIR, safe_name))
    if not candidate.startswith(_ABS_UPLOAD_DIR + os.sep):
        raise ValueError(f"Filename {filename!r} resolves outside the upload directory.")
    return candidate


@file_bp.route('/upload', methods=['POST'])
def upload_file():
    """Upload a file with extension allowlist and size limit enforcement."""
    try:
        if 'user_id' not in session:
            return jsonify({'error': 'Not authenticated'}), 401

        if 'file' not in request.files:
            return jsonify({'error': 'No file provided'}), 400

        file = request.files['file']
        if not file.filename:
            return jsonify({'error': 'No file selected'}), 400

        # Extension allowlist check.
        if not validator.validate_file_upload(file.filename):
            return jsonify({'error': 'File type not allowed'}), 400

        # Read file data and enforce size limit.
        file_data = file.read(MAX_FILE_SIZE + 1)
        if len(file_data) > MAX_FILE_SIZE:
            return jsonify({'error': f'File exceeds maximum size of {MAX_FILE_SIZE} bytes'}), 413

        result = processor.process_upload(file_data, file.filename, session['user_id'])
        if result is None:
            return jsonify({'error': 'File processing failed'}), 400

        return jsonify({
            'message': 'File uploaded successfully',
            'filename': result['safe_filename'],
        }), 200

    except Exception as exc:
        logger.error("Upload error: %s", exc)
        return jsonify({'error': 'Upload failed'}), 500


@file_bp.route('/download/<path:filename>')
def download_file(filename):
    """Download a file - validates the path to prevent directory traversal."""
    try:
        if 'user_id' not in session:
            return jsonify({'error': 'Not authenticated'}), 401

        try:
            file_path = _safe_upload_path(filename)
        except ValueError:
            return jsonify({'error': 'Invalid filename'}), 400

        if os.path.exists(file_path):
            return send_file(file_path, as_attachment=True)
        return jsonify({'error': 'File not found'}), 404

    except Exception as exc:
        logger.error("Download error: %s", exc)
        return jsonify({'error': 'Download failed'}), 500


@file_bp.route('/delete', methods=['DELETE'])
def delete_file():
    """Delete a file - requires authentication and validates path."""
    try:
        if 'user_id' not in session:
            return jsonify({'error': 'Not authenticated'}), 401

        data = request.get_json()
        if not data or not data.get('filename'):
            return jsonify({'error': 'Filename required'}), 400

        try:
            file_path = _safe_upload_path(data['filename'])
        except ValueError:
            return jsonify({'error': 'Invalid filename'}), 400

        if processor.delete_file(file_path):
            return jsonify({'message': 'File deleted successfully'}), 200
        return jsonify({'error': 'File not found'}), 404

    except Exception as exc:
        logger.error("Delete error: %s", exc)
        return jsonify({'error': 'Delete failed'}), 500

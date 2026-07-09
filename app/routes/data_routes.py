"""
Data processing routes - XXE and deserialization fixes.
"""

from flask import Blueprint, request, jsonify, session
from app.utils.xml_processor import xml_processor
from app.utils.deserialization import unsafe_deserializer
from app.utils.data_export import DataExporter
import logging

logger = logging.getLogger(__name__)
data_bp = Blueprint('data', __name__, url_prefix='/api/data')


@data_bp.route('/import-xml', methods=['POST'])
def import_xml_data():
    """Import XML data using the XXE-safe parser."""
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': 'JSON body required'}), 400

        xml_content = data.get('xml_content', '')
        if not xml_content:
            return jsonify({'error': 'xml_content is required'}), 400

        parsed_data = xml_processor.parse_xml(xml_content)
        return jsonify({'imported_data': parsed_data}), 200

    except Exception as exc:
        logger.error("XML import error: %s", exc)
        return jsonify({'error': 'Import failed'}), 500


@data_bp.route('/load-session', methods=['POST'])
def load_session_data():
    """Load session data from JSON (pickle deserialization removed)."""
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': 'JSON body required'}), 400

        session_data = data.get('session_data', '')
        if not session_data:
            return jsonify({'error': 'session_data is required'}), 400

        loaded_session = unsafe_deserializer.load_user_session(session_data)
        if loaded_session:
            return jsonify({'session': loaded_session}), 200
        return jsonify({'error': 'Invalid session data'}), 400

    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400
    except Exception as exc:
        logger.error("Session load error: %s", exc)
        return jsonify({'error': 'Failed to load session'}), 500


@data_bp.route('/upload-config', methods=['POST'])
def upload_config():
    """Upload a JSON or YAML configuration file (pickle rejected)."""
    try:
        if 'file' not in request.files:
            return jsonify({'error': 'No file provided'}), 400

        file = request.files['file']
        file_type = request.form.get('type', 'json').lower()

        if file_type not in ('json', 'yaml'):
            return jsonify({'error': 'Only json and yaml config files are accepted'}), 400

        content = file.read().decode('utf-8')

        config = unsafe_deserializer.process_uploaded_config(content, file_type)
        if config:
            return jsonify({'config': config}), 200
        return jsonify({'error': 'Invalid config file'}), 400

    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400
    except Exception as exc:
        logger.error("Config upload error: %s", exc)
        return jsonify({'error': 'Upload failed'}), 500


@data_bp.route('/export-data', methods=['POST'])
def export_data():
    """Export data to a CSV file - path traversal fixed."""
    try:
        if 'user_id' not in session:
            return jsonify({'error': 'Not authenticated'}), 401

        data = request.get_json()
        if not data:
            return jsonify({'error': 'JSON body required'}), 400

        filename = data.get('filename', 'export.csv')
        export_data_list = data.get('data', [])

        exporter = DataExporter()
        file_path = exporter.export_user_data_to_file(export_data_list, filename)

        if file_path:
            return jsonify({'message': 'Export successful'}), 200
        return jsonify({'error': 'Export failed'}), 500

    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400
    except Exception as exc:
        logger.error("Export error: %s", exc)
        return jsonify({'error': 'Export failed'}), 500

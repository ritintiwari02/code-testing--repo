"""
Data processing routes with multiple vulnerabilities
"""

from flask import Blueprint, request, jsonify
from app.utils.xml_processor import xml_processor
from app.utils.deserialization import unsafe_deserializer
from app.utils.data_export import DataExporter
import logging

logger = logging.getLogger(__name__)
data_bp = Blueprint('data', __name__, url_prefix='/api/data')

@data_bp.route('/import-xml', methods=['POST'])
def import_xml_data():
    """Import XML data - XXE VULNERABILITY"""
    try:
        data = request.get_json()
        xml_content = data.get('xml_content', '')
        
        # VULNERABILITY: XXE through XML parsing
        parsed_data = xml_processor.parse_xml_unsafe(xml_content)
        
        return jsonify({'imported_data': parsed_data}), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@data_bp.route('/load-session', methods=['POST'])
def load_session_data():
    """Load session data - DESERIALIZATION VULNERABILITY"""
    try:
        data = request.get_json()
        session_data = data.get('session_data', '')
        
        # VULNERABILITY: Unsafe deserialization
        loaded_session = unsafe_deserializer.load_user_session(session_data)
        
        if loaded_session:
            return jsonify({'session': loaded_session}), 200
        else:
            return jsonify({'error': 'Invalid session data'}), 400
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@data_bp.route('/upload-config', methods=['POST'])
def upload_config():
    """Upload configuration - UNSAFE DESERIALIZATION"""
    try:
        if 'file' not in request.files:
            return jsonify({'error': 'No file provided'}), 400
        
        file = request.files['file']
        file_type = request.form.get('type', 'json')
        
        content = file.read().decode('utf-8')
        
        # VULNERABILITY: Unsafe deserialization based on file type
        config = unsafe_deserializer.process_uploaded_config(content, file_type)
        
        if config:
            return jsonify({'config': config}), 200
        else:
            return jsonify({'error': 'Invalid config file'}), 400
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@data_bp.route('/export-data', methods=['POST'])
def export_data():
    """Export data - PATH TRAVERSAL VULNERABILITY"""
    try:
        data = request.get_json()
        filename = data.get('filename', 'export.csv')
        export_data = data.get('data', [])
        
        exporter = DataExporter()
        
        # VULNERABILITY: Path traversal through filename
        file_path = exporter.export_user_data_to_file(export_data, filename)
        
        if file_path:
            return jsonify({'export_path': file_path}), 200
        else:
            return jsonify({'error': 'Export failed'}), 500
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500
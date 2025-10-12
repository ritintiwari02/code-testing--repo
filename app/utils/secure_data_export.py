"""
Secure data export utility with path traversal protection
"""

import os
import csv
import json
import logging
import tempfile
from pathlib import Path
from typing import List, Dict, Any, Optional
import re

logger = logging.getLogger(__name__)

class SecureDataExporter:
    """Secure data exporter with path traversal protection"""
    
    def __init__(self, base_export_dir: str = "exports"):
        # Ensure export directory is within safe bounds
        self.base_export_dir = os.path.abspath(base_export_dir)
        self.max_file_size = 10 * 1024 * 1024  # 10MB limit
        self.max_records = 50000  # Limit number of records
        self.allowed_extensions = {'.csv', '.json', '.txt'}
        self.safe_filename_pattern = re.compile(r'^[a-zA-Z0-9._-]+$')
        
        # Create export directory if it doesn't exist
        os.makedirs(self.base_export_dir, exist_ok=True)
    
    def sanitize_filename(self, filename: str) -> str:
        """Sanitize filename to prevent path traversal"""
        if not filename:
            return "export.csv"
        
        # Remove any path components - only keep the filename
        safe_filename = os.path.basename(filename)
        
        # Remove or replace dangerous characters
        safe_filename = re.sub(r'[<>:"/\\|?*]', '_', safe_filename)
        
        # Ensure filename matches safe pattern
        if not self.safe_filename_pattern.match(safe_filename):
            # Keep only alphanumeric, dots, underscores, and hyphens
            safe_filename = re.sub(r'[^a-zA-Z0-9._-]', '_', safe_filename)
        
        # Ensure reasonable length
        if len(safe_filename) > 255:
            name, ext = os.path.splitext(safe_filename)
            safe_filename = name[:250] + ext
        
        # Ensure safe extension
        _, ext = os.path.splitext(safe_filename)
        if ext.lower() not in self.allowed_extensions:
            safe_filename += '.csv'
        
        return safe_filename
    
    def validate_export_path(self, filename: str) -> Optional[str]:
        """Validate and return safe export path"""
        safe_filename = self.sanitize_filename(filename)
        export_path = os.path.join(self.base_export_dir, safe_filename)
        
        # Resolve path and ensure it's within the export directory
        resolved_path = os.path.abspath(export_path)
        
        if not resolved_path.startswith(self.base_export_dir):
            logger.warning(f"Path traversal attempt blocked: {filename}")
            return None
        
        return resolved_path
    
    def export_user_data_to_file(self, user_data: List[Dict[str, Any]], filename: str) -> Optional[str]:
        """Export user data safely to CSV file"""
        try:
            # Validate input
            if not isinstance(user_data, list):
                logger.error("User data must be a list")
                return None
            
            if len(user_data) > self.max_records:
                logger.warning(f"Too many records ({len(user_data)}), limiting to {self.max_records}")
                user_data = user_data[:self.max_records]
            
            # Get safe file path
            file_path = self.validate_export_path(filename)
            if not file_path:
                return None
            
            # Create directory if needed
            os.makedirs(os.path.dirname(file_path), exist_ok=True)
            
            # Export to CSV
            with open(file_path, 'w', newline='', encoding='utf-8') as csvfile:
                if user_data:
                    # Filter sensitive fields
                    filtered_data = []
                    for record in user_data:
                        if isinstance(record, dict):
                            # Remove sensitive fields
                            safe_record = {k: v for k, v in record.items() 
                                         if not self._is_sensitive_field(k)}
                            filtered_data.append(safe_record)
                    
                    if filtered_data:
                        fieldnames = filtered_data[0].keys()
                        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
                        writer.writeheader()
                        
                        for record in filtered_data:
                            # Sanitize values
                            sanitized_record = {k: self._sanitize_value(v) 
                                              for k, v in record.items()}
                            writer.writerow(sanitized_record)
            
            # Verify file size
            if os.path.getsize(file_path) > self.max_file_size:
                os.remove(file_path)
                logger.error("Export file too large, removed")
                return None
            
            logger.info(f"Successfully exported {len(user_data)} records to {file_path}")
            return file_path
            
        except Exception as e:
            logger.error(f"Export error: {e}")
            return None
    
    def export_to_json(self, data: Dict[str, Any], filename: str) -> Optional[str]:
        """Export data to JSON file safely"""
        try:
            file_path = self.validate_export_path(filename)
            if not file_path:
                return None
            
            # Ensure JSON extension
            if not file_path.endswith('.json'):
                file_path = file_path.rsplit('.', 1)[0] + '.json'
            
            # Filter sensitive data
            safe_data = self._filter_sensitive_data(data)
            
            with open(file_path, 'w', encoding='utf-8') as f:
                json.dump(safe_data, f, indent=2, ensure_ascii=False, default=str)
            
            # Verify file size
            if os.path.getsize(file_path) > self.max_file_size:
                os.remove(file_path)
                logger.error("JSON export file too large, removed")
                return None
            
            return file_path
            
        except Exception as e:
            logger.error(f"JSON export error: {e}")
            return None
    
    def _is_sensitive_field(self, field_name: str) -> bool:
        """Check if field contains sensitive data"""
        sensitive_fields = {
            'password', 'passwd', 'pwd', 'secret', 'token', 'key', 'api_key',
            'private_key', 'auth', 'authorization', 'credential', 'ssn', 
            'social_security', 'credit_card', 'cc_number', 'cvv', 'pin'
        }
        
        field_lower = field_name.lower()
        return any(sensitive in field_lower for sensitive in sensitive_fields)
    
    def _sanitize_value(self, value: Any) -> str:
        """Sanitize field values for safe export"""
        if value is None:
            return ""
        
        # Convert to string and limit length
        str_value = str(value)[:1000]
        
        # Remove potentially dangerous characters
        str_value = re.sub(r'[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]', '', str_value)
        
        return str_value
    
    def _filter_sensitive_data(self, data: Any) -> Any:
        """Recursively filter sensitive data from nested structures"""
        if isinstance(data, dict):
            return {k: self._filter_sensitive_data(v) 
                   for k, v in data.items() 
                   if not self._is_sensitive_field(k)}
        elif isinstance(data, list):
            return [self._filter_sensitive_data(item) for item in data]
        else:
            return self._sanitize_value(data)
    
    def get_export_info(self, filename: str) -> Optional[Dict[str, Any]]:
        """Get information about exported file"""
        try:
            file_path = self.validate_export_path(filename)
            if not file_path or not os.path.exists(file_path):
                return None
            
            stat = os.stat(file_path)
            return {
                'filename': os.path.basename(file_path),
                'size': stat.st_size,
                'created': stat.st_ctime,
                'modified': stat.st_mtime
            }
            
        except Exception as e:
            logger.error(f"Error getting export info: {e}")
            return None

# Global secure data exporter
secure_data_exporter = SecureDataExporter()
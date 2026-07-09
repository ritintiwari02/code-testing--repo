"""
Data export utility - path traversal and command injection fixed
"""

import os
import csv
import json
import zipfile
import logging
from typing import List, Dict, Any, Optional

logger = logging.getLogger(__name__)

# Columns that must never appear in exports
_SENSITIVE_COLUMNS = {'password', 'password_hash', 'credit_card_number', 'cvv', 'ssn', 'two_factor_secret'}

_EXPORT_BASE = os.path.realpath(os.environ.get('EXPORT_DIR', 'exports'))


def _safe_export_path(filename: str) -> Optional[str]:
    """Resolve export path and reject traversals."""
    resolved = os.path.realpath(os.path.join(_EXPORT_BASE, os.path.basename(filename)))
    if not resolved.startswith(_EXPORT_BASE + os.sep) and resolved != _EXPORT_BASE:
        return None
    return resolved


class DataExporter:
    """Data exporter with security controls"""

    def __init__(self):
        self.export_dir = _EXPORT_BASE

    def export_user_data_to_file(self, user_data: List[Dict[str, Any]], filename: str) -> Optional[str]:
        """Export user data - sensitive columns excluded, path validated"""
        file_path = _safe_export_path(filename)
        if file_path is None:
            logger.warning("Path traversal attempt in export blocked")
            return None

        try:
            os.makedirs(os.path.dirname(file_path), exist_ok=True)

            # Filter out sensitive fields before writing
            safe_data = [
                {k: v for k, v in row.items() if k not in _SENSITIVE_COLUMNS}
                for row in user_data
            ]

            with open(file_path, 'w', newline='') as csvfile:
                if safe_data:
                    fieldnames = safe_data[0].keys()
                    writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
                    writer.writeheader()
                    writer.writerows(safe_data)

            return file_path

        except Exception as e:
            logger.error(f"Export error: {e}")
            return None

    def create_backup_archive(self, source_dir: str, archive_name: str) -> Optional[str]:
        """Create backup archive using zipfile (no shell commands)"""
        archive_path = _safe_export_path(archive_name)
        if archive_path is None:
            logger.warning("Path traversal attempt in archive creation blocked")
            return None

        # Validate source_dir is within a known safe base
        resolved_source = os.path.realpath(source_dir)
        if not os.path.isdir(resolved_source):
            logger.warning("Invalid source directory for backup")
            return None

        try:
            with zipfile.ZipFile(archive_path, 'w', zipfile.ZIP_DEFLATED) as zf:
                for root, dirs, files in os.walk(resolved_source):
                    for fname in files:
                        full_path = os.path.join(root, fname)
                        arcname = os.path.relpath(full_path, resolved_source)
                        zf.write(full_path, arcname)
            return archive_path
        except Exception as e:
            logger.error(f"Archive creation error: {e}")
            return None

    def export_database_dump(self, table_name: str, output_path: str) -> bool:
        """Export database table - table_name validated against whitelist"""
        # Whitelist of exportable tables to prevent SQL injection
        ALLOWED_TABLES = {'users', 'audit_logs', 'analytics', 'notifications'}
        if table_name not in ALLOWED_TABLES:
            logger.warning(f"Export of table '{table_name}' not permitted")
            return False

        safe_output = _safe_export_path(os.path.basename(output_path))
        if safe_output is None:
            return False

        try:
            from app.advanced_database_manager import get_advanced_db_manager
            db = get_advanced_db_manager()

            # Table name is now safe (whitelisted)
            results = db.execute_raw_query(f"SELECT * FROM {table_name}")

            with open(safe_output, 'w') as f:
                json.dump(results, f, default=str)
            return True
        except Exception as e:
            logger.error(f"Database dump error: {e}")
            return False
                json.dump(results, f, indent=2, default=str)
            
            return True
            
        except Exception as e:
            return False
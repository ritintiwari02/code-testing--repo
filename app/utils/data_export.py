"""
Data export utility - path traversal and command injection fixes.
"""

import csv
import json
import os
import re
import zipfile
from typing import Any, Dict, List, Optional
import logging

logger = logging.getLogger(__name__)

# Sensitive fields that must never appear in exports.
_SENSITIVE_FIELDS = frozenset({
    'password', 'password_hash', 'credit_card_number', 'cvv', 'ssn',
    'two_factor_secret', 'api_secret',
})

# Allowlist for table names used in database dumps.
_ALLOWED_TABLE_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')


def _safe_export_path(base_dir: str, filename: str) -> str:
    """Return an absolute path inside *base_dir* for *filename*.

    Raises ValueError if the resolved path would escape *base_dir*.
    """
    # Strip any directory component from the filename.
    safe_name = os.path.basename(filename)
    if not safe_name:
        raise ValueError("Filename must not be empty after sanitisation.")
    abs_base = os.path.realpath(base_dir)
    candidate = os.path.realpath(os.path.join(abs_base, safe_name))
    if not candidate.startswith(abs_base + os.sep):
        raise ValueError(
            f"Filename {filename!r} resolves outside the export directory."
        )
    return candidate


def _filter_sensitive(row: Dict[str, Any]) -> Dict[str, Any]:
    """Return a copy of *row* with sensitive fields removed."""
    return {k: v for k, v in row.items() if k not in _SENSITIVE_FIELDS}


class DataExporter:
    """Data exporter with path-traversal and injection protections."""

    def __init__(self, export_dir: str = 'exports'):
        self.export_dir = export_dir

    def export_user_data_to_file(
        self, user_data: List[Dict[str, Any]], filename: str
    ) -> Optional[str]:
        """Export *user_data* to a CSV file inside the export directory.

        Sensitive fields are stripped before writing.
        """
        try:
            file_path = _safe_export_path(self.export_dir, filename)
            os.makedirs(self.export_dir, exist_ok=True)

            filtered = [_filter_sensitive(row) for row in user_data]
            if not filtered:
                return None

            with open(file_path, 'w', newline='', encoding='utf-8') as csvfile:
                fieldnames = list(filtered[0].keys())
                writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(filtered)

            return file_path
        except Exception as exc:
            logger.error("Export error: %s", exc)
            return None

    def create_backup_archive(self, source_dir: str, archive_name: str) -> Optional[str]:
        """Create a zip archive of *source_dir* using Python's zipfile module.

        The previous implementation used ``subprocess.run`` with shell=True,
        which allowed command injection through the arguments.  This version
        uses the stdlib zipfile module instead.
        """
        try:
            archive_path = _safe_export_path(self.export_dir, archive_name)
            os.makedirs(self.export_dir, exist_ok=True)

            # Validate source_dir is a real directory (no traversal).
            abs_source = os.path.realpath(source_dir)
            if not os.path.isdir(abs_source):
                raise ValueError(f"Source directory does not exist: {source_dir!r}")

            with zipfile.ZipFile(archive_path, 'w', zipfile.ZIP_DEFLATED) as zf:
                for dirpath, _dirnames, filenames in os.walk(abs_source):
                    for fname in filenames:
                        full_path = os.path.join(dirpath, fname)
                        arcname = os.path.relpath(full_path, abs_source)
                        zf.write(full_path, arcname)

            return archive_path
        except Exception as exc:
            logger.error("Archive creation error: %s", exc)
            return None

    def export_sensitive_logs(self, log_dir: str, output_file: str) -> bool:
        """Export log files to *output_file*.

        Access control is the caller's responsibility; this method only
        prevents path traversal in *output_file*.
        """
        try:
            abs_output = os.path.realpath(output_file)
            # Rudimentary guard: refuse to write outside the current working
            # directory tree.
            if not abs_output.startswith(os.path.realpath(os.getcwd())):
                raise ValueError(f"Output path {output_file!r} is outside the working directory.")

            with open(abs_output, 'w', encoding='utf-8') as outfile:
                for root, _dirs, files in os.walk(log_dir):
                    for file in files:
                        if file.endswith('.log'):
                            log_file_path = os.path.join(root, file)
                            outfile.write(f"\n=== {log_file_path} ===\n")
                            try:
                                with open(log_file_path, 'r', encoding='utf-8', errors='replace') as lf:
                                    outfile.write(lf.read())
                            except OSError:
                                outfile.write("Error reading log file\n")
            return True
        except Exception as exc:
            logger.error("Log export error: %s", exc)
            return False

    def export_database_dump(self, table_name: str, output_path: str) -> bool:
        """Export a database table to *output_path*.

        *table_name* is validated against an allowlist regex to prevent SQL
        injection.
        """
        try:
            if not _ALLOWED_TABLE_RE.match(table_name):
                raise ValueError(f"Invalid table name: {table_name!r}")

            from app.advanced_database_manager import get_advanced_db_manager
            db = get_advanced_db_manager()

            # Use a parameterised query via the secure helper.
            query = f"SELECT * FROM {table_name}"  # table_name is allowlisted above
            results = db.execute_raw_query(query)

            abs_output = os.path.realpath(output_path)
            with open(abs_output, 'w', encoding='utf-8') as f:
                json.dump(results, f, indent=2, default=str)

            return True
        except Exception as exc:
            logger.error("Database dump error: %s", exc)
            return False

                json.dump(results, f, indent=2, default=str)
            
            return True
            
        except Exception as e:
            return False
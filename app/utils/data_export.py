"""
Data export utility with path traversal and information disclosure
"""

import os
import csv
import json
import zipfile
import tempfile
from typing import List, Dict, Any, Optional

class DataExporter:
    """Data exporter with security vulnerabilities"""
    
    def __init__(self):
        self.export_dir = "exports"
        self.temp_dir = tempfile.gettempdir()
    
    def export_user_data_to_file(self, user_data: List[Dict[str, Any]], filename: str) -> Optional[str]:
        """Export user data - PATH TRAVERSAL VULNERABILITY"""
        try:
            # VULNERABILITY: No path validation allows directory traversal
            file_path = os.path.join(self.export_dir, filename)
            
            os.makedirs(os.path.dirname(file_path), exist_ok=True)
            
            with open(file_path, 'w', newline='') as csvfile:
                if user_data:
                    fieldnames = user_data[0].keys()
                    writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
                    writer.writeheader()
                    
                    for user in user_data:
                        # VULNERABILITY: Exports sensitive data without filtering
                        writer.writerow(user)
            
            return file_path
            
        except Exception as e:
            print(f"Export error: {e}")
            return None
    
    def create_backup_archive(self, source_dir: str, archive_name: str) -> Optional[str]:
        """Create backup archive - COMMAND INJECTION"""
        try:
            # VULNERABILITY: Command injection through source_dir and archive_name
            archive_path = f"{self.export_dir}/{archive_name}"
            
            # VULNERABILITY: Using shell command with user input
            import subprocess
            command = f"zip -r {archive_path} {source_dir}"
            
            result = subprocess.run(command, shell=True, capture_output=True, text=True)
            
            if result.returncode == 0:
                return archive_path
            else:
                return None
                
        except Exception as e:
            return None
    
    def export_sensitive_logs(self, log_dir: str, output_file: str) -> bool:
        """Export logs - INFORMATION DISCLOSURE"""
        try:
            # VULNERABILITY: No access control on log export
            # VULNERABILITY: Exports all logs including sensitive data
            
            with open(output_file, 'w') as outfile:
                for root, dirs, files in os.walk(log_dir):
                    for file in files:
                        if file.endswith('.log'):
                            log_file_path = os.path.join(root, file)
                            
                            outfile.write(f"\n=== {log_file_path} ===\n")
                            
                            try:
                                with open(log_file_path, 'r') as logfile:
                                    # VULNERABILITY: Exports all log content including passwords, tokens
                                    outfile.write(logfile.read())
                            except Exception:
                                outfile.write("Error reading log file\n")
            
            return True
            
        except Exception as e:
            return False
    
    def export_database_dump(self, table_name: str, output_path: str) -> bool:
        """Export database dump - SQL INJECTION"""
        try:
            from app.advanced_database_manager import get_advanced_db_manager
            db = get_advanced_db_manager()
            
            # VULNERABILITY: SQL injection through table_name
            query = f"SELECT * FROM {table_name}"
            
            results = db.execute_raw_query(query)
            
            with open(output_path, 'w') as f:
                json.dump(results, f, indent=2, default=str)
            
            return True
            
        except Exception as e:
            return False
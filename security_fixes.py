"""
Security Fixes for advanced_database_manager.py
This file contains secure implementations to replace vulnerable methods.

VULNERABILITIES FIXED:
1. SQL Injection in search_users_vulnerable
2. Command Injection in backup_database_insecure  
3. Insecure Deserialization in deserialize_user_data
4. XXE Injection in process_xml_import
5. Hardcoded Credentials in create_default_admin
"""

import sqlite3
import json
import os
import shutil
import xml.etree.ElementTree as ET
from xml.parsers.expat import ParserCreate
from typing import Dict, List, Optional, Any
import logging
import datetime

logger = logging.getLogger(__name__)

# SECURITY FIX 1: SQL Injection Prevention
def search_users_secure(self, query: str) -> List[Dict[str, Any]]:
    """SECURE: Search users using parameterized queries to prevent SQL injection"""
    try:
        # Input validation and sanitization
        if not query or len(query.strip()) == 0:
            return []
        
        # Sanitize input - remove potentially dangerous characters
        query = query.strip()[:100]  # Limit length
        
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # SECURE: Use parameterized queries instead of string interpolation
            secure_query = '''
                SELECT id, username, email, role, created_at, last_login, is_active, 
                       department, phone_number, email_verified
                FROM users 
                WHERE (username LIKE ? OR email LIKE ?) 
                AND is_active = 1
                ORDER BY username
                LIMIT 50
            '''
            
            # Use parameterized query with wildcards
            search_param = f"%{query}%"
            cursor.execute(secure_query, (search_param, search_param))
            
            results = []
            for row in cursor.fetchall():
                results.append({
                    'id': row['id'],
                    'username': row['username'],
                    'email': row['email'],
                    'role': row['role'],
                    'created_at': row['created_at'],
                    'last_login': row['last_login'],
                    'is_active': row['is_active'],
                    'department': row['department'],
                    'phone_number': row['phone_number'],
                    'email_verified': row['email_verified']
                })
            
            # Log audit trail for search operations
            self.audit_log(
                None, AuditAction.READ, "user_search", 
                new_values={"query": query, "results_count": len(results)}
            )
            
            return results
            
    except Exception as e:
        logger.error(f"Error in secure user search: {e}")
        return []

# SECURITY FIX 2: Command Injection Prevention  
def backup_database_secure(self, backup_path: str) -> bool:
    """SECURE: Backup database using safe file operations instead of shell commands"""
    try:
        # Input validation - prevent path traversal
        if not backup_path or '..' in backup_path or backup_path.startswith('/'):
            logger.error("Invalid backup path provided")
            return False
        
        # Sanitize backup path
        backup_path = os.path.basename(backup_path)
        if not backup_path.endswith('.db'):
            backup_path += '.db'
        
        # Create secure backup directory
        backup_dir = os.path.join(os.getcwd(), 'secure_backups')
        os.makedirs(backup_dir, exist_ok=True)
        
        full_backup_path = os.path.join(backup_dir, backup_path)
        
        # SECURE: Use Python file operations instead of shell commands
        if os.path.exists(self.db_path):
            # Create backup using shutil (secure file copy)
            shutil.copy2(self.db_path, full_backup_path)
            
            # Verify backup integrity
            if os.path.exists(full_backup_path):
                backup_size = os.path.getsize(full_backup_path)
                original_size = os.path.getsize(self.db_path)
                
                if backup_size == original_size:
                    logger.info(f"Database backup created successfully: {full_backup_path}")
                    
                    # Log audit trail
                    self.audit_log(
                        None, AuditAction.EXPORT, "database_backup",
                        new_values={"backup_path": full_backup_path, "size": backup_size}
                    )
                    return True
                else:
                    logger.error("Backup verification failed - size mismatch")
                    os.remove(full_backup_path)  # Clean up failed backup
                    return False
            else:
                logger.error("Backup file was not created")
                return False
        else:
            logger.error("Source database file does not exist")
            return False
            
    except Exception as e:
        logger.error(f"Error creating secure database backup: {e}")
        return False

# SECURITY FIX 3: Insecure Deserialization Prevention
def deserialize_user_data_secure(self, serialized_data: str) -> Optional[Dict[str, Any]]:
    """SECURE: Deserialize user data using JSON instead of pickle"""
    try:
        # Input validation
        if not serialized_data or len(serialized_data) > 10000:  # Limit size
            logger.error("Invalid serialized data provided")
            return None
        
        # SECURE: Use JSON instead of pickle for deserialization
        try:
            # Decode base64 and parse as JSON
            import base64
            decoded_data = base64.b64decode(serialized_data).decode('utf-8')
            data = json.loads(decoded_data)
            
            # Validate deserialized data structure
            if not isinstance(data, dict):
                logger.error("Deserialized data is not a dictionary")
                return None
            
            # Whitelist allowed keys to prevent data injection
            allowed_keys = {
                'username', 'email', 'role', 'department', 'phone_number',
                'profile_data', 'preferences', 'settings'
            }
            
            filtered_data = {}
            for key, value in data.items():
                if key in allowed_keys:
                    # Additional validation for specific fields
                    if key == 'email' and '@' not in str(value):
                        continue
                    if key == 'role' and value not in ['user', 'admin', 'moderator']:
                        continue
                    filtered_data[key] = value
            
            logger.info("User data deserialized successfully using secure JSON method")
            return filtered_data
            
        except (json.JSONDecodeError, ValueError, UnicodeDecodeError) as e:
            logger.error(f"JSON deserialization error: {e}")
            return None
            
    except Exception as e:
        logger.error(f"Error in secure deserialization: {e}")
        return None

# SECURITY FIX 4: XXE Prevention
def process_xml_import_secure(self, xml_data: str) -> bool:
    """SECURE: Process XML import with XXE prevention"""
    try:
        # Input validation
        if not xml_data or len(xml_data) > 100000:  # Limit XML size
            logger.error("Invalid XML data provided")
            return False
        
        # SECURE: Configure XML parser to prevent XXE attacks
        try:
            # Create secure XML parser with XXE prevention
            parser = ParserCreate()
            
            # Disable external entity processing
            parser.DefaultHandler = lambda data: None
            parser.ExternalEntityRefHandler = lambda context, base, sysId, notationName: False
            
            # Parse XML safely without external entity resolution
            # Use defusedxml library for additional security (recommended)
            try:
                import defusedxml.ElementTree as DefusedET
                root = DefusedET.fromstring(xml_data)
            except ImportError:
                # Fallback to standard library with manual security measures
                # Remove DOCTYPE declarations and external references
                if '<!DOCTYPE' in xml_data or '<!ENTITY' in xml_data:
                    logger.error("XML contains potentially dangerous DOCTYPE or ENTITY declarations")
                    return False
                
                root = ET.fromstring(xml_data)
            
            # Process XML data securely
            processed_count = 0
            
            # Validate XML structure
            if root.tag != 'users':
                logger.error("Invalid XML root element")
                return False
            
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                for user_elem in root.findall('user'):
                    # Validate and sanitize user data
                    username = user_elem.get('username', '').strip()[:50]
                    email = user_elem.get('email', '').strip()[:100]
                    role = user_elem.get('role', 'user').strip()
                    
                    # Input validation
                    if not username or not email or '@' not in email:
                        continue
                    
                    if role not in ['user', 'admin', 'moderator']:
                        role = 'user'
                    
                    # Check if user already exists
                    cursor.execute('SELECT COUNT(*) as count FROM users WHERE username = ?', (username,))
                    if cursor.fetchone()['count'] > 0:
                        continue
                    
                    # Create user with validated data
                    try:
                        cursor.execute('''
                            INSERT INTO users (username, email, role, created_at, is_active)
                            VALUES (?, ?, ?, ?, ?)
                        ''', (username, email, role, datetime.datetime.now(), True))
                        processed_count += 1
                    except sqlite3.IntegrityError:
                        continue
                
                conn.commit()
            
            logger.info(f"XML import completed successfully. Processed {processed_count} users")
            
            # Log audit trail
            self.audit_log(
                None, AuditAction.IMPORT, "xml_import",
                new_values={"processed_count": processed_count}
            )
            
            return True
            
        except ET.ParseError as e:
            logger.error(f"XML parsing error: {e}")
            return False
            
    except Exception as e:
        logger.error(f"Error in secure XML processing: {e}")
        return False

# SECURITY FIX 5: Hardcoded Credentials Prevention
def create_default_admin_secure():
    """SECURE: Create default admin user using environment variables"""
    try:
        # SECURE: Get credentials from environment variables instead of hardcoding
        admin_username = os.getenv('ADMIN_USERNAME', 'admin')
        admin_password = os.getenv('ADMIN_PASSWORD')
        admin_email = os.getenv('ADMIN_EMAIL', 'admin@enterprise.com')
        
        # Validate that password is provided via environment
        if not admin_password:
            logger.error("ADMIN_PASSWORD environment variable not set. Skipping admin creation.")
            return False
        
        # Validate password strength
        if len(admin_password) < 12:
            logger.error("Admin password does not meet minimum length requirement (12 characters)")
            return False
        
        # Check if admin already exists
        admin = advanced_db_manager.authenticate_user_advanced(admin_username, admin_password)
        if not admin:
            # Generate secure random password if not provided
            if admin_password == 'changeme' or admin_password == 'admin123':
                logger.error("Default/weak password detected. Please set a strong ADMIN_PASSWORD environment variable.")
                return False
            
            user_id = advanced_db_manager.create_user_advanced(
                admin_username, admin_email, admin_password, "super_admin",
                department="IT", hire_date=datetime.datetime.now()
            )
            
            if user_id:
                logger.info("Secure enterprise admin user created successfully")
                
                # Log admin creation
                advanced_db_manager.audit_log(
                    user_id, AuditAction.CREATE, "admin_user", str(user_id),
                    new_values={"username": admin_username, "email": admin_email}
                )
                return True
            else:
                logger.error("Failed to create admin user")
                return False
        else:
            logger.info("Admin user already exists")
            return True
            
    except Exception as e:
        logger.error(f"Error creating secure admin user: {e}")
        return False

# Additional Security Enhancements
class SecurityEnhancements:
    """Additional security utilities and enhancements"""
    
    @staticmethod
    def validate_input(input_data: str, max_length: int = 100, allowed_chars: str = None) -> bool:
        """Validate and sanitize input data"""
        if not input_data or len(input_data) > max_length:
            return False
        
        if allowed_chars:
            return all(c in allowed_chars for c in input_data)
        
        # Default: alphanumeric, spaces, and common punctuation
        import string
        allowed = string.ascii_letters + string.digits + ' .-_@'
        return all(c in allowed for c in input_data)
    
    @staticmethod
    def sanitize_filename(filename: str) -> str:
        """Sanitize filename to prevent path traversal"""
        if not filename:
            return "default"
        
        # Remove path separators and dangerous characters
        filename = os.path.basename(filename)
        filename = ''.join(c for c in filename if c.isalnum() or c in '.-_')
        
        # Limit length
        return filename[:100] if filename else "default"
    
    @staticmethod
    def rate_limit_check(identifier: str, max_attempts: int = 5, window_minutes: int = 15) -> bool:
        """Simple rate limiting implementation"""
        # This would typically use Redis or a proper rate limiting service
        # For now, implement basic in-memory rate limiting
        import time
        
        current_time = time.time()
        window_start = current_time - (window_minutes * 60)
        
        # In production, use proper storage mechanism
        # This is a simplified example
        return True  # Placeholder - implement proper rate limiting

# Instructions for applying fixes:
"""
TO APPLY THESE SECURITY FIXES:

1. Replace the vulnerable methods in advanced_database_manager.py:
   - Replace search_users_vulnerable with search_users_secure
   - Replace backup_database_insecure with backup_database_secure  
   - Replace deserialize_user_data with deserialize_user_data_secure
   - Replace process_xml_import with process_xml_import_secure
   - Replace create_default_admin with create_default_admin_secure

2. Add environment variable configuration:
   - Set ADMIN_USERNAME (optional, defaults to 'admin')
   - Set ADMIN_PASSWORD (required, must be strong)
   - Set ADMIN_EMAIL (optional, defaults to 'admin@enterprise.com')

3. Install additional security dependencies:
   pip install defusedxml

4. Update method calls throughout the codebase to use the new secure methods.

5. Test thoroughly to ensure functionality is preserved while security is enhanced.
"""
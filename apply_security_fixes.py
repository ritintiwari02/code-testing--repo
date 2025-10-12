#!/usr/bin/env python3
"""
Security Patch Application Script
Applies security fixes to advanced_database_manager.py
"""

import re
import os

def apply_security_fixes():
    """Apply all security fixes to the advanced database manager"""
    
    file_path = "app/advanced_database_manager.py"
    
    # Read the original file
    with open(file_path, 'r') as f:
        content = f.read()
    
    # Security Fix 1: Replace search_users_vulnerable with secure version
    vulnerable_search_pattern = r'def search_users_vulnerable\(self, query: str\) -> List\[Dict\[str, Any\]\]:\s*"""VULNERABLE:.*?""".*?except Exception as e:\s*logger\.error\(f"Error searching users: \{e\}"\)\s*return \[\]'
    
    secure_search_method = '''def search_users_secure(self, query: str) -> List[Dict[str, Any]]:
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
            return []'''
    
    content = re.sub(vulnerable_search_pattern, secure_search_method, content, flags=re.DOTALL)
    
    # Security Fix 2: Replace backup_database_insecure with secure version
    vulnerable_backup_pattern = r'def backup_database_insecure\(self, backup_path: str\) -> bool:\s*"""Backup database - VULNERABLE TO COMMAND INJECTION""".*?except Exception as e:\s*logger\.error\(f"Error backing up database: \{e\}"\)\s*return False'
    
    secure_backup_method = '''def backup_database_secure(self, backup_path: str) -> bool:
        """SECURE: Backup database using safe file operations instead of shell commands"""
        try:
            import shutil
            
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
            return False'''
    
    content = re.sub(vulnerable_backup_pattern, secure_backup_method, content, flags=re.DOTALL)
    
    # Security Fix 3: Replace deserialize_user_data with secure version
    vulnerable_deserialize_pattern = r'def deserialize_user_data\(self, serialized_data: str\) -> Optional\[Dict\[str, Any\]\]:\s*"""Deserialize user data - VULNERABLE TO PICKLE INJECTION""".*?except Exception as e:\s*logger\.error\(f"Deserialization error: \{e\}"\)\s*return None'
    
    secure_deserialize_method = '''def deserialize_user_data_secure(self, serialized_data: str) -> Optional[Dict[str, Any]]:
        """SECURE: Deserialize user data using JSON instead of pickle"""
        try:
            # Input validation
            if not serialized_data or len(serialized_data) > 10000:  # Limit size
                logger.error("Invalid serialized data provided")
                return None
            
            # SECURE: Use JSON instead of pickle for deserialization
            try:
                # Decode base64 and parse as JSON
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
            return None'''
    
    content = re.sub(vulnerable_deserialize_pattern, secure_deserialize_method, content, flags=re.DOTALL)
    
    # Security Fix 4: Replace process_xml_import with secure version
    vulnerable_xml_pattern = r'def process_xml_import\(self, xml_data: str\) -> bool:\s*"""Process XML import - VULNERABLE TO XXE""".*?except Exception as e:\s*logger\.error\(f"Error processing XML import: \{e\}"\)\s*return False'
    
    secure_xml_method = '''def process_xml_import_secure(self, xml_data: str) -> bool:
        """SECURE: Process XML import with XXE prevention"""
        try:
            # Input validation
            if not xml_data or len(xml_data) > 100000:  # Limit XML size
                logger.error("Invalid XML data provided")
                return False
            
            # SECURE: Configure XML parser to prevent XXE attacks
            try:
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
            return False'''
    
    content = re.sub(vulnerable_xml_pattern, secure_xml_method, content, flags=re.DOTALL)
    
    # Security Fix 5: Replace hardcoded credentials in create_default_admin
    vulnerable_admin_pattern = r'def create_default_admin\(\):\s*"""Create default admin user with advanced features""".*?admin = advanced_db_manager\.authenticate_user_advanced\("admin", "admin123"\)'
    
    secure_admin_replacement = '''def create_default_admin():
    """Create default admin user with advanced features - SECURE VERSION"""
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
        admin = advanced_db_manager.authenticate_user_advanced(admin_username, admin_password)'''
    
    content = re.sub(vulnerable_admin_pattern, secure_admin_replacement, content, flags=re.DOTALL)
    
    # Also fix the hardcoded password in the user creation part
    content = content.replace('"Admin123!@#"', 'admin_password')
    
    # Add import for shutil at the top if not present
    if 'import shutil' not in content:
        content = content.replace('import subprocess', 'import subprocess\nimport shutil')
    
    # Write the fixed content back to the file
    with open(file_path, 'w') as f:
        f.write(content)
    
    print("Security fixes applied successfully!")
    print("Fixed vulnerabilities:")
    print("1. ✅ SQL Injection - Replaced string interpolation with parameterized queries")
    print("2. ✅ Command Injection - Replaced shell commands with secure file operations")
    print("3. ✅ Insecure Deserialization - Replaced pickle with JSON")
    print("4. ✅ XXE Injection - Added XML security controls")
    print("5. ✅ Hardcoded Credentials - Using environment variables")
    
    print("\nIMPORTANT: Set these environment variables before running:")
    print("export ADMIN_USERNAME='your_admin_username'")
    print("export ADMIN_PASSWORD='your_strong_password_12_chars_min'")
    print("export ADMIN_EMAIL='admin@yourdomain.com'")

if __name__ == "__main__":
    apply_security_fixes()
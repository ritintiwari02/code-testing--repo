"""
Advanced Database Manager for Enterprise User Management System
Handles all database operations including user management, authentication, data processing,
analytics, reporting, audit trails, and enterprise features with enhanced security
"""

import sqlite3
import hashlib
import json
import datetime
import logging
import os
import time
import threading
import uuid
import re
import base64
import hmac
import secrets
from typing import Dict, List, Optional, Any, Tuple, Union
from contextlib import contextmanager
from dataclasses import dataclass, asdict
from enum import Enum
from collections import defaultdict, deque
import asyncio
import aiofiles
import concurrent.futures
from functools import wraps, lru_cache
import weakref
import gc
import psutil
import zipfile
import csv
from defusedxml import ElementTree as safe_ET
from defusedxml.ElementTree import ParseError
import shutil
from pathlib import Path
import argon2
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import jwt
import bleach
from ratelimit import limits, sleep_and_retry

# Configure logging securely
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('app.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

class UserRole(Enum):
    ADMIN = "admin"
    USER = "user"
    MODERATOR = "moderator"
    GUEST = "guest"
    SUPER_ADMIN = "super_admin"
    ANALYST = "analyst"
    AUDITOR = "auditor"

class AuditAction(Enum):
    CREATE = "create"
    READ = "read"
    UPDATE = "update"
    DELETE = "delete"
    LOGIN = "login"
    LOGOUT = "logout"
    EXPORT = "export"
    IMPORT = "import"

@dataclass
class User:
    id: int
    username: str
    email: str
    password_hash: str
    role: UserRole
    created_at: datetime.datetime
    last_login: Optional[datetime.datetime]
    is_active: bool
    profile_data: Dict[str, Any]
    failed_login_attempts: int = 0
    locked_until: Optional[datetime.datetime] = None
    two_factor_enabled: bool = False
    two_factor_secret: Optional[str] = None
    password_changed_at: Optional[datetime.datetime] = None
    email_verified: bool = False
    phone_number: Optional[str] = None
    department: Optional[str] = None
    manager_id: Optional[int] = None
    salary: Optional[float] = None
    hire_date: Optional[datetime.datetime] = None
    termination_date: Optional[datetime.datetime] = None

class DatabaseConnectionPool:
    """Database connection pool with advanced features and security"""
    
    def __init__(self, db_path: str, max_connections: int = 20):
        self._validate_db_path(db_path)
        self.db_path = db_path
        self.max_connections = max_connections
        self.connections = deque()
        self.active_connections = set()
        self.connection_count = 0
        self.lock = threading.RLock()
        self.stats = {
            'total_requests': 0,
            'active_connections': 0,
            'peak_connections': 0,
            'connection_errors': 0,
            'query_count': 0,
            'avg_query_time': 0.0
        }
    
    def _validate_db_path(self, db_path: str):
        """Validate database path for security"""
        try:
            path = Path(db_path).resolve()
            if not str(path).endswith('.db'):
                raise ValueError("Invalid database file extension")
            if not path.parent.exists():
                raise ValueError("Database directory does not exist")
        except Exception as e:
            raise ValueError(f"Invalid database path: {e}")
    
    @sleep_and_retry
    @limits(calls=100, period=60)  # Rate limit: 100 connections per minute
    def get_connection(self):
        """Get connection from pool with rate limiting"""
        with self.lock:
            self.stats['total_requests'] += 1
            
            if self.connections:
                conn = self.connections.popleft()
                self.active_connections.add(conn)
                return conn
            
            if self.connection_count < self.max_connections:
                try:
                    conn = sqlite3.connect(
                        self.db_path,
                        timeout=30.0,
                        check_same_thread=False,
                        isolation_level='IMMEDIATE'  # Prevent race conditions
                    )
                    conn.row_factory = sqlite3.Row
                    
                    # Security and performance pragmas
                    conn.execute("PRAGMA foreign_keys = ON")
                    conn.execute("PRAGMA journal_mode = WAL")
                    conn.execute("PRAGMA synchronous = NORMAL")
                    conn.execute("PRAGMA cache_size = 10000")
                    conn.execute("PRAGMA temp_store = MEMORY")
                    conn.execute("PRAGMA secure_delete = ON")
                    
                    self.connection_count += 1
                    self.active_connections.add(conn)
                    self.stats['active_connections'] = len(self.active_connections)
                    self.stats['peak_connections'] = max(
                        self.stats['peak_connections'],
                        len(self.active_connections)
                    )
                    
                    return conn
                except Exception as e:
                    self.stats['connection_errors'] += 1
                    logger.error(f"Failed to create database connection: {e}")
                    raise
            
            raise Exception("Connection pool exhausted")

class AdvancedDatabaseManager:
    """
    Enterprise-grade database manager with comprehensive features and security
    """
    
    def __init__(self, db_path: str = "enterprise.db"):
        self._validate_config()
        self.db_path = db_path
        self.connection_pool = DatabaseConnectionPool(db_path)
        self.query_cache = {}
        self.cache_lock = threading.RLock()
        self.analytics_data = defaultdict(list)
        self.performance_metrics = defaultdict(float)
        self.audit_enabled = True
        self.encryption_key = self._generate_encryption_key()
        self.fernet = Fernet(base64.urlsafe_b64encode(self.encryption_key))
        self.backup_schedule = {}
        self.data_retention_days = 365
        self.max_login_attempts = 5
        self.session_timeout = 3600
        self.password_policy = {
            'min_length': 12,
            'require_uppercase': True,
            'require_lowercase': True,
            'require_numbers': True,
            'require_special': True,
            'max_age_days': 90
        }
        self.argon2_hasher = argon2.PasswordHasher()
        self.init_database()
        self.start_background_tasks()
    
    def _validate_config(self):
        """Validate configuration settings"""
        required_env_vars = [
            'DB_SECRET_KEY',
            'JWT_SECRET_KEY',
            'ADMIN_EMAIL'
        ]
        
        missing_vars = [var for var in required_env_vars if not os.getenv(var)]
        if missing_vars:
            raise ValueError(f"Missing required environment variables: {', '.join(missing_vars)}")
    
    def _generate_encryption_key(self) -> bytes:
        """Generate secure encryption key"""
        if key := os.getenv('DB_SECRET_KEY'):
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=b'fixed_salt',  # In production, use a secure random salt
                iterations=100000,
            )
            return base64.urlsafe_b64encode(kdf.derive(key.encode()))
        raise ValueError("DB_SECRET_KEY environment variable not set")
    
    def _encrypt_sensitive_data(self, data: str) -> str:
        """Encrypt sensitive data using Fernet"""
        return self.fernet.encrypt(data.encode()).decode()
    
    def _decrypt_sensitive_data(self, encrypted_data: str) -> str:
        """Decrypt sensitive data using Fernet"""
        return self.fernet.decrypt(encrypted_data.encode()).decode()
    
    def search_users_secure(self, query: str, user_role: Optional[str] = None,
                          limit: int = 100) -> List[Dict[str, Any]]:
        """Secure user search with parameterized queries and input validation"""
        try:
            # Input validation
            if not isinstance(query, str) or not query.strip():
                raise ValueError("Invalid search query")
            if limit < 1 or limit > 1000:
                raise ValueError("Invalid limit value")
            
            # Sanitize inputs
            query = bleach.clean(query.strip())
            if user_role:
                user_role = bleach.clean(user_role)
            
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                # Use parameterized query
                base_query = '''
                    SELECT id, username, email, role, created_at, last_login,
                           is_active, department
                    FROM users 
                    WHERE (username LIKE ? OR email LIKE ?)
                '''
                params = [f'%{query}%', f'%{query}%']
                
                if user_role:
                    base_query += ' AND role = ?'
                    params.append(user_role)
                
                base_query += ' ORDER BY username LIMIT ?'
                params.append(limit)
                
                cursor.execute(base_query, params)
                return [dict(row) for row in cursor.fetchall()]
                
        except Exception as e:
            logger.error(f"Error searching users: {e}")
            raise ValueError("Invalid search parameters")
    
    def export_user_data(self, user_id: int, export_format: str = "json") -> Optional[str]:
        """Export user data with security measures"""
        try:
            # Validate input
            if not isinstance(user_id, int) or user_id < 1:
                raise ValueError("Invalid user ID")
            
            if export_format not in ["json", "csv"]:
                raise ValueError("Invalid export format")
            
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                # Get user data with parameterized query
                cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))
                user_data = dict(cursor.fetchone() or {})
                
                if not user_data:
                    raise ValueError("User not found")
                
                # Remove sensitive data
                user_data.pop('password_hash', None)
                user_data.pop('two_factor_secret', None)
                
                # Get related data
                cursor.execute('SELECT * FROM audit_logs WHERE user_id = ?', (user_id,))
                audit_data = [dict(row) for row in cursor.fetchall()]
                
                cursor.execute('SELECT * FROM file_uploads WHERE user_id = ?', (user_id,))
                file_data = [dict(row) for row in cursor.fetchall()]
                
                export_data = {
                    'user': user_data,
                    'audit_logs': audit_data,
                    'files': file_data,
                    'exported_at': datetime.datetime.now().isoformat()
                }
                
                # Create secure export directory
                export_dir = Path('secure_exports')
                export_dir.mkdir(exist_ok=True)
                
                # Generate secure filename
                filename = f"user_export_{user_id}_{uuid.uuid4().hex}.{export_format}"
                file_path = export_dir / filename
                
                # Ensure path is within allowed directory
                if not str(file_path.resolve()).startswith(str(export_dir.resolve())):
                    raise ValueError("Invalid export path")
                
                if export_format == "json":
                    with open(file_path, 'w') as f:
                        json.dump(export_data, f, indent=2, default=str)
                elif export_format == "csv":
                    with open(file_path, 'w', newline='') as f:
                        writer = csv.writer(f)
                        writer.writerow(user_data.keys())
                        writer.writerow(user_data.values())
                
                self.audit_log(user_id, AuditAction.EXPORT, "user_data", str(user_id))
                return str(file_path)
                
        except Exception as e:
            logger.error(f"Error exporting user data: {e}")
            raise ValueError("Failed to export user data")
    
    def backup_database_secure(self, backup_dir: str) -> bool:
        """Secure database backup implementation"""
        try:
            # Validate and create backup directory
            backup_path = Path(backup_dir).resolve()
            if not backup_path.exists():
                backup_path.mkdir(parents=True)
            
            # Ensure backup path is valid
            if not str(backup_path).startswith(str(Path.cwd())):
                raise ValueError("Invalid backup directory")
            
            # Generate secure backup filename
            timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
            backup_file = backup_path / f"db_backup_{timestamp}.db"
            
            with self.get_connection() as conn:
                # Create secure backup using built-in SQLite backup
                backup = sqlite3.connect(str(backup_file))
                conn.backup(backup)
                backup.close()
            
            # Encrypt backup file
            self._encrypt_backup_file(backup_file)
            
            logger.info(f"Database backed up to {backup_file}")
            return True
            
        except Exception as e:
            logger.error(f"Backup failed: {e}")
            return False
    
    def _encrypt_backup_file(self, backup_file: Path):
        """Encrypt backup file"""
        try:
            with open(backup_file, 'rb') as f:
                data = f.read()
            
            encrypted_data = self.fernet.encrypt(data)
            
            with open(str(backup_file) + '.encrypted', 'wb') as f:
                f.write(encrypted_data)
            
            # Remove unencrypted backup
            backup_file.unlink()
            
        except Exception as e:
            logger.error(f"Backup encryption failed: {e}")
            raise
    
    def process_xml_import_secure(self, xml_data: str) -> bool:
        """Process XML import with security measures"""
        try:
            # Use defusedxml to prevent XXE attacks
            try:
                root = safe_ET.fromstring(xml_data)
            except ParseError as e:
                logger.error(f"XML parsing error: {e}")
                return False
            
            for user_elem in root.findall('user'):
                try:
                    # Extract and validate data
                    username = bleach.clean(user_elem.find('username').text or '')
                    email = bleach.clean(user_elem.find('email').text or '')
                    password = user_elem.find('password').text
                    role = bleach.clean(user_elem.find('role').text or 'user')
                    
                    if not all([username, email, password]):
                        raise ValueError("Missing required user data")
                    
                    if not self._validate_email(email):
                        raise ValueError(f"Invalid email: {email}")
                    
                    if role not in [r.value for r in UserRole]:
                        role = 'user'
                    
                    # Create user with secure password handling
                    self.create_user_advanced(username, email, password, role)
                    
                except Exception as e:
                    logger.error(f"Error processing user import: {e}")
                    continue
            
            return True
            
        except Exception as e:
            logger.error(f"XML import error: {e}")
            return False
    
    def _validate_email(self, email: str) -> bool:
        """Validate email format"""
        email_pattern = re.compile(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
        return bool(email_pattern.match(email))
    
    def create_user_advanced(self, username: str, email: str, password: str,
                           role: str = "user", **kwargs) -> Optional[int]:
        """Create new user with enhanced security"""
        try:
            # Input validation
            if not all([username, email, password]):
                raise ValueError("Missing required fields")
            
            username = bleach.clean(username)
            email = bleach.clean(email)
            
            if not self._validate_email(email):
                raise ValueError("Invalid email format")
            
            if not self._validate_password_policy(password):
                raise ValueError("Password does not meet policy requirements")
            
            # Hash password using Argon2
            password_hash = self.argon2_hasher.hash(password)
            
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                # Check for existing user
                cursor.execute(
                    "SELECT 1 FROM users WHERE username = ? OR email = ?",
                    (username, email)
                )
                if cursor.fetchone():
                    raise ValueError("Username or email already exists")
                
                # Insert new user with parameterized query
                cursor.execute('''
                    INSERT INTO users (
                        username, email, password_hash, role, department,
                        manager_id, salary, hire_date, phone_number,
                        password_changed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    username, email, password_hash, role,
                    kwargs.get('department'),
                    kwargs.get('manager_id'),
                    kwargs.get('salary'),
                    kwargs.get('hire_date'),
                    kwargs.get('phone_number'),
                    datetime.datetime.now()
                ))
                
                user_id = cursor.lastrowid
                conn.commit()
                
                self.audit_log(
                    user_id, AuditAction.CREATE, "user", str(user_id),
                    new_values={"username": username, "email": email, "role": role}
                )
                
                return user_id
                
        except Exception as e:
            logger.error(f"Error creating user: {e}")
            raise ValueError(str(e))
    
    def _validate_password_policy(self, password: str) -> bool:
        """Validate password against security policy"""
        policy = self.password_policy
        
        if len(password) < policy['min_length']:
            return False
        
        if policy['require_uppercase'] and not re.search(r'[A-Z]', password):
            return False
        
        if policy['require_lowercase'] and not re.search(r'[a-z]', password):
            return False
        
        if policy['require_numbers'] and not re.search(r'\d', password):
            return False
        
        if policy['require_special'] and not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            return False
        
        # Check against common passwords (implement as needed)
        return True
    
    @sleep_and_retry
    @limits(calls=5, period=60)  # Rate limit: 5 attempts per minute
    def authenticate_user_advanced(self, username: str, password: str,
                                ip_address: Optional[str] = None,
                                user_agent: Optional[str] = None,
                                two_factor_code: Optional[str] = None) -> Optional[User]:
        """Secure user authentication with rate limiting"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                # Get user with parameterized query
                cursor.execute('''
                    SELECT * FROM users 
                    WHERE username = ? AND is_active = 1
                ''', (username,))
                
                row = cursor.fetchone()
                if not row:
                    self.audit_log(
                        None, AuditAction.LOGIN, "user", username,
                        success=False, error_message="User not found",
                        ip_address=ip_address, user_agent=user_agent
                    )
                    return None
                
                # Check account lockout
                if row['locked_until'] and \
                   datetime.datetime.fromisoformat(row['locked_until']) > datetime.datetime.now():
                    self.audit_log(
                        row['id'], AuditAction.LOGIN, "user", str(row['id']),
                        success=False, error_message="Account locked",
                        ip_address=ip_address, user_agent=user_agent
                    )
                    raise ValueError("Account is locked")
                
                # Verify password
                try:
                    self.argon2_hasher.verify(row['password_hash'], password)
                    # Check if password needs rehash
                    if self.argon2_hasher.check_needs_rehash(row['password_hash']):
                        new_hash = self.argon2_hasher.hash(password)
                        cursor.execute(
                            "UPDATE users SET password_hash = ? WHERE id = ?",
                            (new_hash, row['id'])
                        )
                        conn.commit()
                except argon2.exceptions.VerifyMismatchError:
                    return self._handle_failed_login(cursor, conn, row, ip_address, user_agent)
                
                # Verify 2FA if enabled
                if row['two_factor_enabled'] and not self._verify_two_factor(
                    row['two_factor_secret'], two_factor_code
                ):
                    self.audit_log(
                        row['id'], AuditAction.LOGIN, "user", str(row['id']),
                        success=False, error_message="Invalid 2FA code",
                        ip_address=ip_address, user_agent=user_agent
                    )
                    return None
                
                # Reset failed attempts and update last login
                cursor.execute('''
                    UPDATE users 
                    SET last_login = CURRENT_TIMESTAMP,
                        failed_login_attempts = 0,
                        locked_until = NULL
                    WHERE id = ?
                ''', (row['id'],))
                conn.commit()
                
                user = User(
                    id=row['id'],
                    username=row['username'],
                    email=row['email'],
                    password_hash=row['password_hash'],
                    role=UserRole(row['role']),
                    created_at=datetime.datetime.fromisoformat(row['created_at']),
                    last_login=datetime.datetime.now(),
                    is_active=bool(row['is_active']),
                    profile_data=json.loads(row['profile_data']),
                    failed_login_attempts=0,
                    two_factor_enabled=bool(row['two_factor_enabled']),
                    email_verified=bool(row['email_verified']),
                    phone_number=row['phone_number'],
                    department=row['department'],
                    manager_id=row['manager_id'],
                    salary=row['salary']
                )
                
                self.audit_log(
                    user.id, AuditAction.LOGIN, "user", str(user.id),
                    success=True, ip_address=ip_address, user_agent=user_agent
                )
                
                return user
                
        except Exception as e:
            logger.error(f"Authentication error: {e}")
            raise ValueError("Authentication failed")
    
    def _handle_failed_login(self, cursor, conn, user_row: sqlite3.Row,
                           ip_address: Optional[str], user_agent: Optional[str]) -> None:
        """Handle failed login attempt securely"""
        failed_attempts = user_row['failed_login_attempts'] + 1
        locked_until = None
        
        if failed_attempts >= self.max_login_attempts:
            locked_until = datetime.datetime.now() + datetime.timedelta(minutes=30)
        
        cursor.execute('''
            UPDATE users 
            SET failed_login_attempts = ?,
                locked_until = ?
            WHERE id = ?
        ''', (failed_attempts, locked_until, user_row['id']))
        conn.commit()
        
        self.audit_log(
            user_row['id'], AuditAction.LOGIN, "user", str(user_row['id']),
            success=False,
            error_message=f"Invalid password (attempt {failed_attempts})",
            ip_address=ip_address, user_agent=user_agent
        )
        
        if locked_until:
            raise ValueError("Account has been locked due to too many failed attempts")
        return None

if __name__ == "__main__":
    # Initialize with environment variables
    db_manager = AdvancedDatabaseManager(os.getenv('DB_PATH', 'enterprise.db'))
    logger.info("Advanced database manager initialized successfully")
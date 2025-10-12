"""
Advanced Database Manager for Enterprise User Management System
Handles all database operations including user management, authentication, data processing,
analytics, reporting, audit trails, and enterprise features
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
import pickle
import base64
import hmac
import secrets
import subprocess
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
import xml.etree.ElementTree as ET

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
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

@dataclass
class Session:
    session_id: str
    user_id: int
    created_at: datetime.datetime
    expires_at: datetime.datetime
    ip_address: str
    user_agent: str
    is_mobile: bool = False
    location: Optional[str] = None
    device_fingerprint: Optional[str] = None

@dataclass
class AuditLog:
    id: int
    user_id: Optional[int]
    action: AuditAction
    resource_type: str
    resource_id: Optional[str]
    old_values: Optional[Dict[str, Any]]
    new_values: Optional[Dict[str, Any]]
    timestamp: datetime.datetime
    ip_address: Optional[str]
    user_agent: Optional[str]
    success: bool
    error_message: Optional[str]

class DatabaseConnectionPool:
    """Database connection pool with advanced features"""
    
    def __init__(self, db_path: str, max_connections: int = 20):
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
        
    def get_connection(self):
        """Get connection from pool"""
        with self.lock:
            self.stats['total_requests'] += 1
            
            if self.connections:
                conn = self.connections.popleft()
                self.active_connections.add(conn)
                return conn
            
            if self.connection_count < self.max_connections:
                try:
                    conn = sqlite3.connect(self.db_path, timeout=30.0, check_same_thread=False)
                    conn.row_factory = sqlite3.Row
                    conn.execute("PRAGMA foreign_keys = ON")
                    conn.execute("PRAGMA journal_mode = WAL")
                    conn.execute("PRAGMA synchronous = NORMAL")
                    conn.execute("PRAGMA cache_size = 10000")
                    def _encrypt_data(self, data: str) -> str:
                        """Encrypt sensitive data"""
                        try:
                            import cryptography.fernet
                            f = cryptography.fernet.Fernet(base64.urlsafe_b64encode(self.encryption_key))
                            return f.encrypt(data.encode()).decode()
                        except ImportError:
                            # If cryptography module is not available, raise an error
                            raise ImportError(
                                "The 'cryptography' module is required for encryption. "
                                "Please install it with: pip install cryptography"
                            )
                        except Exception as e:
                            raise ValueError(f"Encryption error: {e}")
    
    def _decrypt_data(self, encrypted_data: str) -> str:
    """Decrypt sensitive data"""
    try:
        import cryptography.fernet
        f = cryptography.fernet.Fernet(base64.urlsafe_b64encode(self.encryption_key))
        return f.decrypt(encrypted_data.encode()).decode()
    except ImportError:
        # If cryptography module is not available, raise an error
        raise ImportError(
            "The 'cryptography' module is required for decryption. "
            "Please install it with: pip install cryptography"
        )
    except Exception as e:
        raise ValueError(f"Decryption error: {e}")
    """SQL query builder with security features"""
    
    def __init__(self):
        self.query = ""
        self.params = []
        self.joins = []
        self.conditions = []
        self.order_by = []
        self.group_by = []
        self.having = []
        self.limit_value = None
        self.offset_value = None
    
    def select(self, columns: Union[str, List[str]], table: str):
        """Start SELECT query"""
        if isinstance(columns, list):
            columns = ", ".join(columns)
        self.query = f"SELECT {columns} FROM {table}"
        return self
    
    def join(self, table: str, condition: str, join_type: str = "INNER"):
        """Add JOIN clause"""
        self.joins.append(f"{join_type} JOIN {table} ON {condition}")
        return self
    
    def where(self, condition: str, *params):
        """Add WHERE condition"""
        self.conditions.append(condition)
        self.params.extend(params)
        return self
    
    def order(self, column: str, direction: str = "ASC"):
        """Add ORDER BY clause"""
        self.order_by.append(f"{column} {direction}")
        return self
    
    def limit(self, count: int, offset: int = 0):
        """Add LIMIT clause"""
        self.limit_value = count
        self.offset_value = offset
        return self
    
    def build(self) -> Tuple[str, List]:
        """Build final query"""
        query_parts = [self.query]
        
        if self.joins:
            query_parts.extend(self.joins)
        
        if self.conditions:
            query_parts.append("WHERE " + " AND ".join(self.conditions))
        
        if self.group_by:
            query_parts.append("GROUP BY " + ", ".join(self.group_by))
        
        if self.having:
            query_parts.append("HAVING " + " AND ".join(self.having))
        
        if self.order_by:
            query_parts.append("ORDER BY " + ", ".join(self.order_by))
        
        if self.limit_value:
            query_parts.append(f"LIMIT {self.limit_value}")
            if self.offset_value:
                query_parts.append(f"OFFSET {self.offset_value}")
        
        return " ".join(query_parts), self.params

class AdvancedDatabaseManager:
    """
    Enterprise-grade database manager with comprehensive features
    Supports user management, session handling, audit trails, analytics, reporting,
    data export/import, backup/restore, and advanced security features
    """
    
    def __init__(self, db_path: str = "enterprise.db"):
        self.db_path = db_path
        self.connection_pool = DatabaseConnectionPool(db_path)
        self.query_cache = {}
        self.cache_lock = threading.RLock()
        self.analytics_data = defaultdict(list)
        self.performance_metrics = defaultdict(float)
        self.audit_enabled = True
        self.encryption_key = self._generate_encryption_key()
        self.backup_schedule = {}
        self.data_retention_days = 365
        self.max_login_attempts = 5
        self.session_timeout = 3600  # 1 hour
        self.password_policy = {
            'min_length': 8,
            'require_uppercase': True,
            'require_lowercase': True,
            'require_numbers': True,
            'require_special': True,
            'max_age_days': 90
        }
        self.init_database()
        self.start_background_tasks()
        
    def _generate_encryption_key(self) -> bytes:
        """Generate encryption key for sensitive data"""
        return secrets.token_bytes(32)
    
    def _encrypt_data(self, data: str) -> str:
        """Encrypt sensitive data"""
        try:
            import cryptography.fernet
            f = cryptography.fernet.Fernet(base64.urlsafe_b64encode(self.encryption_key))
            return f.encrypt(data.encode()).decode()
        except ImportError:
            # Fallback to base64 (NOT SECURE - just for demo)
            return base64.b64encode(data.encode()).decode()
    
    def _decrypt_data(self, encrypted_data: str) -> str:
        """Decrypt sensitive data"""
        try:
            import cryptography.fernet
            f = cryptography.fernet.Fernet(base64.urlsafe_b64encode(self.encryption_key))
            return f.decrypt(encrypted_data.encode()).decode()
        except ImportError:
            # Fallback to base64 (NOT SECURE - just for demo)
            return base64.b64decode(encrypted_data.encode()).decode()
    
    def init_database(self):
        """Initialize database with all required tables and indexes"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # Users table with extended fields
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'user',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_login TIMESTAMP,
                    is_active BOOLEAN DEFAULT 1,
                    profile_data TEXT DEFAULT '{}',
                    failed_login_attempts INTEGER DEFAULT 0,
                    locked_until TIMESTAMP,
                    two_factor_enabled BOOLEAN DEFAULT 0,
                    two_factor_secret TEXT,
                    password_changed_at TIMESTAMP,
                    email_verified BOOLEAN DEFAULT 0,
                    phone_number TEXT,
                    department TEXT,
                    manager_id INTEGER,
                    salary REAL,
                    hire_date TIMESTAMP,
                    termination_date TIMESTAMP,
                    FOREIGN KEY (manager_id) REFERENCES users (id)
                )
            ''')
            
            # Enhanced sessions table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    expires_at TIMESTAMP NOT NULL,
                    ip_address TEXT,
                    user_agent TEXT,
                    is_mobile BOOLEAN DEFAULT 0,
                    location TEXT,
                    device_fingerprint TEXT,
                    last_activity TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (user_id) REFERENCES users (id)
                )
            ''')
            
            # Comprehensive audit logs
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER,
                    action TEXT NOT NULL,
                    resource_type TEXT NOT NULL,
                    resource_id TEXT,
                    old_values TEXT,
                    new_values TEXT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    ip_address TEXT,
                    user_agent TEXT,
                    success BOOLEAN DEFAULT 1,
                    error_message TEXT,
                    session_id TEXT,
                    FOREIGN KEY (user_id) REFERENCES users (id),
                    FOREIGN KEY (session_id) REFERENCES sessions (session_id)
                )
            ''')
            
            # File uploads with metadata
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS file_uploads (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    filename TEXT NOT NULL,
                    original_filename TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    file_size INTEGER,
                    mime_type TEXT,
                    file_hash TEXT,
                    upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    is_processed BOOLEAN DEFAULT 0,
                    processing_status TEXT DEFAULT 'pending',
                    metadata TEXT DEFAULT '{}',
                    virus_scan_result TEXT,
                    access_count INTEGER DEFAULT 0,
                    last_accessed TIMESTAMP,
                    expiry_date TIMESTAMP,
                    FOREIGN KEY (user_id) REFERENCES users (id)
                )
            ''')
            
            # Advanced analytics
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS analytics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    metric_name TEXT NOT NULL,
                    metric_value REAL,
                    metric_type TEXT DEFAULT 'counter',
                    dimensions TEXT DEFAULT '{}',
                    metadata TEXT DEFAULT '{}',
                    recorded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    aggregation_period TEXT DEFAULT 'hour',
                    tags TEXT DEFAULT '[]'
                )
            ''')
            
            # Configuration with versioning
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS app_config (
                    key TEXT NOT NULL,
                    value TEXT NOT NULL,
                    description TEXT,
                    version INTEGER DEFAULT 1,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_by INTEGER,
                    is_encrypted BOOLEAN DEFAULT 0,
                    PRIMARY KEY (key, version),
                    FOREIGN KEY (updated_by) REFERENCES users (id)
                )
            ''')
            
            # Data export/import jobs
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS data_jobs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    job_type TEXT NOT NULL,
                    status TEXT DEFAULT 'pending',
                    created_by INTEGER NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    started_at TIMESTAMP,
                    completed_at TIMESTAMP,
                    file_path TEXT,
                    parameters TEXT DEFAULT '{}',
                    progress INTEGER DEFAULT 0,
                    total_records INTEGER DEFAULT 0,
                    processed_records INTEGER DEFAULT 0,
                    error_message TEXT,
                    result_data TEXT DEFAULT '{}',
                    FOREIGN KEY (created_by) REFERENCES users (id)
                )
            ''')
            
            # Notifications system
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS notifications (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    title TEXT NOT NULL,
                    message TEXT NOT NULL,
                    notification_type TEXT DEFAULT 'info',
                    is_read BOOLEAN DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    read_at TIMESTAMP,
                    expires_at TIMESTAMP,
                    action_url TEXT,
                    metadata TEXT DEFAULT '{}',
                    FOREIGN KEY (user_id) REFERENCES users (id)
                )
            ''')
            
            # API keys and tokens
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS api_keys (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    key_name TEXT NOT NULL,
                    api_key TEXT UNIQUE NOT NULL,
                    api_secret TEXT,
                    permissions TEXT DEFAULT '[]',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    expires_at TIMESTAMP,
                    last_used TIMESTAMP,
                    usage_count INTEGER DEFAULT 0,
                    is_active BOOLEAN DEFAULT 1,
                    rate_limit INTEGER DEFAULT 1000,
                    FOREIGN KEY (user_id) REFERENCES users (id)
                )
            ''')
            
            # System health monitoring
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS system_health (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    metric_name TEXT NOT NULL,
                    metric_value REAL NOT NULL,
                    status TEXT DEFAULT 'ok',
                    threshold_warning REAL,
                    threshold_critical REAL,
                    recorded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    metadata TEXT DEFAULT '{}'
                )
            ''')
            
            # Create indexes for performance
            indexes = [
                "CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)",
                "CREATE INDEX IF NOT EXISTS idx_users_username ON users(username)",
                "CREATE INDEX IF NOT EXISTS idx_users_role ON users(role)",
                "CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id)",
                "CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at)",
                "CREATE INDEX IF NOT EXISTS idx_audit_user_id ON audit_logs(user_id)",
                "CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp)",
                "CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action)",
                "CREATE INDEX IF NOT EXISTS idx_files_user_id ON file_uploads(user_id)",
                "CREATE INDEX IF NOT EXISTS idx_analytics_metric ON analytics(metric_name)",
                "CREATE INDEX IF NOT EXISTS idx_analytics_time ON analytics(recorded_at)",
                "CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id)",
                "CREATE INDEX IF NOT EXISTS idx_api_keys_user ON api_keys(user_id)",
                "CREATE INDEX IF NOT EXISTS idx_health_metric ON system_health(metric_name)"
            ]
            
            for index_sql in indexes:
                cursor.execute(index_sql)
            
            conn.commit()
            logger.info("Advanced database initialized successfully")
    
    @contextmanager
    def get_connection(self):
        """Get database connection from pool"""
        conn = None
        try:
            conn = self.connection_pool.get_connection()
            yield conn
        finally:
            if conn:
                self.connection_pool.return_connection(conn)
    
    def audit_log(self, user_id: Optional[int], action: AuditAction, resource_type: str,
                  resource_id: Optional[str] = None, old_values: Optional[Dict] = None,
                  new_values: Optional[Dict] = None, ip_address: Optional[str] = None,
                  user_agent: Optional[str] = None, success: bool = True,
                  error_message: Optional[str] = None, session_id: Optional[str] = None):
        """Log audit trail"""
        if not self.audit_enabled:
            return
        
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO audit_logs (
                        user_id, action, resource_type, resource_id, old_values,
                        new_values, ip_address, user_agent, success, error_message, session_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    user_id, action.value, resource_type, resource_id,
                    json.dumps(old_values) if old_values else None,
                    json.dumps(new_values) if new_values else None,
                    ip_address, user_agent, success, error_message, session_id
                ))
                conn.commit()
        except Exception as e:
            logger.error(f"Failed to log audit trail: {e}")
    
    def create_user_advanced(self, username: str, email: str, password: str, role: str = "user",
                           department: str = None, manager_id: int = None, salary: float = None,
                           hire_date: datetime.datetime = None, phone_number: str = None) -> Optional[int]:
        """Create a new user with advanced features"""
        try:
            # Validate password policy
            if not self._validate_password_policy(password):
                raise ValueError("Password does not meet policy requirements")
            
            # Hash password with salt
            salt = secrets.token_hex(16)
            password_hash = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 100000)
            password_hash_str = f"{salt}:{password_hash.hex()}"
            
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO users (
                        username, email, password_hash, role, department, manager_id,
                        salary, hire_date, phone_number, password_changed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    username, email, password_hash_str, role, department, manager_id,
                    salary, hire_date, phone_number, datetime.datetime.now()
                def search_users_secure(self, query: str, user_role: str = None, limit: int = 100) -> List[Dict[str, Any]]:
                    """Secure user search with parameterized queries"""
                    try:
                        with self.get_connection() as conn:
                            cursor = conn.cursor()
            
                            # Build secure query with parameters
                            base_query = '''
                SELECT id, username, email, role, created_at, last_login, is_active, department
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
                        return []
    def _validate_password_policy(self, password: str) -> bool:
        def backup_database_secure(self, backup_path: str) -> bool:
            """Backup database securely"""
            try:
        # Validate backup path
        backup_dir = os.path.dirname(os.path.abspath(backup_path))
        if not os.path.exists(backup_dir):
            os.makedirs(backup_dir)

        # Use subprocess with list arguments (no shell=True)
        result = subprocess.run(
            ['sqlite3', self.db_path, '.backup', backup_path],
            capture_output=True,
            text=True
        )
        
        if result.returncode == 0:
            logger.info(f"Database backed up to {backup_path}")
            return True
        else:
            logger.error(f"Backup failed: {result.stderr}")
            return False
            
            except Exception as e:
        logger.error(f"Error backing up database: {e}")
        return False
        return True
    
def deserialize_user_data(self, serialized_data: str) -> Optional[Dict[str, Any]]:
    
    """Deserialize user data securely using JSON"""
    
    try:
    
        # Use JSON instead of pickle for safe deserialization
    
        data = json.loads(serialized_data)
    
        return data
        
    
    except Exception as e:
    
        logger.error(f"Deserialization error: {e}")
    
        return None
                
                def process_xml_import(self, xml_data: str) -> bool:
                    """Process XML import with security controls"""
                    try:
                        # Create secure parser with entity restrictions
                        parser = ET.XMLParser()
                        parser.entity_declaration = lambda *args, **kwargs: None  # Disable entity declarations
                        parser.dtd_declaration = lambda *args, **kwargs: None     # Disable DTD
                        parser.entity_reference = lambda *args, **kwargs: None    # Disable entity references
        
                        root = ET.fromstring(xml_data, parser=parser)
        
                        for user_elem in root.findall('user'):
                            username = user_elem.find('username').text
                            email = user_elem.find('email').text
                            password = user_elem.find('password').text
                            role = user_elem.find('role').text if user_elem.find('role') is not None else 'user'
            
                            self.create_user_advanced(username, email, password, role)
        
                        return True
        
                    except Exception as e:
                        logger.error(f"XML import error: {e}")
                        return False
                    # Legacy hash format
                    def export_user_data(self, user_id: int, export_format: str = "json") -> Optional[str]:
                        """Export user data with security controls"""
                        try:
                            with self.get_connection() as conn:
                                cursor = conn.cursor()
            
                                # Get user data
                                cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))
                                user_data = dict(cursor.fetchone())
            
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
            
                                # Secure path handling
                                base_export_dir = "exports"
                                if not os.path.exists(base_export_dir):
                                    os.makedirs(base_export_dir)
                
                                filename = f"user_export_{user_id}_{int(time.time())}.{export_format}"
                                file_path = os.path.join(base_export_dir, filename)
            
                                # Validate final path is within exports directory
                                if not os.path.abspath(file_path).startswith(os.path.abspath(base_export_dir)):
                                    raise ValueError("Invalid export path")
            
                                if export_format == "json":
                                    with open(file_path, 'w') as f:
                    json.dump(export_data, f, indent=2, default=str)
                                elif export_format == "csv":
                                    # Simplified CSV export
                                    with open(file_path, 'w', newline='') as f:
                    writer = csv.writer(f)
                    writer.writerow(user_data.keys())
                    writer.writerow(user_data.values())
            
                                self.audit_log(user_id, AuditAction.EXPORT, "user_data", str(user_id))
                                return file_path
            
                        except Exception as e:
                            logger.error(f"Error exporting user data: {e}")
                            return None
        except Exception as e:
            def execute_raw_query(self, query: str, params: tuple = None) -> List[Dict[str, Any]]:
                """Execute raw SQL query with required parameterization"""
                try:
                    with self.get_connection() as conn:
            cursor = conn.cursor()
            if not params:
                raise ValueError("Parameters are required for raw queries")
                
            cursor.execute(query, params)
            
            if query.strip().upper().startswith('SELECT'):
                return [dict(row) for row in cursor.fetchall()]
            else:
                conn.commit()
                return [{'affected_rows': cursor.rowcount}]
                
                except Exception as e:
                    logger.error(f"Raw query error: {e}")
                    return []
        self.audit_log(user_row['id'], AuditAction.LOGIN, "user", str(user_row['id']),
                     success=False, error_message=f"Invalid password (attempt {failed_attempts})",
                     ip_address=ip_address, user_agent=user_agent)
        
        return None
    
    def _verify_two_factor(self, secret: str, code: str) -> bool:
        """Verify 2FA code"""
        if not secret or not code:
            return False
        
        try:
            import pyotp
            totp = pyotp.TOTP(secret)
            return totp.verify(code)
        except ImportError:
            # Fallback verification (NOT SECURE - just for demo)
            return code == "123456"
    
    def search_users_secure(self, query: str, user_role: str = None, limit: int = 100) -> List[Dict[str, Any]]:
        """Secure user search with parameterized queries"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                # Build secure query with parameters
                base_query = '''
                    SELECT id, username, email, role, created_at, last_login, is_active, department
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
            return []
    
    def search_users_vulnerable(self, query: str) -> List[Dict[str, Any]]:
        """VULNERABLE: Search users - SQL injection vulnerability"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                # CRITICAL VULNERABILITY: String interpolation allows SQL injection
                sql_query = f"""
                    SELECT id, username, email, role, created_at, salary, department 
                    FROM users 
                    WHERE username LIKE '%{query}%' 
                    OR email LIKE '%{query}%'
                    OR department LIKE '%{query}%'
                """
                cursor.execute(sql_query)
                return [dict(row) for row in cursor.fetchall()]
                
        except Exception as e:
            logger.error(f"Error searching users: {e}")
            return []
    
    def export_user_data(self, user_id: int, export_format: str = "json") -> Optional[str]:
        """Export user data - VULNERABLE TO PATH TRAVERSAL"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                # Get user data
                cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))
                user_data = dict(cursor.fetchone())
                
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
                
                # VULNERABILITY: No path validation - allows directory traversal
                filename = f"user_export_{user_id}_{int(time.time())}.{export_format}"
                file_path = f"exports/{filename}"
                
                os.makedirs("exports", exist_ok=True)
                
                if export_format == "json":
                    with open(file_path, 'w') as f:
                        json.dump(export_data, f, indent=2, default=str)
                elif export_format == "csv":
                    # Simplified CSV export
                    with open(file_path, 'w', newline='') as f:
                        writer = csv.writer(f)
                        writer.writerow(user_data.keys())
                        writer.writerow(user_data.values())
                
                self.audit_log(user_id, AuditAction.EXPORT, "user_data", str(user_id))
                return file_path
                
        except Exception as e:
            logger.error(f"Error exporting user data: {e}")
            return None
    
    def execute_raw_query(self, query: str, params: tuple = None) -> List[Dict[str, Any]]:
        """Execute raw SQL query - DANGEROUS FUNCTION"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                if params:
                    cursor.execute(query, params)
                else:
                    # VULNERABILITY: Allows arbitrary SQL execution
                    cursor.execute(query)
                
                if query.strip().upper().startswith('SELECT'):
                    return [dict(row) for row in cursor.fetchall()]
                else:
                    conn.commit()
                    return [{'affected_rows': cursor.rowcount}]
                    
        except Exception as e:
            logger.error(f"Raw query error: {e}")
            return []
    
    def backup_database_insecure(self, backup_path: str) -> bool:
        """Backup database - VULNERABLE TO COMMAND INJECTION"""
        try:
            # VULNERABILITY: Command injection through backup_path
            command = f"sqlite3 {self.db_path} .dump > {backup_path}"
            result = subprocess.run(command, shell=True, capture_output=True, text=True)
            
            if result.returncode == 0:
                logger.info(f"Database backed up to {backup_path}")
                return True
            else:
                logger.error(f"Backup failed: {result.stderr}")
                return False
                
        except Exception as e:
            logger.error(f"Error backing up database: {e}")
            return False
    
    def deserialize_user_data(self, serialized_data: str) -> Optional[Dict[str, Any]]:
        """Deserialize user data - VULNERABLE TO PICKLE INJECTION"""
        try:
            # VULNERABILITY: Pickle deserialization allows code execution
            data = pickle.loads(base64.b64decode(serialized_data))
            return data
        except Exception as e:
            logger.error(f"Deserialization error: {e}")
            return None
    
    def process_xml_import(self, xml_data: str) -> bool:
        """Process XML import - VULNERABLE TO XXE"""
        try:
            # VULNERABILITY: XML External Entity (XXE) injection
            root = ET.fromstring(xml_data)
            
            for user_elem in root.findall('user'):
                username = user_elem.find('username').text
                email = user_elem.find('email').text
                password = user_elem.find('password').text
                role = user_elem.find('role').text if user_elem.find('role') is not None else 'user'
                
                self.create_user_advanced(username, email, password, role)
            
            return True
            
        except Exception as e:
            logger.error(f"XML import error: {e}")
            return False
    
    def get_user_analytics(self, user_id: int, days: int = 30) -> Dict[str, Any]:
        """Get comprehensive user analytics"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                analytics = {}
                
                # Login frequency
                cursor.execute('''
                    SELECT COUNT(*) as login_count
                    FROM audit_logs 
                    WHERE user_id = ? AND action = 'login' 
                    AND timestamp >= datetime('now', '-{} days')
                '''.format(days), (user_id,))
                analytics['login_count'] = cursor.fetchone()['login_count']
                
                # File uploads
                cursor.execute('''
                    SELECT COUNT(*) as upload_count, COALESCE(SUM(file_size), 0) as total_size
                    FROM file_uploads 
                    WHERE user_id = ? AND upload_date >= datetime('now', '-{} days')
                '''.format(days), (user_id,))
                row = cursor.fetchone()
                analytics['upload_count'] = row['upload_count']
                analytics['total_upload_size'] = row['total_size']
                
                # Activity by hour
                cursor.execute('''
                    SELECT strftime('%H', timestamp) as hour, COUNT(*) as activity_count
                    FROM audit_logs 
                    WHERE user_id = ? AND timestamp >= datetime('now', '-{} days')
                    GROUP BY strftime('%H', timestamp)
                    ORDER BY hour
                '''.format(days), (user_id,))
                analytics['activity_by_hour'] = {row['hour']: row['activity_count'] for row in cursor.fetchall()}
                
                # Most common actions
                cursor.execute('''
                    SELECT action, COUNT(*) as action_count
                    FROM audit_logs 
                    WHERE user_id = ? AND timestamp >= datetime('now', '-{} days')
                    GROUP BY action
                    ORDER BY action_count DESC
                    LIMIT 10
                '''.format(days), (user_id,))
                analytics['top_actions'] = {row['action']: row['action_count'] for row in cursor.fetchall()}
                
                return analytics
                
        except Exception as e:
            logger.error(f"Error getting user analytics: {e}")
            return {}
    
    def generate_system_report(self) -> Dict[str, Any]:
        """Generate comprehensive system report"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                report = {
                    'generated_at': datetime.datetime.now().isoformat(),
                    'database_info': {},
                    'user_statistics': {},
                    'security_metrics': {},
                    'performance_metrics': {},
                    'system_health': {}
                }
                
                # Database info
                cursor.execute("SELECT COUNT(*) as total FROM users")
                report['database_info']['total_users'] = cursor.fetchone()['total']
                
                cursor.execute("SELECT COUNT(*) as total FROM sessions WHERE expires_at > CURRENT_TIMESTAMP")
                report['database_info']['active_sessions'] = cursor.fetchone()['total']
                
                cursor.execute("SELECT COUNT(*) as total FROM audit_logs")
                report['database_info']['total_audit_logs'] = cursor.fetchone()['total']
                
                # User statistics
                cursor.execute("SELECT role, COUNT(*) as count FROM users GROUP BY role")
                report['user_statistics']['users_by_role'] = {row['role']: row['count'] for row in cursor.fetchall()}
                
                cursor.execute('''
                    SELECT COUNT(*) as active FROM users 
                    WHERE last_login >= datetime('now', '-30 days')
                ''')
                report['user_statistics']['active_users_30d'] = cursor.fetchone()['active']
                
                # Security metrics
                cursor.execute('''
                    SELECT COUNT(*) as failed_logins FROM audit_logs 
                    WHERE action = 'login' AND success = 0 
                    AND timestamp >= datetime('now', '-24 hours')
                ''')
                report['security_metrics']['failed_logins_24h'] = cursor.fetchone()['failed_logins']
                
                cursor.execute("SELECT COUNT(*) as locked FROM users WHERE locked_until > CURRENT_TIMESTAMP")
                report['security_metrics']['locked_accounts'] = cursor.fetchone()['locked']
                
                # Performance metrics
                report['performance_metrics']['connection_pool'] = self.connection_pool.stats
                
                # System health
                report['system_health']['database_size'] = os.path.getsize(self.db_path) if os.path.exists(self.db_path) else 0
                report['system_health']['memory_usage'] = psutil.Process().memory_info().rss
                report['system_health']['cpu_percent'] = psutil.cpu_percent()
                
                return report
                
        except Exception as e:
            logger.error(f"Error generating system report: {e}")
            return {'error': str(e)}
    
    def start_background_tasks(self):
        """Start background maintenance tasks"""
        def cleanup_task():
            while True:
                try:
                    # Clean expired sessions
                    with self.get_connection() as conn:
                        cursor = conn.cursor()
                        cursor.execute('DELETE FROM sessions WHERE expires_at <= CURRENT_TIMESTAMP')
                        deleted_sessions = cursor.rowcount
                        
                        # Clean old audit logs
                        cutoff_date = datetime.datetime.now() - datetime.timedelta(days=self.data_retention_days)
                        cursor.execute('DELETE FROM audit_logs WHERE timestamp < ?', (cutoff_date,))
                        deleted_logs = cursor.rowcount
                        
                        # Clean old notifications
                        cursor.execute('DELETE FROM notifications WHERE expires_at <= CURRENT_TIMESTAMP')
                        deleted_notifications = cursor.rowcount
                        
                        conn.commit()
                        
                        if deleted_sessions > 0 or deleted_logs > 0 or deleted_notifications > 0:
                            logger.info(f"Cleanup: {deleted_sessions} sessions, {deleted_logs} logs, {deleted_notifications} notifications")
                    
                    # Record system health metrics
                    self.record_system_health()
                    
                    time.sleep(3600)  # Run every hour
                    
                except Exception as e:
                    logger.error(f"Background task error: {e}")
                    time.sleep(300)  # Wait 5 minutes on error
        
        cleanup_thread = threading.Thread(target=cleanup_task, daemon=True)
        cleanup_thread.start()
    
    def record_system_health(self):
        """Record system health metrics"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                # Memory usage
                memory_info = psutil.Process().memory_info()
                cursor.execute('''
                    INSERT INTO system_health (metric_name, metric_value, status)
                    VALUES (?, ?, ?)
                ''', ('memory_usage_mb', memory_info.rss / 1024 / 1024, 'ok'))
                
                # CPU usage
                cpu_percent = psutil.cpu_percent()
                status = 'critical' if cpu_percent > 90 else 'warning' if cpu_percent > 70 else 'ok'
                cursor.execute('''
                    INSERT INTO system_health (metric_name, metric_value, status)
                    VALUES (?, ?, ?)
                ''', ('cpu_percent', cpu_percent, status))
                
                # Database size
                db_size = os.path.getsize(self.db_path) if os.path.exists(self.db_path) else 0
                cursor.execute('''
                    INSERT INTO system_health (metric_name, metric_value, status)
                    VALUES (?, ?, ?)
                ''', ('database_size_mb', db_size / 1024 / 1024, 'ok'))
                
                # Active connections
                cursor.execute('''
                    INSERT INTO system_health (metric_name, metric_value, status)
                    VALUES (?, ?, ?)
                ''', ('active_connections', len(self.connection_pool.active_connections), 'ok'))
                
                conn.commit()
                
        except Exception as e:
            logger.error(f"Error recording system health: {e}")
    
    def close_all_connections(self):
        """Close all database connections and cleanup"""
        try:
            # Close connection pool
            with self.connection_pool.lock:
                for conn in self.connection_pool.connections:
                    conn.close()
                for conn in self.connection_pool.active_connections:
                    conn.close()
                self.connection_pool.connections.clear()
                self.connection_pool.active_connections.clear()
                self.connection_pool.connection_count = 0
            
            # Clear caches
            with self.cache_lock:
                self.query_cache.clear()
                self.analytics_data.clear()
                self.performance_metrics.clear()
            
            logger.info("All database connections closed and resources cleaned up")
            
        except Exception as e:
            logger.error(f"Error closing connections: {e}")

# Global advanced database manager instance
advanced_db_manager = AdvancedDatabaseManager()

def get_advanced_db_manager() -> AdvancedDatabaseManager:
    """Get the global advanced database manager instance"""
    return advanced_db_manager

# Utility functions for enterprise features
def create_default_admin():
    """Create default admin user with advanced features"""
    try:
        admin = advanced_db_manager.authenticate_user_advanced("admin", "admin123")
        if not admin:
            user_id = advanced_db_manager.create_user_advanced(
                "admin", "admin@enterprise.com", "Admin123!@#", "super_admin",
                department="IT", hire_date=datetime.datetime.now()
            )
            if user_id:
                logger.info("Default enterprise admin user created")
            else:
                logger.error("Failed to create admin user")
    except Exception as e:
        logger.error(f"Error creating admin user: {e}")

def initialize_enterprise_config():
    """Initialize enterprise configuration"""
    default_configs = {
        'app_name': 'Enterprise User Management System',
        'version': '2.0.0',
        'max_file_size': '52428800',  # 50MB
        'session_timeout': '3600',    # 1 hour
        'password_min_length': '12',
        'enable_registration': 'false',
        'enable_file_uploads': 'true',
        'enable_audit_logging': 'true',
        'enable_2fa': 'true',
        'max_login_attempts': '5',
        'account_lockout_minutes': '30',
        'data_retention_days': '365',
        'backup_schedule': '0 2 * * *',  # Daily at 2 AM
        'log_level': 'INFO',
        'encryption_enabled': 'true'
    }
    
    for key, value in default_configs.items():
        # Check if config already exists
        with advanced_db_manager.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT COUNT(*) as count FROM app_config WHERE key = ?', (key,))
            if cursor.fetchone()['count'] == 0:
                cursor.execute('''
                    INSERT INTO app_config (key, value, description, updated_by)
                    VALUES (?, ?, ?, ?)
                ''', (key, value, f"Default {key} configuration", 1))
                conn.commit()

# Performance monitoring decorators
def monitor_query_performance(func):
    """Decorator to monitor database query performance"""
    @wraps(func)
    def wrapper(*args, **kwargs):
        start_time = time.time()
        try:
            result = func(*args, **kwargs)
            execution_time = time.time() - start_time
            advanced_db_manager.connection_pool.stats['query_count'] += 1
            
            # Update average query time
            current_avg = advanced_db_manager.connection_pool.stats['avg_query_time']
            query_count = advanced_db_manager.connection_pool.stats['query_count']
            new_avg = ((current_avg * (query_count - 1)) + execution_time) / query_count
            advanced_db_manager.connection_pool.stats['avg_query_time'] = new_avg
            
            # Log slow queries
            if execution_time > 1.0:  # Queries taking more than 1 second
                logger.warning(f"Slow query detected: {func.__name__} took {execution_time:.2f}s")
            
            return result
        except Exception as e:
            execution_time = time.time() - start_time
            logger.error(f"Query error in {func.__name__}: {e} (took {execution_time:.2f}s)")
            raise
    return wrapper

# Initialize on module import
if __name__ == "__main__":
    create_default_admin()
    initialize_enterprise_config()
    logger.info("Advanced database manager initialized successfully")
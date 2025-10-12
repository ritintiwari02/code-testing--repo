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
                    conn.execute("PRAGMA temp_store = MEMORY")
                    
                    self.connection_count += 1
                    self.active_connections.add(conn)
                    self.stats['active_connections'] = len(self.active_connections)
                    self.stats['peak_connections'] = max(self.stats['peak_connections'], len(self.active_connections))
                    
                    return conn
                except Exception as e:
                    self.stats['connection_errors'] += 1
                    logger.error(f"Failed to create database connection: {e}")
                    raise
            
            raise Exception("Connection pool exhausted")
    
    def return_connection(self, conn):
        """Return connection to pool"""
        with self.lock:
            if conn in self.active_connections:
                self.active_connections.remove(conn)
                if len(self.connections) < self.max_connections // 2:
                    self.connections.append(conn)
                else:
                    conn.close()
                    self.connection_count -= 1
                
                self.stats['active_connections'] = len(self.active_connections)

class QueryBuilder:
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
    """Advanced database manager with enterprise features"""
    
    def __init__(self, db_path: str = "enterprise_users.db"):
        self.db_path = db_path
        self.connection_pool = DatabaseConnectionPool(db_path)
        self.cache_lock = threading.RLock()
        self.query_cache = {}
        self.analytics_data = defaultdict(list)
        self.performance_metrics = defaultdict(float)
        self.audit_enabled = True
        self.data_retention_days = 365
        
        # Password policy configuration
        self.password_policy = {
            'min_length': 12,
            'require_uppercase': True,
            'require_lowercase': True,
            'require_numbers': True,
            'require_special': True,
            'max_age_days': 90,
            'history_count': 5
        }
        
        self._initialize_database()
    
    def _initialize_database(self):
        """Initialize database with advanced schema"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # Create tables with advanced features
            tables = [
                '''CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'user',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_login TIMESTAMP,
                    is_active BOOLEAN DEFAULT 1,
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
                    profile_data TEXT DEFAULT '{}',
                    FOREIGN KEY (manager_id) REFERENCES users (id)
                )''',
                
                '''CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    expires_at TIMESTAMP NOT NULL,
                    ip_address TEXT,
                    user_agent TEXT,
                    is_mobile BOOLEAN DEFAULT 0,
                    location TEXT,
                    device_fingerprint TEXT,
                    FOREIGN KEY (user_id) REFERENCES users (id)
                )''',
                
                '''CREATE TABLE IF NOT EXISTS audit_logs (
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
                    FOREIGN KEY (user_id) REFERENCES users (id)
                )''',
                
                '''CREATE TABLE IF NOT EXISTS file_uploads (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    filename TEXT NOT NULL,
                    original_filename TEXT NOT NULL,
                    file_size INTEGER NOT NULL,
                    mime_type TEXT NOT NULL,
                    upload_path TEXT NOT NULL,
                    uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    is_processed BOOLEAN DEFAULT 0,
                    processing_status TEXT DEFAULT 'pending',
                    metadata TEXT DEFAULT '{}',
                    FOREIGN KEY (user_id) REFERENCES users (id)
                )''',
                
                '''CREATE TABLE IF NOT EXISTS analytics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    metric_name TEXT NOT NULL,
                    metric_value REAL NOT NULL,
                    dimensions TEXT DEFAULT '{}',
                    recorded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    user_id INTEGER,
                    session_id TEXT,
                    FOREIGN KEY (user_id) REFERENCES users (id)
                )''',
                
                '''CREATE TABLE IF NOT EXISTS notifications (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    title TEXT NOT NULL,
                    message TEXT NOT NULL,
                    type TEXT DEFAULT 'info',
                    is_read BOOLEAN DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    expires_at TIMESTAMP,
                    action_url TEXT,
                    metadata TEXT DEFAULT '{}',
                    FOREIGN KEY (user_id) REFERENCES users (id)
                )''',
                
                '''CREATE TABLE IF NOT EXISTS api_keys (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    key_name TEXT NOT NULL,
                    key_hash TEXT NOT NULL,
                    permissions TEXT DEFAULT '{}',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    expires_at TIMESTAMP,
                    last_used_at TIMESTAMP,
                    is_active BOOLEAN DEFAULT 1,
                    usage_count INTEGER DEFAULT 0,
                    rate_limit INTEGER DEFAULT 1000,
                    FOREIGN KEY (user_id) REFERENCES users (id)
                )''',
                
                '''CREATE TABLE IF NOT EXISTS system_health (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    metric_name TEXT NOT NULL,
                    metric_value REAL NOT NULL,
                    status TEXT DEFAULT 'ok',
                    recorded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    details TEXT DEFAULT '{}'
                )''',
                
                '''CREATE TABLE IF NOT EXISTS app_config (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    key TEXT UNIQUE NOT NULL,
                    value TEXT NOT NULL,
                    description TEXT,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_by INTEGER,
                    FOREIGN KEY (updated_by) REFERENCES users (id)
                )'''
            ]
            
            for table_sql in tables:
                cursor.execute(table_sql)
            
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
                ))
                
                user_id = cursor.lastrowid
                conn.commit()
                
                # Log audit trail
                self.audit_log(
                    user_id, AuditAction.CREATE, "user", str(user_id),
                    new_values={"username": username, "email": email, "role": role}
                )
                
                logger.info(f"Advanced user created: {username} (ID: {user_id})")
                return user_id
                
        except sqlite3.IntegrityError as e:
            logger.error(f"Failed to create user {username}: {e}")
            return None
        except Exception as e:
            logger.error(f"Unexpected error creating user: {e}")
            return None
    
    def _validate_password_policy(self, password: str) -> bool:
        """Validate password against policy"""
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
        
        return True
    
    def authenticate_user_advanced(self, username: str, password: str, ip_address: str = None,
                                 user_agent: str = None, two_factor_code: str = None) -> Optional[User]:
        """Advanced user authentication with security features"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT * FROM users 
                    WHERE username = ? AND is_active = 1
                ''', (username,))
                
                row = cursor.fetchone()
                if not row:
                    self.audit_log(None, AuditAction.LOGIN, "user", username,
                                 success=False, error_message="User not found",
                                 ip_address=ip_address, user_agent=user_agent)
                    return None
                
                # Check if account is locked
                if row['locked_until'] and datetime.datetime.fromisoformat(row['locked_until']) > datetime.datetime.now():
                    self.audit_log(row['id'], AuditAction.LOGIN, "user", str(row['id']),
                                 success=False, error_message="Account locked",
                                 ip_address=ip_address, user_agent=user_agent)
                    return None
                
                # Verify password
                stored_hash = row['password_hash']
                if ':' in stored_hash:
                    salt, hash_hex = stored_hash.split(':', 1)
                    password_hash = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 100000)
                    if hash_hex != password_hash.hex():
                        return self._handle_failed_login(cursor, conn, row, ip_address, user_agent)
                else:
                    # Legacy hash format
                    if stored_hash != hashlib.sha256(password.encode()).hexdigest():
                        return self._handle_failed_login(cursor, conn, row, ip_address, user_agent)
                
                # Reset failed login attempts on successful login
                cursor.execute('UPDATE users SET failed_login_attempts = 0, last_login = ? WHERE id = ?',
                             (datetime.datetime.now(), row['id']))
                conn.commit()
                
                # Log successful login
                self.audit_log(row['id'], AuditAction.LOGIN, "user", str(row['id']),
                             success=True, ip_address=ip_address, user_agent=user_agent)
                
                # Convert row to User object
                profile_data = json.loads(row['profile_data']) if row['profile_data'] else {}
                
                return User(
                    id=row['id'],
                    username=row['username'],
                    email=row['email'],
                    password_hash=row['password_hash'],
                    role=UserRole(row['role']),
                    created_at=datetime.datetime.fromisoformat(row['created_at']),
                    last_login=datetime.datetime.fromisoformat(row['last_login']) if row['last_login'] else None,
                    is_active=bool(row['is_active']),
                    profile_data=profile_data,
                    failed_login_attempts=row['failed_login_attempts'],
                    locked_until=datetime.datetime.fromisoformat(row['locked_until']) if row['locked_until'] else None,
                    two_factor_enabled=bool(row['two_factor_enabled']),
                    two_factor_secret=row['two_factor_secret'],
                    password_changed_at=datetime.datetime.fromisoformat(row['password_changed_at']) if row['password_changed_at'] else None,
                    email_verified=bool(row['email_verified']),
                    phone_number=row['phone_number'],
                    department=row['department'],
                    manager_id=row['manager_id'],
                    salary=row['salary'],
                    hire_date=datetime.datetime.fromisoformat(row['hire_date']) if row['hire_date'] else None,
                    termination_date=datetime.datetime.fromisoformat(row['termination_date']) if row['termination_date'] else None
                )
                
        except Exception as e:
            logger.error(f"Authentication error: {e}")
            return None
    
    def _handle_failed_login(self, cursor, conn, user_row, ip_address, user_agent):
        """Handle failed login attempt"""
        failed_attempts = user_row['failed_login_attempts'] + 1
        
        # Lock account after 5 failed attempts
        if failed_attempts >= 5:
            lockout_until = datetime.datetime.now() + datetime.timedelta(minutes=30)
            cursor.execute('''
                UPDATE users 
                SET failed_login_attempts = ?, locked_until = ? 
                WHERE id = ?
            ''', (failed_attempts, lockout_until, user_row['id']))
            
            self.audit_log(user_row['id'], AuditAction.LOGIN, "user", str(user_row['id']),
                         success=False, error_message="Account locked due to failed attempts",
                         ip_address=ip_address, user_agent=user_agent)
        else:
            cursor.execute('''
                UPDATE users 
                SET failed_login_attempts = ? 
                WHERE id = ?
            ''', (failed_attempts, user_row['id']))
            
            self.audit_log(user_row['id'], AuditAction.LOGIN, "user", str(user_row['id']),
                         success=False, error_message="Invalid password",
                         ip_address=ip_address, user_agent=user_agent)
        
        conn.commit()
        return None

# Global advanced database manager instance
advanced_db_manager = AdvancedDatabaseManager()

def get_advanced_db_manager() -> AdvancedDatabaseManager:
    """Get the global advanced database manager instance"""
    return advanced_db_manager

# Utility functions for enterprise features
def create_default_admin():
    """Create default admin user with advanced features - SECURE VERSION"""
    try:
        # Get credentials from environment variables for security
        admin_username = os.getenv('ADMIN_USERNAME')
        admin_password = os.getenv('ADMIN_PASSWORD')
        admin_email = os.getenv('ADMIN_EMAIL', 'admin@enterprise.com')
        
        # Validate that credentials are provided
        if not admin_username or not admin_password:
            logger.error("Admin credentials not found in environment variables. Please set ADMIN_USERNAME and ADMIN_PASSWORD.")
            raise ValueError("Admin credentials must be provided via environment variables for security")
        
        # Validate password strength
        if len(admin_password) < 12:
            logger.error("Admin password must be at least 12 characters long")
            raise ValueError("Admin password does not meet minimum security requirements")
        
        # Check if admin already exists
        admin = advanced_db_manager.authenticate_user_advanced(admin_username, admin_password)
        if not admin:
            user_id = advanced_db_manager.create_user_advanced(
                admin_username, admin_email, admin_password, "super_admin",
                department="IT", hire_date=datetime.datetime.now()
            )
            if user_id:
                logger.info(f"Default enterprise admin user created: {admin_username}")
            else:
                logger.error("Failed to create admin user")
        else:
            logger.info(f"Admin user {admin_username} already exists")
            
    except Exception as e:
        logger.error(f"Error creating admin user: {e}")
        raise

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
                ''', (key, value, f"Default configuration for {key}", None))
                conn.commit()
    
    logger.info("Enterprise configuration initialized")

if __name__ == "__main__":
    # Initialize the system
    initialize_enterprise_config()
    
    # Create admin user only if credentials are provided via environment
    try:
        create_default_admin()
    except ValueError as e:
        logger.warning(f"Admin user creation skipped: {e}")
        logger.info("To create admin user, set ADMIN_USERNAME and ADMIN_PASSWORD environment variables")
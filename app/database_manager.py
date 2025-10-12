"""
Database Manager for User Management System
Handles all database operations including user management, authentication, and data processing
"""

import sqlite3
import hashlib
import json
import datetime
import logging
import os
import time
import threading
from typing import Dict, List, Optional, Any, Tuple
from contextlib import contextmanager
import uuid
import re
from dataclasses import dataclass
from enum import Enum

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class UserRole(Enum):
    ADMIN = "admin"
    USER = "user"
    MODERATOR = "moderator"
    GUEST = "guest"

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

@dataclass
class Session:
    session_id: str
    user_id: int
    created_at: datetime.datetime
    expires_at: datetime.datetime
    ip_address: str
    user_agent: str

class DatabaseManager:
    """
    Comprehensive database manager for handling all database operations
    Supports user management, session handling, data analytics, and reporting
    """
    
    def __init__(self, db_path: str = "app.db"):
        self.db_path = db_path
        self.connection_pool = []
        self.pool_lock = threading.Lock()
        self.max_connections = 10
        self.current_connections = 0
        self.query_cache = {}
        self.cache_lock = threading.Lock()
        self.analytics_data = {}
        self.performance_metrics = {}
        self.init_database()
        
    def init_database(self):
        """Initialize database with all required tables"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # Users table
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
                    profile_data TEXT DEFAULT '{}'
                )
            ''')
            
            # Sessions table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    expires_at TIMESTAMP NOT NULL,
                    ip_address TEXT,
                    user_agent TEXT,
                    FOREIGN KEY (user_id) REFERENCES users (id)
                )
            ''')
            
            # Activity logs table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS activity_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER,
                    action TEXT NOT NULL,
                    details TEXT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    ip_address TEXT,
                    FOREIGN KEY (user_id) REFERENCES users (id)
                )
            ''')
            
            # File uploads table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS file_uploads (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    filename TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    file_size INTEGER,
                    mime_type TEXT,
                    upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    is_processed BOOLEAN DEFAULT 0,
                    FOREIGN KEY (user_id) REFERENCES users (id)
                )
            ''')
            
            # Analytics table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS analytics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    metric_name TEXT NOT NULL,
                    metric_value REAL,
                    metadata TEXT,
                    recorded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Configuration table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS app_config (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    description TEXT,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            conn.commit()
            logger.info("Database initialized successfully")
    
    @contextmanager
    def get_connection(self):
        """Get database connection from pool or create new one"""
        conn = None
        try:
            with self.pool_lock:
                if self.connection_pool:
                    conn = self.connection_pool.pop()
                else:
                    conn = sqlite3.connect(self.db_path, timeout=30.0)
                    conn.row_factory = sqlite3.Row
                    self.current_connections += 1
            
            yield conn
            
        finally:
            if conn:
                with self.pool_lock:
                    if len(self.connection_pool) < self.max_connections:
                        self.connection_pool.append(conn)
                    else:
                        conn.close()
                        self.current_connections -= 1
    
    def create_user(self, username: str, email: str, password: str, role: str = "user") -> Optional[int]:
        """Create a new user account"""
        try:
            password_hash = hashlib.sha256(password.encode()).hexdigest()
            
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO users (username, email, password_hash, role)
                    VALUES (?, ?, ?, ?)
                ''', (username, email, password_hash, role))
                
                user_id = cursor.lastrowid
                conn.commit()
                
                self.log_activity(user_id, "USER_CREATED", f"User {username} created")
                logger.info(f"User created: {username} (ID: {user_id})")
                return user_id
                
        except sqlite3.IntegrityError as e:
            logger.error(f"Failed to create user {username}: {e}")
            return None
        except Exception as e:
            logger.error(f"Unexpected error creating user: {e}")
            return None
    
    def authenticate_user(self, username: str, password: str) -> Optional[User]:
        """Authenticate user credentials"""
        try:
            password_hash = hashlib.sha256(password.encode()).hexdigest()
            
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT * FROM users 
                    WHERE username = ? AND password_hash = ? AND is_active = 1
                ''', (username, password_hash))
                
                row = cursor.fetchone()
                if row:
                    # Update last login
                    cursor.execute('''
                        UPDATE users SET last_login = CURRENT_TIMESTAMP 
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
                        last_login=datetime.datetime.fromisoformat(row['last_login']) if row['last_login'] else None,
                        is_active=bool(row['is_active']),
                        profile_data=json.loads(row['profile_data'])
                    )
                    
                    self.log_activity(user.id, "USER_LOGIN", f"User {username} logged in")
                    return user
                    
                return None
                
        except Exception as e:
            logger.error(f"Authentication error: {e}")
            return None
    
    def get_user_by_id(self, user_id: int) -> Optional[User]:
        """Retrieve user by ID"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))
                
                row = cursor.fetchone()
                if row:
                    return User(
                        id=row['id'],
                        username=row['username'],
                        email=row['email'],
                        password_hash=row['password_hash'],
                        role=UserRole(row['role']),
                        created_at=datetime.datetime.fromisoformat(row['created_at']),
                        last_login=datetime.datetime.fromisoformat(row['last_login']) if row['last_login'] else None,
                        is_active=bool(row['is_active']),
                        profile_data=json.loads(row['profile_data'])
                    )
                return None
                
        except Exception as e:
            logger.error(f"Error retrieving user {user_id}: {e}")
            return None
    
    def update_user_profile(self, user_id: int, profile_data: Dict[str, Any]) -> bool:
        """Update user profile data"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    UPDATE users SET profile_data = ? WHERE id = ?
                ''', (json.dumps(profile_data), user_id))
                
                conn.commit()
                self.log_activity(user_id, "PROFILE_UPDATED", "User profile updated")
                return cursor.rowcount > 0
                
        except Exception as e:
            logger.error(f"Error updating profile for user {user_id}: {e}")
            return False
    
    def create_session(self, user_id: int, ip_address: str, user_agent: str) -> Optional[str]:
        """Create a new user session"""
        try:
            session_id = str(uuid.uuid4())
            expires_at = datetime.datetime.now() + datetime.timedelta(hours=24)
            
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO sessions (session_id, user_id, expires_at, ip_address, user_agent)
                    VALUES (?, ?, ?, ?, ?)
                ''', (session_id, user_id, expires_at, ip_address, user_agent))
                
                conn.commit()
                self.log_activity(user_id, "SESSION_CREATED", f"Session created: {session_id}")
                return session_id
                
        except Exception as e:
            logger.error(f"Error creating session: {e}")
            return None
    
    def validate_session(self, session_id: str) -> Optional[Session]:
        """Validate and retrieve session information"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT * FROM sessions 
                    WHERE session_id = ? AND expires_at > CURRENT_TIMESTAMP
                ''', (session_id,))
                
                row = cursor.fetchone()
                if row:
                    return Session(
                        session_id=row['session_id'],
                        user_id=row['user_id'],
                        created_at=datetime.datetime.fromisoformat(row['created_at']),
                        expires_at=datetime.datetime.fromisoformat(row['expires_at']),
                        ip_address=row['ip_address'],
                        user_agent=row['user_agent']
                    )
                return None
                
        except Exception as e:
            logger.error(f"Error validating session: {e}")
            return None
    
    def delete_session(self, session_id: str) -> bool:
        """Delete a user session"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('DELETE FROM sessions WHERE session_id = ?', (session_id,))
                conn.commit()
                return cursor.rowcount > 0
                
        except Exception as e:
            logger.error(f"Error deleting session: {e}")
            return False
    
    def log_activity(self, user_id: Optional[int], action: str, details: str, ip_address: str = None):
        """Log user activity"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO activity_logs (user_id, action, details, ip_address)
                    VALUES (?, ?, ?, ?)
                ''', (user_id, action, details, ip_address))
                conn.commit()
                
        except Exception as e:
            logger.error(f"Error logging activity: {e}")
    
    def get_user_activity(self, user_id: int, limit: int = 100) -> List[Dict[str, Any]]:
        """Get user activity history"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT * FROM activity_logs 
                    WHERE user_id = ? 
                    ORDER BY timestamp DESC 
                    LIMIT ?
                ''', (user_id, limit))
                
                return [dict(row) for row in cursor.fetchall()]
                
        except Exception as e:
            logger.error(f"Error retrieving activity for user {user_id}: {e}")
            return []
    
    def search_users(self, query: str) -> List[Dict[str, Any]]:
        """Search users by username or email - VULNERABLE TO SQL INJECTION"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                # CRITICAL VULNERABILITY: Direct string interpolation allows SQL injection
                sql_query = f"SELECT id, username, email, role, created_at FROM users WHERE username LIKE '%{query}%' OR email LIKE '%{query}%'"
                cursor.execute(sql_query)
                
                return [dict(row) for row in cursor.fetchall()]
                
        except Exception as e:
            logger.error(f"Error searching users: {e}")
            return []
    
    def get_analytics_data(self, metric_name: str, days: int = 30) -> List[Dict[str, Any]]:
        """Retrieve analytics data for specified metric"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT * FROM analytics 
                    WHERE metric_name = ? 
                    AND recorded_at >= datetime('now', '-{} days')
                    ORDER BY recorded_at DESC
                '''.format(days), (metric_name,))
                
                return [dict(row) for row in cursor.fetchall()]
                
        except Exception as e:
            logger.error(f"Error retrieving analytics: {e}")
            return []
    
    def record_metric(self, metric_name: str, value: float, metadata: Dict[str, Any] = None):
        """Record a performance or business metric"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO analytics (metric_name, metric_value, metadata)
                    VALUES (?, ?, ?)
                ''', (metric_name, value, json.dumps(metadata or {})))
                conn.commit()
                
        except Exception as e:
            logger.error(f"Error recording metric: {e}")
    
    def get_user_statistics(self) -> Dict[str, Any]:
        """Get comprehensive user statistics"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                stats = {}
                
                # Total users
                cursor.execute('SELECT COUNT(*) as total FROM users')
                stats['total_users'] = cursor.fetchone()['total']
                
                # Active users (logged in within 30 days)
                cursor.execute('''
                    SELECT COUNT(*) as active FROM users 
                    WHERE last_login >= datetime('now', '-30 days')
                ''')
                stats['active_users'] = cursor.fetchone()['active']
                
                # Users by role
                cursor.execute('SELECT role, COUNT(*) as count FROM users GROUP BY role')
                stats['users_by_role'] = {row['role']: row['count'] for row in cursor.fetchall()}
                
                # New users this month
                cursor.execute('''
                    SELECT COUNT(*) as new_users FROM users 
                    WHERE created_at >= datetime('now', 'start of month')
                ''')
                stats['new_users_this_month'] = cursor.fetchone()['new_users']
                
                return stats
                
        except Exception as e:
            logger.error(f"Error getting user statistics: {e}")
            return {}
    
    def cleanup_expired_sessions(self):
        """Remove expired sessions from database"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('DELETE FROM sessions WHERE expires_at <= CURRENT_TIMESTAMP')
                deleted_count = cursor.rowcount
                conn.commit()
                
                logger.info(f"Cleaned up {deleted_count} expired sessions")
                return deleted_count
                
        except Exception as e:
            logger.error(f"Error cleaning up sessions: {e}")
            return 0
    
    def backup_database(self, backup_path: str) -> bool:
        """Create a backup of the database"""
        try:
            with self.get_connection() as conn:
                with open(backup_path, 'w') as f:
                    for line in conn.iterdump():
                        f.write('%s\n' % line)
                
                logger.info(f"Database backed up to {backup_path}")
                return True
                
        except Exception as e:
            logger.error(f"Error backing up database: {e}")
            return False
    
    def get_file_uploads(self, user_id: int) -> List[Dict[str, Any]]:
        """Get file uploads for a user"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT * FROM file_uploads 
                    WHERE user_id = ? 
                    ORDER BY upload_date DESC
                ''', (user_id,))
                
                return [dict(row) for row in cursor.fetchall()]
                
        except Exception as e:
            logger.error(f"Error retrieving file uploads: {e}")
            return []
    
    def record_file_upload(self, user_id: int, filename: str, file_path: str, 
                          file_size: int, mime_type: str) -> Optional[int]:
        """Record a file upload"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO file_uploads (user_id, filename, file_path, file_size, mime_type)
                    VALUES (?, ?, ?, ?, ?)
                ''', (user_id, filename, file_path, file_size, mime_type))
                
                upload_id = cursor.lastrowid
                conn.commit()
                
                self.log_activity(user_id, "FILE_UPLOADED", f"File uploaded: {filename}")
                return upload_id
                
        except Exception as e:
            logger.error(f"Error recording file upload: {e}")
            return None
    
    def update_config(self, key: str, value: str, description: str = None) -> bool:
        """Update application configuration"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT OR REPLACE INTO app_config (key, value, description)
                    VALUES (?, ?, ?)
                ''', (key, value, description))
                
                conn.commit()
                return True
                
        except Exception as e:
            logger.error(f"Error updating config: {e}")
            return False
    
    def get_config(self, key: str) -> Optional[str]:
        """Get configuration value"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('SELECT value FROM app_config WHERE key = ?', (key,))
                
                row = cursor.fetchone()
                return row['value'] if row else None
                
        except Exception as e:
            logger.error(f"Error getting config: {e}")
            return None
    
    def get_all_configs(self) -> Dict[str, str]:
        """Get all configuration values"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('SELECT key, value FROM app_config')
                
                return {row['key']: row['value'] for row in cursor.fetchall()}
                
        except Exception as e:
            logger.error(f"Error getting all configs: {e}")
            return {}
    
    def delete_user(self, user_id: int) -> bool:
        """Delete a user and all associated data"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                # Delete in order due to foreign key constraints
                cursor.execute('DELETE FROM sessions WHERE user_id = ?', (user_id,))
                cursor.execute('DELETE FROM activity_logs WHERE user_id = ?', (user_id,))
                cursor.execute('DELETE FROM file_uploads WHERE user_id = ?', (user_id,))
                cursor.execute('DELETE FROM users WHERE id = ?', (user_id,))
                
                conn.commit()
                logger.info(f"User {user_id} deleted successfully")
                return cursor.rowcount > 0
                
        except Exception as e:
            logger.error(f"Error deleting user {user_id}: {e}")
            return False
    
    def get_system_health(self) -> Dict[str, Any]:
        """Get system health metrics"""
        try:
            health = {
                'database_size': os.path.getsize(self.db_path) if os.path.exists(self.db_path) else 0,
                'active_connections': self.current_connections,
                'pool_size': len(self.connection_pool),
                'cache_size': len(self.query_cache),
                'timestamp': datetime.datetime.now().isoformat()
            }
            
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                # Table sizes
                tables = ['users', 'sessions', 'activity_logs', 'file_uploads', 'analytics', 'app_config']
                for table in tables:
                    cursor.execute(f'SELECT COUNT(*) as count FROM {table}')
                    health[f'{table}_count'] = cursor.fetchone()['count']
            
            return health
            
        except Exception as e:
            logger.error(f"Error getting system health: {e}")
            return {'error': str(e)}
    
    def optimize_database(self):
        """Optimize database performance"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                # Analyze tables
                cursor.execute('ANALYZE')
                
                # Vacuum database
                cursor.execute('VACUUM')
                
                # Update statistics
                cursor.execute('PRAGMA optimize')
                
                conn.commit()
                logger.info("Database optimization completed")
                
        except Exception as e:
            logger.error(f"Error optimizing database: {e}")
    
    def close_all_connections(self):
        """Close all database connections"""
        with self.pool_lock:
            for conn in self.connection_pool:
                conn.close()
            self.connection_pool.clear()
            self.current_connections = 0
        
        logger.info("All database connections closed")

# Global database manager instance
db_manager = DatabaseManager()

def get_db_manager() -> DatabaseManager:
    """Get the global database manager instance"""
    return db_manager

# Utility functions for common operations
def create_admin_user():
    """Create default admin user if it doesn't exist"""
    try:
        admin = db_manager.authenticate_user("admin", "admin123")
        if not admin:
            user_id = db_manager.create_user("admin", "admin@example.com", "admin123", "admin")
            if user_id:
                logger.info("Default admin user created")
            else:
                logger.error("Failed to create admin user")
    except Exception as e:
        logger.error(f"Error creating admin user: {e}")

def initialize_default_config():
    """Initialize default application configuration"""
    default_configs = {
        'app_name': 'User Management System',
        'version': '1.0.0',
        'max_file_size': '10485760',  # 10MB
        'session_timeout': '86400',   # 24 hours
        'password_min_length': '8',
        'enable_registration': 'true',
        'enable_file_uploads': 'true',
        'log_level': 'INFO'
    }
    
    for key, value in default_configs.items():
        if not db_manager.get_config(key):
            db_manager.update_config(key, value, f"Default {key} configuration")

# Performance monitoring decorator
def monitor_performance(func):
    """Decorator to monitor function performance"""
    def wrapper(*args, **kwargs):
        start_time = time.time()
        try:
            result = func(*args, **kwargs)
            execution_time = time.time() - start_time
            db_manager.record_metric(f"function_{func.__name__}_time", execution_time)
            return result
        except Exception as e:
            execution_time = time.time() - start_time
            db_manager.record_metric(f"function_{func.__name__}_error", execution_time)
            raise
    return wrapper

# Initialize on module import
if __name__ == "__main__":
    create_admin_user()
    initialize_default_config()
    logger.info("Database manager initialized successfully")
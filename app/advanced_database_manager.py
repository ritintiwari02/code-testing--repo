"""
Advanced Database Manager with Enterprise Features
Provides comprehensive database management with security, monitoring, and enterprise features.
"""

import sqlite3
import hashlib
import secrets
import datetime
import threading
import time
import os
import logging
import json
import psutil
import queue
from typing import Optional, Dict, List, Any, Tuple
from contextlib import contextmanager
from dataclasses import dataclass
from collections import defaultdict
import atexit
import signal
import sys

# Configure logging with secure error handling
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('app.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# Security: Use environment variables for sensitive configuration
DEFAULT_ADMIN_USERNAME = os.getenv('DEFAULT_ADMIN_USERNAME', 'admin')
DEFAULT_ADMIN_PASSWORD = os.getenv('DEFAULT_ADMIN_PASSWORD')  # Must be set in environment
DEFAULT_ADMIN_EMAIL = os.getenv('DEFAULT_ADMIN_EMAIL', 'admin@enterprise.com')

# Secure default configurations
SECURE_DEFAULTS = {
    'session_timeout': '1800',      # 30 minutes (more secure)
    'password_min_length': '14',    # Stronger password requirement
    'max_login_attempts': '3',      # More restrictive
    'account_lockout_minutes': '60', # Longer lockout
    'enable_registration': 'false',
    'enable_2fa': 'true',
    'encryption_enabled': 'true',
    'log_level': 'WARNING'          # Less verbose logging
}

@dataclass
class ConnectionPoolStats:
    """Statistics for connection pool monitoring"""
    total_connections: int = 0
    active_connections: int = 0
    max_connections: int = 10
    created_connections: int = 0
    closed_connections: int = 0

class ConnectionPool:
    """Thread-safe database connection pool"""
    
    def __init__(self, db_path: str, max_connections: int = 10):
        self.db_path = db_path
        self.max_connections = max_connections
        self.connections = queue.Queue(maxsize=max_connections)
        self.active_connections = set()
        self.lock = threading.RLock()
        self.stats = ConnectionPoolStats(max_connections=max_connections)
        self._shutdown = False
        
        # Pre-populate pool
        for _ in range(min(3, max_connections)):
            conn = self._create_connection()
            if conn:
                self.connections.put(conn)
    
    def _create_connection(self) -> Optional[sqlite3.Connection]:
        """Create a new database connection with security settings"""
        try:
            conn = sqlite3.connect(
                self.db_path,
                check_same_thread=False,
                timeout=30.0,
                isolation_level='DEFERRED'
            )
            conn.row_factory = sqlite3.Row
            conn.execute('PRAGMA foreign_keys = ON')
            conn.execute('PRAGMA journal_mode = WAL')
            conn.execute('PRAGMA synchronous = NORMAL')
            conn.execute('PRAGMA temp_store = MEMORY')
            conn.execute('PRAGMA mmap_size = 268435456')  # 256MB
            
            with self.lock:
                self.stats.created_connections += 1
                self.stats.total_connections += 1
            
            return conn
        except Exception as e:
            logger.error("Failed to create database connection")  # Secure error message
            return None
    
    def get_connection(self) -> Optional[sqlite3.Connection]:
        """Get a connection from the pool"""
        if self._shutdown:
            return None
            
        try:
            # Try to get from pool first
            conn = self.connections.get_nowait()
            with self.lock:
                self.active_connections.add(conn)
                self.stats.active_connections = len(self.active_connections)
            return conn
        except queue.Empty:
            # Create new connection if under limit
            with self.lock:
                if len(self.active_connections) < self.max_connections:
                    conn = self._create_connection()
                    if conn:
                        self.active_connections.add(conn)
                        self.stats.active_connections = len(self.active_connections)
                    return conn
            return None
    
    def return_connection(self, conn: sqlite3.Connection):
        """Return a connection to the pool"""
        if self._shutdown or not conn:
            return
            
        with self.lock:
            self.active_connections.discard(conn)
            self.stats.active_connections = len(self.active_connections)
            
        try:
            # Test connection before returning to pool
            conn.execute('SELECT 1')
            self.connections.put_nowait(conn)
        except (queue.Full, sqlite3.Error):
            # Close if pool is full or connection is bad
            self._close_connection(conn)
    
    def _close_connection(self, conn: sqlite3.Connection):
        """Close a single connection"""
        try:
            conn.close()
            with self.lock:
                self.stats.closed_connections += 1
                self.stats.total_connections -= 1
        except Exception:
            pass  # Connection already closed
    
    def shutdown(self):
        """Shutdown the connection pool"""
        self._shutdown = True
        
        with self.lock:
            # Close all active connections
            for conn in list(self.active_connections):
                self._close_connection(conn)
            self.active_connections.clear()
            
            # Close all pooled connections
            while not self.connections.empty():
                try:
                    conn = self.connections.get_nowait()
                    self._close_connection(conn)
                except queue.Empty:
                    break
        
        logger.info("Connection pool shutdown completed")

class AdvancedDatabaseManager:
    """Advanced database manager with enterprise features and security"""
    
    def __init__(self, db_path: str = "enterprise_users.db"):
        self.db_path = db_path
        self.connection_pool = ConnectionPool(db_path)
        self.cache_lock = threading.RLock()
        self.query_cache = {}
        self.analytics_data = defaultdict(int)
        self.performance_metrics = defaultdict(list)
        self.data_retention_days = 365
        self._background_tasks = []
        self._shutdown_event = threading.Event()
        
        # Initialize database schema
        self._initialize_database()
        
        # Register cleanup handlers
        atexit.register(self.shutdown)
        signal.signal(signal.SIGTERM, self._signal_handler)
        signal.signal(signal.SIGINT, self._signal_handler)
    
    def _signal_handler(self, signum, frame):
        """Handle shutdown signals"""
        logger.info(f"Received signal {signum}, shutting down gracefully")
        self.shutdown()
        sys.exit(0)
    
    @contextmanager
    def get_connection(self):
        """Context manager for database connections"""
        conn = self.connection_pool.get_connection()
        if not conn:
            raise Exception("Unable to obtain database connection")
        
        try:
            yield conn
        except Exception as e:
            conn.rollback()
            logger.error("Database operation failed")  # Secure error message
            raise
        finally:
            self.connection_pool.return_connection(conn)
    
    def _initialize_database(self):
        """Initialize database schema with security enhancements"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                # Users table with enhanced security fields
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS users (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        username TEXT UNIQUE NOT NULL,
                        email TEXT UNIQUE NOT NULL,
                        password_hash TEXT NOT NULL,
                        salt TEXT NOT NULL,
                        role TEXT NOT NULL DEFAULT 'user',
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        last_login TIMESTAMP,
                        failed_login_attempts INTEGER DEFAULT 0,
                        locked_until TIMESTAMP,
                        two_factor_secret TEXT,
                        two_factor_enabled BOOLEAN DEFAULT FALSE,
                        department TEXT,
                        hire_date DATE,
                        status TEXT DEFAULT 'active',
                        password_changed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        must_change_password BOOLEAN DEFAULT FALSE
                    )
                ''')
                
                # Sessions table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS sessions (
                        id TEXT PRIMARY KEY,
                        user_id INTEGER NOT NULL,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        expires_at TIMESTAMP NOT NULL,
                        ip_address TEXT,
                        user_agent TEXT,
                        is_active BOOLEAN DEFAULT TRUE,
                        FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
                    )
                ''')
                
                # Audit logs table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS audit_logs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id INTEGER,
                        action TEXT NOT NULL,
                        resource TEXT,
                        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        ip_address TEXT,
                        user_agent TEXT,
                        success BOOLEAN DEFAULT TRUE,
                        details TEXT,
                        FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE SET NULL
                    )
                ''')
                
                # System health table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS system_health (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        metric_name TEXT NOT NULL,
                        metric_value REAL NOT NULL,
                        status TEXT NOT NULL,
                        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                ''')
                
                # App configuration table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS app_config (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL,
                        description TEXT,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_by INTEGER,
                        FOREIGN KEY (updated_by) REFERENCES users (id) ON DELETE SET NULL
                    )
                ''')
                
                # Notifications table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS notifications (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id INTEGER,
                        title TEXT NOT NULL,
                        message TEXT NOT NULL,
                        type TEXT DEFAULT 'info',
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        expires_at TIMESTAMP,
                        read_at TIMESTAMP,
                        FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
                    )
                ''')
                
                # Create indexes for performance
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_users_username ON users (username)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_users_email ON users (email)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions (user_id)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions (expires_at)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs (user_id)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs (timestamp)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_system_health_timestamp ON system_health (timestamp)')
                
                conn.commit()
                logger.info("Database schema initialized successfully")
                
        except Exception as e:
            logger.error("Failed to initialize database schema")
            raise
    
    def _hash_password(self, password: str, salt: str = None) -> Tuple[str, str]:
        """Hash password with salt using secure algorithm"""
        if salt is None:
            salt = secrets.token_hex(32)
        
        # Use PBKDF2 with SHA-256 for password hashing
        password_hash = hashlib.pbkdf2_hmac(
            'sha256',
            password.encode('utf-8'),
            salt.encode('utf-8'),
            100000  # 100,000 iterations
        )
        
        return password_hash.hex(), salt
    
    def create_user_advanced(self, username: str, email: str, password: str, role: str = 'user',
                           department: str = None, hire_date: datetime.datetime = None) -> Optional[int]:
        """Create a new user with advanced features"""
        try:
            password_hash, salt = self._hash_password(password)
            
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                cursor.execute('''
                    INSERT INTO users (username, email, password_hash, salt, role, department, hire_date)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                ''', (username, email, password_hash, salt, role, department, hire_date))
                
                user_id = cursor.lastrowid
                conn.commit()
                
                # Log user creation
                self._log_audit_event(user_id, 'user_created', 'users', success=True)
                
                return user_id
                
        except sqlite3.IntegrityError:
            logger.warning("User creation failed - duplicate username or email")
            return None
        except Exception as e:
            logger.error("User creation failed")
            return None
    
    def authenticate_user_advanced(self, username: str, password: str) -> Optional[Dict]:
        """Authenticate user with advanced security features"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                # Get user with security fields
                cursor.execute('''
                    SELECT id, username, email, password_hash, salt, role, failed_login_attempts,
                           locked_until, two_factor_enabled, status
                    FROM users WHERE username = ? AND status = 'active'
                ''', (username,))
                
                user = cursor.fetchone()
                if not user:
                    self._log_audit_event(None, 'login_failed', 'authentication', 
                                        success=False, details='User not found')
                    return None
                
                # Check if account is locked
                if user['locked_until'] and datetime.datetime.now() < datetime.datetime.fromisoformat(user['locked_until']):
                    self._log_audit_event(user['id'], 'login_failed', 'authentication',
                                        success=False, details='Account locked')
                    return None
                
                # Verify password
                password_hash, _ = self._hash_password(password, user['salt'])
                if password_hash != user['password_hash']:
                    # Increment failed attempts
                    failed_attempts = user['failed_login_attempts'] + 1
                    
                    # Lock account after max attempts
                    max_attempts = int(self.get_config('max_login_attempts', '3'))
                    lockout_minutes = int(self.get_config('account_lockout_minutes', '60'))
                    
                    if failed_attempts >= max_attempts:
                        locked_until = datetime.datetime.now() + datetime.timedelta(minutes=lockout_minutes)
                        cursor.execute('''
                            UPDATE users SET failed_login_attempts = ?, locked_until = ?
                            WHERE id = ?
                        ''', (failed_attempts, locked_until, user['id']))
                    else:
                        cursor.execute('''
                            UPDATE users SET failed_login_attempts = ?
                            WHERE id = ?
                        ''', (failed_attempts, user['id']))
                    
                    conn.commit()
                    self._log_audit_event(user['id'], 'login_failed', 'authentication',
                                        success=False, details='Invalid password')
                    return None
                
                # Reset failed attempts on successful login
                cursor.execute('''
                    UPDATE users SET failed_login_attempts = 0, locked_until = NULL,
                                   last_login = CURRENT_TIMESTAMP
                    WHERE id = ?
                ''', (user['id'],))
                
                conn.commit()
                
                # Log successful login
                self._log_audit_event(user['id'], 'login_success', 'authentication', success=True)
                
                return {
                    'id': user['id'],
                    'username': user['username'],
                    'email': user['email'],
                    'role': user['role'],
                    'two_factor_enabled': user['two_factor_enabled']
                }
                
        except Exception as e:
            logger.error("Authentication failed")
            return None
    
    def _log_audit_event(self, user_id: Optional[int], action: str, resource: str,
                        success: bool = True, details: str = None, ip_address: str = None,
                        user_agent: str = None):
        """Log audit events securely"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO audit_logs (user_id, action, resource, success, details, ip_address, user_agent)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                ''', (user_id, action, resource, success, details, ip_address, user_agent))
                conn.commit()
        except Exception:
            # Don't let audit logging failures break the main operation
            logger.error("Failed to log audit event")
    
    def get_config(self, key: str, default: str = None) -> str:
        """Get configuration value securely"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('SELECT value FROM app_config WHERE key = ?', (key,))
                result = cursor.fetchone()
                return result['value'] if result else default
        except Exception:
            return default
    
    def set_config(self, key: str, value: str, user_id: int = None) -> bool:
        """Set configuration value"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT OR REPLACE INTO app_config (key, value, updated_by)
                    VALUES (?, ?, ?)
                ''', (key, value, user_id))
                conn.commit()
                return True
        except Exception as e:
            logger.error("Failed to update configuration")
            return False
    
    def generate_system_report(self) -> Dict:
        """Generate comprehensive system report with secure error handling"""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                
                report = {
                    'timestamp': datetime.datetime.now().isoformat(),
                    'security_metrics': {},
                    'performance_metrics': {},
                    'system_health': {}
                }
                
                # Security metrics
                cursor.execute("SELECT COUNT(*) as total FROM users WHERE status = 'active'")
                report['security_metrics']['active_users'] = cursor.fetchone()['total']
                
                cursor.execute("SELECT COUNT(*) as locked FROM users WHERE locked_until > CURRENT_TIMESTAMP")
                report['security_metrics']['locked_accounts'] = cursor.fetchone()['locked']
                
                # Performance metrics
                report['performance_metrics']['connection_pool'] = {
                    'total_connections': self.connection_pool.stats.total_connections,
                    'active_connections': self.connection_pool.stats.active_connections,
                    'max_connections': self.connection_pool.stats.max_connections
                }
                
                # System health
                report['system_health']['database_size'] = os.path.getsize(self.db_path) if os.path.exists(self.db_path) else 0
                report['system_health']['memory_usage'] = psutil.Process().memory_info().rss
                report['system_health']['cpu_percent'] = psutil.cpu_percent()
                
                return report
                
        except Exception as e:
            logger.error("Error generating system report")
            return {'error': 'Report generation failed'}
    
    def start_background_tasks(self):
        """Start background maintenance tasks with proper shutdown handling"""
        def cleanup_task():
            while not self._shutdown_event.is_set():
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
                            logger.info(f"Cleanup completed: {deleted_sessions} sessions, {deleted_logs} logs, {deleted_notifications} notifications")
                    
                    # Record system health metrics
                    self.record_system_health()
                    
                    # Wait for 1 hour or shutdown signal
                    self._shutdown_event.wait(3600)
                    
                except Exception as e:
                    logger.error("Background task error occurred")
                    # Wait 5 minutes on error or shutdown signal
                    self._shutdown_event.wait(300)
        
        cleanup_thread = threading.Thread(target=cleanup_task, name="CleanupTask")
        cleanup_thread.daemon = False  # Allow proper shutdown
        cleanup_thread.start()
        self._background_tasks.append(cleanup_thread)
    
    def record_system_health(self):
        """Record system health metrics securely"""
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
                ''', ('active_connections', self.connection_pool.stats.active_connections, 'ok'))
                
                conn.commit()
                
        except Exception as e:
            logger.error("Error recording system health")
    
    def shutdown(self):
        """Shutdown the database manager gracefully"""
        logger.info("Initiating database manager shutdown")
        
        # Signal background tasks to stop
        self._shutdown_event.set()
        
        # Wait for background tasks to complete
        for task in self._background_tasks:
            if task.is_alive():
                task.join(timeout=5.0)
        
        # Close all database connections
        self.connection_pool.shutdown()
        
        # Clear caches
        with self.cache_lock:
            self.query_cache.clear()
            self.analytics_data.clear()
            self.performance_metrics.clear()
        
        logger.info("Database manager shutdown completed")

# Global advanced database manager instance
advanced_db_manager = AdvancedDatabaseManager()

def get_advanced_db_manager() -> AdvancedDatabaseManager:
    """Get the global advanced database manager instance"""
    return advanced_db_manager

# Utility functions for enterprise features
def create_default_admin():
    """Create default admin user with advanced features - uses environment variables"""
    if not DEFAULT_ADMIN_PASSWORD:
        logger.error("DEFAULT_ADMIN_PASSWORD environment variable not set - skipping admin creation")
        return
    
    try:
        # Check if admin already exists
        admin = advanced_db_manager.authenticate_user_advanced(DEFAULT_ADMIN_USERNAME, DEFAULT_ADMIN_PASSWORD)
        if not admin:
            user_id = advanced_db_manager.create_user_advanced(
                DEFAULT_ADMIN_USERNAME, 
                DEFAULT_ADMIN_EMAIL, 
                DEFAULT_ADMIN_PASSWORD, 
                "super_admin",
                department="IT", 
                hire_date=datetime.datetime.now()
            )
            if user_id:
                logger.info("Default enterprise admin user created")
            else:
                logger.error("Failed to create admin user")
    except Exception as e:
        logger.error("Error creating admin user")

def initialize_enterprise_config():
    """Initialize enterprise configuration with secure defaults"""
    default_configs = {
        'app_name': 'Enterprise User Management System',
        'version': '2.0.0',
        'max_file_size': '52428800',  # 50MB
        **SECURE_DEFAULTS  # Use secure defaults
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
                ''', (key, value, f'Default configuration for {key}', None))
                conn.commit()
    
    logger.info("Enterprise configuration initialized with secure defaults")

# Initialize on module import
if __name__ == "__main__":
    create_default_admin()
    initialize_enterprise_config()
    advanced_db_manager.start_background_tasks()
    logger.info("Advanced database manager initialized successfully")
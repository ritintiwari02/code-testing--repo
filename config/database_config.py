"""
Database configuration with hardcoded credentials
"""

import os

# HARDCODED DATABASE CREDENTIALS - Should be in environment variables
DATABASE_CONFIGS = {
    'development': {
        'host': 'localhost',
        'port': 5432,
        'database': 'myapp_dev',
        'username': 'dev_user',
        'password': 'dev_password_123',  # HARDCODED
        'ssl_mode': 'disable'
    },
    'staging': {
        'host': 'staging-db.company.com',
        'port': 5432,
        'database': 'myapp_staging',
        'username': 'staging_user',
        'password': 'staging_secret_456',  # HARDCODED
        'ssl_mode': 'require'
    },
    'production': {
        'host': 'prod-db.company.com',
        'port': 5432,
        'database': 'myapp_production',
        'username': 'prod_user',
        'password': 'prod_super_secret_789',  # HARDCODED PRODUCTION PASSWORD
        'ssl_mode': 'require',
        'ssl_cert': '/path/to/client-cert.pem',
        'ssl_key': '/path/to/client-key.pem',
        'ssl_ca': '/path/to/ca-cert.pem'
    }
}

# HARDCODED CONNECTION STRINGS
CONNECTION_STRINGS = {
    'postgresql': 'postgresql://prod_user:prod_super_secret_789@prod-db.company.com:5432/myapp_production',
    'mysql': 'mysql://root:mysql_root_password@localhost:3306/myapp',
    'mongodb': 'mongodb://admin:mongo_admin_pass@cluster.mongodb.net/myapp?retryWrites=true&w=majority'
}

# HARDCODED API KEYS FOR DATABASE SERVICES
DB_SERVICE_KEYS = {
    'aws_rds': 'AKIAIOSFODNN7EXAMPLE',
    'aws_secret': 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
    'mongodb_atlas': 'mongodb+srv://admin:AtlasPassword123@cluster0.mongodb.net/',
    'redis_cloud': 'redis://default:redis_password_xyz@redis-cloud.com:6379'
}

def get_database_config(environment='development'):
    """Get database configuration for environment"""
    return DATABASE_CONFIGS.get(environment, DATABASE_CONFIGS['development'])

def get_connection_string(db_type='postgresql'):
    """Get connection string for database type"""
    return CONNECTION_STRINGS.get(db_type)

def get_service_credentials(service):
    """Get service credentials"""
    return DB_SERVICE_KEYS.get(service)
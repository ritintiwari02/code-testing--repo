"""
Database configuration - all credentials are read from environment variables.

Required environment variables:
  DEV_DB_HOST, DEV_DB_PORT, DEV_DB_NAME, DEV_DB_USER, DEV_DB_PASSWORD
  STAGING_DB_HOST, STAGING_DB_PORT, STAGING_DB_NAME, STAGING_DB_USER, STAGING_DB_PASSWORD
  PROD_DB_HOST, PROD_DB_PORT, PROD_DB_NAME, PROD_DB_USER, PROD_DB_PASSWORD
  DATABASE_URL          - primary PostgreSQL connection string
  MYSQL_DATABASE_URL    - MySQL connection string (optional)
  MONGODB_URI           - MongoDB connection string (optional)
  AWS_RDS_ACCESS_KEY_ID, AWS_RDS_SECRET_ACCESS_KEY
  MONGODB_ATLAS_URI
  REDIS_URL
"""

import os


DATABASE_CONFIGS = {
    'development': {
        'host': os.environ.get('DEV_DB_HOST', 'localhost'),
        'port': int(os.environ.get('DEV_DB_PORT', '5432')),
        'database': os.environ.get('DEV_DB_NAME', 'myapp_dev'),
        'username': os.environ.get('DEV_DB_USER', 'dev_user'),
        'password': os.environ.get('DEV_DB_PASSWORD', ''),
        'ssl_mode': 'disable',
    },
    'staging': {
        'host': os.environ.get('STAGING_DB_HOST', 'localhost'),
        'port': int(os.environ.get('STAGING_DB_PORT', '5432')),
        'database': os.environ.get('STAGING_DB_NAME', 'myapp_staging'),
        'username': os.environ.get('STAGING_DB_USER', 'staging_user'),
        'password': os.environ.get('STAGING_DB_PASSWORD', ''),
        'ssl_mode': 'require',
    },
    'production': {
        'host': os.environ.get('PROD_DB_HOST', ''),
        'port': int(os.environ.get('PROD_DB_PORT', '5432')),
        'database': os.environ.get('PROD_DB_NAME', ''),
        'username': os.environ.get('PROD_DB_USER', ''),
        'password': os.environ.get('PROD_DB_PASSWORD', ''),
        'ssl_mode': 'require',
        'ssl_cert': os.environ.get('PROD_DB_SSL_CERT', ''),
        'ssl_key': os.environ.get('PROD_DB_SSL_KEY', ''),
        'ssl_ca': os.environ.get('PROD_DB_SSL_CA', ''),
    },
}

# Connection strings are assembled from individual env vars above, or read
# from a single DATABASE_URL env var when provided.
CONNECTION_STRINGS = {
    'postgresql': os.environ.get('DATABASE_URL', ''),
    'mysql': os.environ.get('MYSQL_DATABASE_URL', ''),
    'mongodb': os.environ.get('MONGODB_URI', ''),
}

# Service credentials read exclusively from environment variables.
DB_SERVICE_KEYS = {
    'aws_rds': os.environ.get('AWS_RDS_ACCESS_KEY_ID', ''),
    'aws_secret': os.environ.get('AWS_RDS_SECRET_ACCESS_KEY', ''),
    'mongodb_atlas': os.environ.get('MONGODB_ATLAS_URI', ''),
    'redis_cloud': os.environ.get('REDIS_URL', ''),
}


def get_database_config(environment: str = 'development') -> dict:
    """Return database configuration dict for the given environment."""
    return DATABASE_CONFIGS.get(environment, DATABASE_CONFIGS['development'])


def get_connection_string(db_type: str = 'postgresql') -> str:
    """Return connection string for the given database type."""
    return CONNECTION_STRINGS.get(db_type, '')


def get_service_credentials(service: str) -> str:
    """Return service credential for the given service name."""
    return DB_SERVICE_KEYS.get(service, '')

"""
Database configuration - all credentials loaded from environment variables.
Never hardcode passwords, keys, or connection strings in source code.
"""

import os


def get_database_config(environment='development'):
    """Get database configuration for the given environment from env vars."""
    configs = {
        'development': {
            'host': os.environ.get('DEV_DB_HOST', 'localhost'),
            'port': int(os.environ.get('DEV_DB_PORT', '5432')),
            'database': os.environ.get('DEV_DB_NAME', 'myapp_dev'),
            'username': os.environ.get('DEV_DB_USER', 'dev_user'),
            'password': os.environ.get('DEV_DB_PASSWORD', ''),
            'ssl_mode': os.environ.get('DEV_DB_SSL_MODE', 'disable'),
        },
        'staging': {
            'host': os.environ.get('STAGING_DB_HOST', 'staging-db.company.com'),
            'port': int(os.environ.get('STAGING_DB_PORT', '5432')),
            'database': os.environ.get('STAGING_DB_NAME', 'myapp_staging'),
            'username': os.environ.get('STAGING_DB_USER', 'staging_user'),
            'password': os.environ.get('STAGING_DB_PASSWORD', ''),
            'ssl_mode': os.environ.get('STAGING_DB_SSL_MODE', 'require'),
        },
        'production': {
            'host': os.environ.get('PROD_DB_HOST', ''),
            'port': int(os.environ.get('PROD_DB_PORT', '5432')),
            'database': os.environ.get('PROD_DB_NAME', ''),
            'username': os.environ.get('PROD_DB_USER', ''),
            'password': os.environ.get('PROD_DB_PASSWORD', ''),
            'ssl_mode': os.environ.get('PROD_DB_SSL_MODE', 'require'),
            'ssl_cert': os.environ.get('PROD_DB_SSL_CERT', ''),
            'ssl_key': os.environ.get('PROD_DB_SSL_KEY', ''),
            'ssl_ca': os.environ.get('PROD_DB_SSL_CA', ''),
        },
    }
    return configs.get(environment, configs['development'])


def get_connection_string(db_type='postgresql'):
    """Build a connection string from environment variables."""
    env = os.environ.get('APP_ENV', 'development')
    cfg = get_database_config(env)

    if db_type == 'postgresql':
        return (
            f"postgresql://{cfg['username']}:{cfg['password']}"
            f"@{cfg['host']}:{cfg['port']}/{cfg['database']}"
        )
    if db_type == 'mysql':
        host = os.environ.get('MYSQL_HOST', 'localhost')
        user = os.environ.get('MYSQL_USER', 'root')
        pwd = os.environ.get('MYSQL_PASSWORD', '')
        db = os.environ.get('MYSQL_DATABASE', 'myapp')
        return f"mysql://{user}:{pwd}@{host}:3306/{db}"
    if db_type == 'mongodb':
        return os.environ.get('MONGODB_URI', '')
    return ''


def get_service_credentials(service):
    """Get cloud service credentials from environment variables."""
    credential_map = {
        'aws_rds': {
            'access_key': os.environ.get('AWS_ACCESS_KEY_ID', ''),
            'secret_key': os.environ.get('AWS_SECRET_ACCESS_KEY', ''),
        },
        'mongodb_atlas': os.environ.get('MONGODB_ATLAS_URI', ''),
        'redis_cloud': os.environ.get('REDIS_URL', ''),
    }
    return credential_map.get(service)
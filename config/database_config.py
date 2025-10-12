"""
Database configuration with secure credential management
All sensitive credentials are now loaded from environment variables
"""

import os
import logging
from typing import Dict, Optional, Any

# Configure logging for security events
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class DatabaseConfigError(Exception):
    """Custom exception for database configuration errors"""
    pass

def get_env_var(var_name: str, default: Optional[str] = None, required: bool = True) -> str:
    """
    Safely retrieve environment variables with validation
    
    Args:
        var_name: Name of the environment variable
        default: Default value if variable is not set
        required: Whether the variable is required
        
    Returns:
        Environment variable value
        
    Raises:
        DatabaseConfigError: If required variable is missing
    """
    value = os.getenv(var_name, default)
    if required and not value:
        error_msg = f"Required environment variable '{var_name}' is not set"
        logger.error(error_msg)
        raise DatabaseConfigError(error_msg)
    return value

def validate_environment(environment: str) -> str:
    """
    Validate environment name to prevent injection attacks
    
    Args:
        environment: Environment name to validate
        
    Returns:
        Validated environment name
        
    Raises:
        DatabaseConfigError: If environment name is invalid
    """
    valid_environments = {'development', 'staging', 'production', 'test'}
    if environment not in valid_environments:
        error_msg = f"Invalid environment '{environment}'. Must be one of: {valid_environments}"
        logger.error(error_msg)
        raise DatabaseConfigError(error_msg)
    return environment

def get_database_config(environment: str = 'development') -> Dict[str, Any]:
    """
    Get database configuration for specified environment
    All credentials are loaded from environment variables
    
    Args:
        environment: Target environment (development, staging, production, test)
        
    Returns:
        Database configuration dictionary
        
    Raises:
        DatabaseConfigError: If environment is invalid or required variables are missing
    """
    # Validate environment input
    environment = validate_environment(environment)
    
    # Base configuration with secure defaults
    base_config = {
        'host': get_env_var(f'DB_{environment.upper()}_HOST', 'localhost'),
        'port': int(get_env_var(f'DB_{environment.upper()}_PORT', '5432')),
        'database': get_env_var(f'DB_{environment.upper()}_NAME'),
        'username': get_env_var(f'DB_{environment.upper()}_USER'),
        'password': get_env_var(f'DB_{environment.upper()}_PASSWORD'),
        'ssl_mode': 'require',  # Always require SSL by default
        'connect_timeout': 30,
        'command_timeout': 60
    }
    
    # Environment-specific SSL configurations
    if environment == 'production':
        base_config.update({
            'ssl_cert': get_env_var('DB_SSL_CERT_PATH', required=False),
            'ssl_key': get_env_var('DB_SSL_KEY_PATH', required=False),
            'ssl_ca': get_env_var('DB_SSL_CA_PATH', required=False),
            'ssl_mode': 'verify-full'  # Strongest SSL mode for production
        })
    elif environment == 'development':
        # Allow SSL to be disabled only in development if explicitly set
        ssl_mode = get_env_var('DB_DEV_SSL_MODE', 'require', required=False)
        if ssl_mode == 'disable':
            logger.warning("SSL is disabled for development environment. This should not be used in production!")
        base_config['ssl_mode'] = ssl_mode
    
    logger.info(f"Database configuration loaded for environment: {environment}")
    return base_config

def get_connection_string(db_type: str = 'postgresql', environment: str = 'development') -> str:
    """
    Generate secure connection string from environment variables
    
    Args:
        db_type: Database type (postgresql, mysql, mongodb)
        environment: Target environment
        
    Returns:
        Secure connection string
        
    Raises:
        DatabaseConfigError: If database type is unsupported or credentials are missing
    """
    # Validate inputs
    environment = validate_environment(environment)
    supported_db_types = {'postgresql', 'mysql', 'mongodb'}
    
    if db_type not in supported_db_types:
        error_msg = f"Unsupported database type '{db_type}'. Must be one of: {supported_db_types}"
        logger.error(error_msg)
        raise DatabaseConfigError(error_msg)
    
    # Get configuration for the environment
    config = get_database_config(environment)
    
    # Build connection string based on database type
    if db_type == 'postgresql':
        ssl_param = f"?sslmode={config['ssl_mode']}" if config['ssl_mode'] != 'disable' else ""
        return f"postgresql://{config['username']}:{config['password']}@{config['host']}:{config['port']}/{config['database']}{ssl_param}"
    
    elif db_type == 'mysql':
        ssl_param = "&ssl=true" if config['ssl_mode'] != 'disable' else ""
        return f"mysql://{config['username']}:{config['password']}@{config['host']}:{config['port']}/{config['database']}?charset=utf8mb4{ssl_param}"
    
    elif db_type == 'mongodb':
        # MongoDB connection with SSL and authentication
        ssl_param = "&ssl=true" if config['ssl_mode'] != 'disable' else ""
        return f"mongodb://{config['username']}:{config['password']}@{config['host']}:{config['port']}/{config['database']}?retryWrites=true&w=majority{ssl_param}"

def get_aws_credentials() -> Dict[str, str]:
    """
    Get AWS credentials from environment variables or IAM roles
    Follows AWS SDK best practices for credential management
    
    Returns:
        AWS credentials dictionary
        
    Note:
        This function prioritizes AWS SDK's built-in credential chain:
        1. Environment variables
        2. IAM roles (recommended for EC2/ECS)
        3. AWS credentials file
        4. AWS config file
    """
    # Check if credentials are provided via environment variables
    access_key = get_env_var('AWS_ACCESS_KEY_ID', required=False)
    secret_key = get_env_var('AWS_SECRET_ACCESS_KEY', required=False)
    
    if access_key and secret_key:
        logger.info("Using AWS credentials from environment variables")
        return {
            'aws_access_key_id': access_key,
            'aws_secret_access_key': secret_key,
            'region': get_env_var('AWS_DEFAULT_REGION', 'us-east-1', required=False)
        }
    else:
        logger.info("AWS credentials not found in environment variables. AWS SDK will use default credential chain (IAM roles, credential files, etc.)")
        return {
            'region': get_env_var('AWS_DEFAULT_REGION', 'us-east-1', required=False)
        }

def get_service_credentials(service: str) -> Optional[str]:
    """
    Get service-specific credentials from environment variables
    
    Args:
        service: Service name (mongodb_atlas, redis_cloud, etc.)
        
    Returns:
        Service credential or None if not configured
        
    Raises:
        DatabaseConfigError: If service name is invalid
    """
    # Validate service name to prevent injection
    valid_services = {'mongodb_atlas', 'redis_cloud', 'elasticsearch'}
    if service not in valid_services:
        error_msg = f"Invalid service '{service}'. Must be one of: {valid_services}"
        logger.error(error_msg)
        raise DatabaseConfigError(error_msg)
    
    # Map service names to environment variable names
    service_env_map = {
        'mongodb_atlas': 'MONGODB_ATLAS_CONNECTION_STRING',
        'redis_cloud': 'REDIS_CLOUD_CONNECTION_STRING',
        'elasticsearch': 'ELASTICSEARCH_CONNECTION_STRING'
    }
    
    env_var = service_env_map.get(service)
    credential = get_env_var(env_var, required=False)
    
    if credential:
        logger.info(f"Service credentials loaded for: {service}")
    else:
        logger.warning(f"No credentials configured for service: {service}")
    
    return credential

def validate_ssl_configuration(config: Dict[str, Any]) -> bool:
    """
    Validate SSL configuration for security compliance
    
    Args:
        config: Database configuration dictionary
        
    Returns:
        True if SSL configuration is secure, False otherwise
    """
    ssl_mode = config.get('ssl_mode', 'disable')
    
    # Check for insecure SSL configurations
    if ssl_mode == 'disable':
        logger.warning("SSL is disabled - this is insecure for production environments")
        return False
    
    if ssl_mode in ['prefer', 'allow']:
        logger.warning(f"SSL mode '{ssl_mode}' may allow unencrypted connections")
        return False
    
    # Secure SSL modes
    if ssl_mode in ['require', 'verify-ca', 'verify-full']:
        logger.info(f"SSL configuration is secure: {ssl_mode}")
        return True
    
    logger.error(f"Unknown SSL mode: {ssl_mode}")
    return False

# Example usage and configuration validation
if __name__ == "__main__":
    try:
        # Test configuration loading
        dev_config = get_database_config('development')
        print("Development configuration loaded successfully")
        
        # Validate SSL configuration
        if validate_ssl_configuration(dev_config):
            print("SSL configuration is secure")
        else:
            print("WARNING: SSL configuration may be insecure")
            
    except DatabaseConfigError as e:
        print(f"Configuration error: {e}")
        print("\nRequired environment variables:")
        print("- DB_DEVELOPMENT_NAME")
        print("- DB_DEVELOPMENT_USER") 
        print("- DB_DEVELOPMENT_PASSWORD")
        print("- DB_STAGING_NAME (for staging)")
        print("- DB_STAGING_USER (for staging)")
        print("- DB_STAGING_PASSWORD (for staging)")
        print("- DB_PRODUCTION_NAME (for production)")
        print("- DB_PRODUCTION_USER (for production)")
        print("- DB_PRODUCTION_PASSWORD (for production)")
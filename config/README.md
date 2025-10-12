# Secure Database Configuration

This module provides secure database configuration management with the following security improvements:

## 🔒 Security Features

### ✅ Fixed Security Issues

1. **Hardcoded Credentials Removed**
   - All sensitive credentials now loaded from environment variables
   - No passwords, API keys, or secrets in source code

2. **SSL/TLS Encryption Enabled**
   - SSL required by default for all environments
   - Production uses `verify-full` SSL mode for maximum security
   - Development can optionally disable SSL via environment variable

3. **AWS Credentials Security**
   - Follows AWS SDK best practices for credential management
   - Prioritizes IAM roles over access keys
   - Supports environment variables as fallback

4. **Input Validation**
   - Environment names validated against whitelist
   - Database types validated to prevent injection
   - Service names validated for security

## 🚀 Usage

### 1. Environment Setup

Copy the example environment file and configure your credentials:

```bash
cp config/.env.example .env
# Edit .env with your actual credentials
```

### 2. Basic Usage

```python
from config.database_config import get_database_config, get_connection_string

# Get database configuration
config = get_database_config('production')

# Get connection string
conn_str = get_connection_string('postgresql', 'production')

# Get AWS credentials (uses IAM roles when available)
aws_creds = get_aws_credentials()
```

### 3. Error Handling

```python
from config.database_config import DatabaseConfigError

try:
    config = get_database_config('production')
except DatabaseConfigError as e:
    print(f"Configuration error: {e}")
```

## 🔧 Required Environment Variables

### Development
- `DB_DEVELOPMENT_NAME`
- `DB_DEVELOPMENT_USER`
- `DB_DEVELOPMENT_PASSWORD`

### Staging
- `DB_STAGING_NAME`
- `DB_STAGING_USER`
- `DB_STAGING_PASSWORD`

### Production
- `DB_PRODUCTION_NAME`
- `DB_PRODUCTION_USER`
- `DB_PRODUCTION_PASSWORD`

### Optional SSL Configuration
- `DB_SSL_CERT_PATH`
- `DB_SSL_KEY_PATH`
- `DB_SSL_CA_PATH`

## 🛡️ Security Best Practices

1. **Never commit `.env` files** - Add `.env` to your `.gitignore`
2. **Use strong passwords** - Generate unique passwords for each environment
3. **Rotate credentials regularly** - Implement credential rotation policies
4. **Use IAM roles** - Prefer IAM roles over access keys for AWS services
5. **Enable SSL/TLS** - Always use encrypted connections in production
6. **Monitor access** - Log and monitor database access patterns

## 🔍 SSL Configuration Levels

- `disable` - No SSL (development only)
- `require` - SSL required but no certificate verification
- `verify-ca` - SSL required with CA verification
- `verify-full` - SSL required with full certificate verification (production default)

## 📋 Migration from Old Configuration

If migrating from the old hardcoded configuration:

1. Set up environment variables using `.env.example` as template
2. Update your deployment scripts to load environment variables
3. Test configuration in development environment first
4. Deploy to staging and production with proper credentials

## 🚨 Security Alerts

The configuration module will log warnings for:
- Disabled SSL connections
- Missing environment variables
- Invalid environment or service names
- Insecure SSL configurations

## 📞 Support

For security-related issues or questions about the configuration:
1. Check the logs for specific error messages
2. Verify all required environment variables are set
3. Ensure SSL certificates are properly configured for production
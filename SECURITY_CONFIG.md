# Security Configuration Guide

## Environment Variables

To ensure secure deployment, set the following environment variables:

### Required Security Variables

```bash
# Admin user credentials (required for initial setup)
export ADMIN_USERNAME="your_admin_username"
export ADMIN_EMAIL="admin@yourdomain.com"
export ADMIN_PASSWORD="your_secure_admin_password"

# Database configuration
export DB_PATH="/secure/path/to/app.db"

# Session configuration
export SESSION_TIMEOUT="86400"  # 24 hours in seconds
export SESSION_SECRET_KEY="your_random_secret_key_here"

# Application configuration
export FLASK_ENV="production"
export FLASK_DEBUG="False"
```

### Password Security

The application now uses bcrypt for password hashing with the following features:
- Automatic salt generation
- Configurable work factor (default: 12 rounds)
- Secure password verification

### Database Security

All SQL queries now use parameterized statements to prevent SQL injection:
- User search queries are properly parameterized
- Table name validation in system health checks
- Error messages sanitized to prevent information disclosure

### Connection Management

Database connections now have lifecycle management:
- Maximum connection age: 1 hour
- Automatic cleanup of expired connections
- Connection pool size limits

### Error Handling

Improved error handling:
- Generic error messages to prevent information disclosure
- Detailed logging for debugging (server-side only)
- Exception type logging instead of full stack traces

## Deployment Checklist

1. ✅ Set all required environment variables
2. ✅ Install bcrypt dependency: `pip install bcrypt==4.0.1`
3. ✅ Ensure database file has proper permissions (600)
4. ✅ Configure secure session management
5. ✅ Set up proper logging configuration
6. ✅ Test admin user creation with environment variables

## Migration from SHA-256

If you have existing users with SHA-256 hashes, you'll need to:
1. Force password reset for all users
2. Or implement a migration strategy to re-hash passwords on next login

## Security Monitoring

The application logs security-relevant events:
- User creation and authentication attempts
- Session creation and deletion
- File upload activities
- Configuration changes

Monitor these logs for suspicious activities.
# Secure Deployment Guide

## Environment Setup

1. Copy the environment template:
   ```bash
   cp .env.example .env
   ```

2. Update `.env` with your production values:
   ```bash
   DEBUG_MODE=false
   HOST=127.0.0.1
   PORT=5000
   FLASK_ENV=production
   DATABASE_URL=postgresql://user:password@localhost/dbname
   ```

## Production Deployment

### Using Gunicorn (Recommended)

```bash
# Install dependencies
pip install -r requirements.txt

# Run with Gunicorn
gunicorn -w 4 -b 127.0.0.1:5000 main:app
```

### Security Checklist

- [ ] Debug mode disabled (`DEBUG_MODE=false`)
- [ ] Proper database configured (not SQLite for production)
- [ ] Environment variables used for all configuration
- [ ] Flask-Talisman installed for security headers
- [ ] Reverse proxy (nginx/Apache) configured
- [ ] Firewall rules properly configured
- [ ] SSL/TLS certificates installed
- [ ] Regular security updates applied

### Environment Variables

| Variable | Description | Default | Required |
|----------|-------------|---------|----------|
| `DEBUG_MODE` | Enable debug mode | `false` | No |
| `HOST` | Bind address | `127.0.0.1` | No |
| `PORT` | Port number | `5000` | No |
| `FLASK_ENV` | Flask environment | `development` | No |
| `DATABASE_URL` | Database connection string | `sqlite:///app.db` | No |

### Security Notes

- Never use `DEBUG_MODE=true` in production
- Use `HOST=127.0.0.1` unless you need external access with proper firewall
- Use a production database (PostgreSQL, MySQL) instead of SQLite
- Consider using a secrets management service for sensitive values
- Regularly update dependencies for security patches
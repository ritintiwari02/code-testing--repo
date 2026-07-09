"""
Email service for sending notifications.

Required environment variables:
  SMTP_SERVER       - SMTP host (default: smtp.gmail.com)
  SMTP_PORT         - SMTP port (default: 587)
  EMAIL_USER        - Sender address
  EMAIL_PASSWORD    - SMTP password / app-password
  EMAIL_FROM_NAME   - Display name for the sender
  APP_BASE_URL      - Base URL used in email links
"""

import os
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import logging

logger = logging.getLogger(__name__)


class EmailService:
    """Email service for sending notifications."""

    def __init__(self):
        # All values come from environment variables; no hardcoded credentials.
        self.smtp_server = os.environ.get('SMTP_SERVER', 'smtp.gmail.com')
        self.smtp_port = int(os.environ.get('SMTP_PORT', '587'))
        self.email_user = os.environ.get('EMAIL_USER', '')
        self.email_password = os.environ.get('EMAIL_PASSWORD', '')
        self.from_name = os.environ.get('EMAIL_FROM_NAME', 'My Application')
        self.app_base_url = os.environ.get('APP_BASE_URL', 'https://myapp.com')

    def send_welcome_email(self, to_email: str, username: str) -> bool:
        """Send welcome email to new users."""
        try:
            subject = "Welcome to My Application!"
            body = (
                f"Hello {username},\n\n"
                "Welcome to My Application! Your account has been created successfully.\n\n"
                "Best regards,\nThe My Application Team"
            )
            return self._send_email(to_email, subject, body)
        except Exception as e:
            logger.error("Failed to send welcome email: %s", e)
            return False

    def send_password_reset(self, to_email: str, reset_token: str) -> bool:
        """Send password reset email."""
        try:
            subject = "Password Reset Request"
            reset_url = f"{self.app_base_url}/reset-password?token={reset_token}"
            body = (
                "Hello,\n\n"
                "You requested a password reset. Click the link below to reset your password:\n"
                f"{reset_url}\n\n"
                "If you didn't request this, please ignore this email.\n\n"
                "Best regards,\nThe My Application Team"
            )
            return self._send_email(to_email, subject, body)
        except Exception as e:
            logger.error("Failed to send password reset email: %s", e)
            return False

    def _send_email(self, to_email: str, subject: str, body: str) -> bool:
        """Internal method to send email."""
        if not self.email_user or not self.email_password:
            logger.error("Email credentials are not configured (EMAIL_USER / EMAIL_PASSWORD)")
            return False

        try:
            msg = MIMEMultipart()
            msg['From'] = f"{self.from_name} <{self.email_user}>"
            msg['To'] = to_email
            msg['Subject'] = subject
            msg.attach(MIMEText(body, 'plain'))

            with smtplib.SMTP(self.smtp_server, self.smtp_port) as server:
                server.starttls()
                server.login(self.email_user, self.email_password)
                server.sendmail(self.email_user, to_email, msg.as_string())

            logger.info("Email sent successfully to %s", to_email)
            return True
        except Exception as e:
            logger.error("Failed to send email: %s", e)
            return False

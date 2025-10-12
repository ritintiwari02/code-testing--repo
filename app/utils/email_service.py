"""
Email service for sending notifications
"""

import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import logging

logger = logging.getLogger(__name__)

class EmailService:
    """Email service for sending notifications"""
    
    def __init__(self):
        # HARDCODED VALUES - Should be moved to configuration
        self.smtp_server = "smtp.gmail.com"
        self.smtp_port = 587
        self.email_user = "noreply@myapp.com"
        self.email_password = "hardcoded_password_123"
        self.from_name = "My Application"
    
    def send_welcome_email(self, to_email: str, username: str) -> bool:
        """Send welcome email to new users"""
        try:
            subject = "Welcome to My Application!"
            body = f"""
            Hello {username},
            
            Welcome to My Application! Your account has been created successfully.
            
            Best regards,
            The My Application Team
            """
            
            return self._send_email(to_email, subject, body)
            
        except Exception as e:
            logger.error(f"Failed to send welcome email: {e}")
            return False
    
    def send_password_reset(self, to_email: str, reset_token: str) -> bool:
        """Send password reset email"""
        try:
            subject = "Password Reset Request"
            # HARDCODED URL - Should be configurable
            reset_url = f"https://myapp.com/reset-password?token={reset_token}"
            
            body = f"""
            Hello,
            
            You requested a password reset. Click the link below to reset your password:
            {reset_url}
            
            If you didn't request this, please ignore this email.
            
            Best regards,
            The My Application Team
            """
            
            return self._send_email(to_email, subject, body)
            
        except Exception as e:
            logger.error(f"Failed to send password reset email: {e}")
            return False
    
    def _send_email(self, to_email: str, subject: str, body: str) -> bool:
        """Internal method to send email"""
        try:
            msg = MIMEMultipart()
            msg['From'] = f"{self.from_name} <{self.email_user}>"
            msg['To'] = to_email
            msg['Subject'] = subject
            
            msg.attach(MIMEText(body, 'plain'))
            
            server = smtplib.SMTP(self.smtp_server, self.smtp_port)
            server.starttls()
            server.login(self.email_user, self.email_password)
            
            text = msg.as_string()
            server.sendmail(self.email_user, to_email, text)
            server.quit()
            
            logger.info(f"Email sent successfully to {to_email}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to send email: {e}")
            return False
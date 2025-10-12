"""
Secure template engine with sandboxing and input validation
"""

import os
import re
from typing import Dict, Any, Optional
from jinja2 import Environment, BaseLoader, select_autoescape
from jinja2.sandbox import SandboxedEnvironment
from jinja2.exceptions import TemplateError, SecurityError
import logging

logger = logging.getLogger(__name__)

class SecureTemplateEngine:
    """Secure template engine with sandboxing and validation"""
    
    def __init__(self):
        # Use sandboxed environment to prevent code execution
        self.env = SandboxedEnvironment(
            loader=BaseLoader(),
            autoescape=select_autoescape(['html', 'xml']),
            # Disable dangerous features
            enable_async=False,
        )
        
        # Configure safe globals and filters
        self.env.globals.update({
            'len': len,
            'str': str,
            'int': int,
            'float': float,
            'bool': bool,
        })
        
        # Remove dangerous builtins
        self.env.globals.pop('range', None)
        self.env.globals.pop('lipsum', None)
        
        self.template_dir = "templates"
        self.cache = {}
        
        # Maximum template size (1MB)
        self.max_template_size = 1024 * 1024
        
        # Allowed template patterns
        self.allowed_patterns = re.compile(r'^[a-zA-Z0-9_\-\.\/\s\{\}\|\(\)\[\]]+$')
    
    def validate_template_content(self, template_content: str) -> bool:
        """Validate template content for security"""
        if not template_content:
            return False
            
        if len(template_content) > self.max_template_size:
            logger.warning("Template content exceeds maximum size limit")
            return False
        
        # Check for dangerous patterns
        dangerous_patterns = [
            r'__.*__',  # Python dunder methods
            r'import\s+',  # Import statements
            r'exec\s*\(',  # Exec calls
            r'eval\s*\(',  # Eval calls
            r'open\s*\(',  # File operations
            r'subprocess',  # Process execution
            r'os\.',  # OS module access
            r'sys\.',  # Sys module access
        ]
        
        for pattern in dangerous_patterns:
            if re.search(pattern, template_content, re.IGNORECASE):
                logger.warning(f"Dangerous pattern detected in template: {pattern}")
                return False
        
        return True
    
    def validate_context_data(self, context: Dict[str, Any]) -> bool:
        """Validate context data for security"""
        if not isinstance(context, dict):
            return False
        
        # Check context size
        if len(str(context)) > self.max_template_size:
            logger.warning("Context data exceeds maximum size limit")
            return False
        
        # Recursively check for dangerous objects
        def is_safe_value(value, depth=0):
            if depth > 10:  # Prevent deep recursion
                return False
            
            if value is None or isinstance(value, (str, int, float, bool)):
                return True
            elif isinstance(value, (list, tuple)):
                return all(is_safe_value(item, depth + 1) for item in value)
            elif isinstance(value, dict):
                return all(
                    isinstance(k, str) and is_safe_value(v, depth + 1)
                    for k, v in value.items()
                )
            else:
                # Reject objects, functions, modules, etc.
                return False
        
        return is_safe_value(context)
    
    def sanitize_template_name(self, template_name: str) -> Optional[str]:
        """Sanitize and validate template name to prevent path traversal"""
        if not template_name:
            return None
        
        # Remove path traversal attempts
        template_name = template_name.replace('..', '').replace('/', '').replace('\\', '')
        
        # Only allow alphanumeric, underscore, hyphen, and dot
        if not re.match(r'^[a-zA-Z0-9_\-\.]+$', template_name):
            return None
        
        # Ensure it ends with a safe extension
        if not template_name.endswith(('.html', '.txt', '.md')):
            template_name += '.html'
        
        return template_name
    
    def render_template_safe(self, template_content: str, context: Dict[str, Any]) -> str:
        """Safely render template with validation and sandboxing"""
        try:
            # Validate inputs
            if not self.validate_template_content(template_content):
                raise SecurityError("Invalid template content")
            
            if not self.validate_context_data(context):
                raise SecurityError("Invalid context data")
            
            # Create template from string using sandboxed environment
            template = self.env.from_string(template_content)
            
            # Render with validated context
            rendered = template.render(**context)
            
            logger.info("Template rendered successfully")
            return rendered
            
        except SecurityError as e:
            logger.error(f"Security error in template rendering: {e}")
            raise
        except TemplateError as e:
            logger.error(f"Template error: {e}")
            raise
        except Exception as e:
            logger.error(f"Unexpected error in template rendering: {e}")
            raise TemplateError("Template rendering failed")
    
    def load_and_render_template(self, template_name: str, context: Dict[str, Any]) -> str:
        """Safely load and render template file"""
        try:
            # Sanitize template name
            safe_name = self.sanitize_template_name(template_name)
            if not safe_name:
                raise SecurityError("Invalid template name")
            
            # Construct safe path
            template_path = os.path.join(self.template_dir, safe_name)
            
            # Ensure path is within template directory
            template_path = os.path.abspath(template_path)
            template_dir_abs = os.path.abspath(self.template_dir)
            
            if not template_path.startswith(template_dir_abs):
                raise SecurityError("Path traversal attempt detected")
            
            # Check if file exists and is readable
            if not os.path.isfile(template_path):
                raise FileNotFoundError("Template file not found")
            
            # Read template content with size limit
            with open(template_path, 'r', encoding='utf-8') as f:
                template_content = f.read(self.max_template_size)
            
            return self.render_template_safe(template_content, context)
            
        except (SecurityError, FileNotFoundError, TemplateError):
            raise
        except Exception as e:
            logger.error(f"Error loading template: {e}")
            raise TemplateError("Template loading failed")
    
    def render_email_template(self, user_message: str, user_data: Dict[str, Any]) -> str:
        """Safely render email template with user input"""
        try:
            # Validate and sanitize user message
            if not isinstance(user_message, str):
                raise SecurityError("Invalid message format")
            
            if len(user_message) > 10000:  # 10KB limit for messages
                raise SecurityError("Message too long")
            
            # Use a predefined safe template structure
            template_content = """
Hello {{ user_data.name | default('User') | e }},

{{ message | e }}

Best regards,
The Team
            """.strip()
            
            # Prepare safe context
            safe_context = {
                'message': user_message,
                'user_data': user_data if self.validate_context_data(user_data) else {}
            }
            
            return self.render_template_safe(template_content, safe_context)
            
        except SecurityError:
            raise
        except Exception as e:
            logger.error(f"Error rendering email template: {e}")
            raise TemplateError("Email template rendering failed")

# Global secure template engine
template_engine = SecureTemplateEngine()
"""
Template engine with SSTI vulnerability
"""

import re
import os
from typing import Dict, Any

class UnsafeTemplateEngine:
    """Template engine vulnerable to Server-Side Template Injection"""
    
    def __init__(self):
        self.template_dir = "templates"
        self.cache = {}
    
    def render_template_unsafe(self, template_content: str, context: Dict[str, Any]) -> str:
        """Render template - SSTI VULNERABILITY"""
        try:
            # VULNERABILITY: Direct eval() of template expressions
            def replace_expression(match):
                expression = match.group(1)
                try:
                    # CRITICAL VULNERABILITY: eval() allows arbitrary code execution
                    result = eval(expression, {"__builtins__": {}}, context)
                    return str(result)
                except Exception as e:
                    return f"[Error: {e}]"
            
            # Replace {{expression}} with evaluated result
            pattern = r'\{\{(.+?)\}\}'
            rendered = re.sub(pattern, replace_expression, template_content)
            
            return rendered
            
        except Exception as e:
            return f"Template error: {e}"
    
    def load_and_render_template(self, template_name: str, context: Dict[str, Any]) -> str:
        """Load and render template - PATH TRAVERSAL"""
        try:
            # VULNERABILITY: No path validation allows directory traversal
            template_path = os.path.join(self.template_dir, template_name)
            
            with open(template_path, 'r') as f:
                template_content = f.read()
            
            return self.render_template_unsafe(template_content, context)
            
        except Exception as e:
            return f"Template loading error: {e}"
    
    def render_email_template(self, user_input: str, user_data: Dict[str, Any]) -> str:
        """Render email template with user input - SSTI"""
        # VULNERABILITY: User input directly in template
        template = f"""
        Hello {{user_data['name']}},
        
        {user_input}
        
        Best regards,
        The Team
        """
        
        context = {'user_data': user_data}
        return self.render_template_unsafe(template, context)

# Global template engine
template_engine = UnsafeTemplateEngine()
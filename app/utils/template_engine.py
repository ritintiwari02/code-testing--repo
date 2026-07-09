"""
Template engine - safe Jinja2-based rendering (no eval/exec)
"""

import os
import logging
from typing import Dict, Any
from jinja2 import Environment, BaseLoader, select_autoescape, sandbox

logger = logging.getLogger(__name__)


class SafeTemplateEngine:
    """Template engine using Jinja2 sandboxed environment"""

    def __init__(self):
        self.template_dir = "templates"
        # SandboxedEnvironment prevents access to dangerous builtins
        self._env = sandbox.SandboxedEnvironment(
            autoescape=select_autoescape(['html', 'xml']),
            loader=BaseLoader(),
        )

    def render_template(self, template_content: str, context: Dict[str, Any]) -> str:
        """Render a template string safely using Jinja2 sandbox"""
        try:
            tmpl = self._env.from_string(template_content)
            return tmpl.render(**context)
        except Exception as e:
            logger.error("Template render error")
            return "Template render error"

    def load_and_render_template(self, template_name: str, context: Dict[str, Any]) -> str:
        """Load and render a template from the templates directory"""
        try:
            # Prevent directory traversal: only allow simple filenames
            safe_name = os.path.basename(template_name)
            template_path = os.path.join(self.template_dir, safe_name)

            # Ensure the resolved path stays within template_dir
            resolved = os.path.realpath(template_path)
            base = os.path.realpath(self.template_dir)
            if not resolved.startswith(base + os.sep):
                logger.warning("Path traversal attempt blocked")
                return "Template not found"

            with open(resolved, 'r') as f:
                template_content = f.read()

            return self.render_template(template_content, context)
        except FileNotFoundError:
            return "Template not found"
        except Exception as e:
            logger.error("Template loading error")
            return "Template loading error"

    def render_email_template(self, user_message: str, user_data: Dict[str, Any]) -> str:
        """Render email template - user_message is treated as plain text, not a template"""
        import html
        # Escape user input to prevent injection
        safe_message = html.escape(user_message)
        name = html.escape(str(user_data.get('name', '')))

        template = (
            "Hello {{ name }},\n\n"
            "{{ message }}\n\n"
            "Best regards,\nThe Team"
        )
        return self.render_template(template, {'name': name, 'message': safe_message})


# Global template engine
template_engine = SafeTemplateEngine()
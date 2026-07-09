"""
Template engine - safe string interpolation only.

The previous implementation used eval() on template expressions, which
allows Server-Side Template Injection (SSTI) / arbitrary code execution.
This version uses Python's str.format_map() with a restricted mapping that
only exposes explicitly provided context keys.
"""

import os
import re
import html
from typing import Dict, Any


class SafeTemplateEngine:
    """Template engine that performs safe variable substitution only.

    Syntax: ``{{variable_name}}`` where *variable_name* must be a key in the
    context dict.  Nested attribute access (``user.name``) is supported via
    dot-notation lookup.  Arbitrary expressions are rejected.
    """

    _ALLOWED_KEY_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_.]*$')

    def __init__(self, template_dir: str = 'templates'):
        self.template_dir = template_dir

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def render_template(self, template_content: str, context: Dict[str, Any]) -> str:
        """Render *template_content* by substituting ``{{key}}`` placeholders.

        Only keys present in *context* are substituted.  Unknown keys are left
        as-is so that callers can detect them.  The substituted values are
        HTML-escaped to prevent XSS when the output is rendered in a browser.
        """
        def replace_placeholder(match: re.Match) -> str:
            key = match.group(1).strip()
            if not self._ALLOWED_KEY_RE.match(key):
                # Reject anything that looks like an expression.
                return match.group(0)
            value = self._resolve_key(key, context)
            if value is None:
                return match.group(0)
            return html.escape(str(value))

        return re.sub(r'\{\{(.+?)\}\}', replace_placeholder, template_content)

    def load_and_render_template(self, template_name: str, context: Dict[str, Any]) -> str:
        """Load a template file from the template directory and render it.

        The template name is validated to prevent directory traversal.
        """
        # Prevent path traversal: reject any name containing path separators or
        # parent-directory references.
        safe_name = os.path.basename(template_name)
        if safe_name != template_name or '..' in template_name:
            raise ValueError(f"Invalid template name: {template_name!r}")

        template_path = os.path.join(self.template_dir, safe_name)
        # Resolve the absolute path and confirm it is within template_dir.
        abs_template_dir = os.path.realpath(self.template_dir)
        abs_template_path = os.path.realpath(template_path)
        if not abs_template_path.startswith(abs_template_dir + os.sep):
            raise ValueError(f"Template path escapes template directory: {template_name!r}")

        with open(abs_template_path, 'r', encoding='utf-8') as f:
            template_content = f.read()

        return self.render_template(template_content, context)

    def render_email_template(self, static_template: str, user_data: Dict[str, Any]) -> str:
        """Render a static email template with user data substitution.

        The template string must be defined by the application, NOT supplied by
        the end-user.  User-controlled values are only ever substituted as
        context variables (HTML-escaped).
        """
        context = {'user_data': user_data}
        return self.render_template(static_template, context)

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _resolve_key(key: str, context: Dict[str, Any]) -> Any:
        """Resolve a dotted key path against *context*.

        E.g. ``'user_data.name'`` looks up ``context['user_data']['name']``
        (or ``context['user_data'].name`` if it's an object).
        Returns None if any segment of the path is missing.
        """
        parts = key.split('.')
        value: Any = context
        for part in parts:
            if isinstance(value, dict):
                value = value.get(part)
            else:
                value = getattr(value, part, None)
            if value is None:
                return None
        return value


# Module-level instance.
# The old name ``template_engine`` is kept for backward compatibility.
template_engine = SafeTemplateEngine()
UnsafeTemplateEngine = SafeTemplateEngine  # alias

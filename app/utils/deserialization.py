"""
Deserialization utilities - safe implementations.

Pickle deserialization of untrusted data allows arbitrary code execution and
has been removed entirely.  Use JSON for all data exchange; YAML loading uses
the safe loader only.
"""

import json
import yaml
from typing import Any, Optional


class SafeDeserializer:
    """Deserializer that only accepts safe data formats (JSON, safe YAML)."""

    def __init__(self):
        self._cache: dict = {}

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def deserialize_json(self, json_content: str) -> Optional[Any]:
        """Parse a JSON string and return the result.

        Returns None on parse errors.
        """
        try:
            return json.loads(json_content)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"Invalid JSON: {exc}") from exc

    def deserialize_yaml_safe(self, yaml_content: str) -> Optional[Any]:
        """Parse a YAML string using the safe loader.

        The safe loader forbids Python-specific tags (e.g. ``!!python/object``),
        preventing arbitrary code execution.
        """
        try:
            return yaml.safe_load(yaml_content)
        except yaml.YAMLError as exc:
            raise ValueError(f"Invalid YAML: {exc}") from exc

    def load_user_session(self, session_data: str) -> Optional[dict]:
        """Load a user session from a JSON string."""
        data = self.deserialize_json(session_data)
        if not isinstance(data, dict):
            raise ValueError("Session data must be a JSON object")
        return data

    def process_uploaded_config(self, config_content: str, file_type: str) -> Optional[dict]:
        """Process an uploaded configuration file.

        Supported types: ``json``, ``yaml``.
        Pickle is explicitly rejected.
        """
        if file_type == 'pickle':
            raise ValueError(
                "Pickle deserialization of uploaded files is not supported "
                "because it allows arbitrary code execution."
            )
        if file_type == 'yaml':
            result = self.deserialize_yaml_safe(config_content)
        elif file_type == 'json':
            result = self.deserialize_json(config_content)
        else:
            raise ValueError(f"Unsupported config file type: {file_type!r}")

        if not isinstance(result, dict):
            raise ValueError("Config file must deserialize to an object/dict")
        return result

    def cache_object(self, key: str, obj: Any) -> bool:
        """Cache a JSON-serialisable object."""
        try:
            # Validate serializability before storing.
            json.dumps(obj)
            self._cache[key] = obj
            return True
        except (TypeError, ValueError):
            return False

    def get_cached_object(self, key: str) -> Optional[Any]:
        """Retrieve a previously cached object."""
        return self._cache.get(key)


# Module-level singleton.
# The old name is kept for backward compatibility; new code should use
# ``get_deserializer()`` or import ``SafeDeserializer`` directly.
unsafe_deserializer = SafeDeserializer()

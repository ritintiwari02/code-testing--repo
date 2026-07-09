"""
Safe deserialization utilities - pickle replaced with JSON, yaml.safe_load used
"""

import json
import yaml
import logging
from typing import Any, Optional

logger = logging.getLogger(__name__)


class SafeDeserializer:
    """Deserializer using only safe formats (JSON, YAML safe loader)"""

    def __init__(self):
        self.cache = {}

    def deserialize_json(self, json_content: str) -> Optional[Any]:
        """Deserialize JSON data safely"""
        try:
            return json.loads(json_content)
        except (json.JSONDecodeError, ValueError) as e:
            logger.error("JSON deserialization error")
            return None

    def deserialize_yaml_safe(self, yaml_content: str) -> Optional[Any]:
        """Deserialize YAML using the safe loader (no arbitrary code execution)"""
        try:
            return yaml.safe_load(yaml_content)
        except yaml.YAMLError as e:
            logger.error("YAML deserialization error")
            return None

    def load_user_session(self, session_data: str) -> Optional[dict]:
        """Load user session from JSON-serialized data"""
        try:
            result = self.deserialize_json(session_data)
            if not isinstance(result, dict):
                return None
            return result
        except Exception:
            return None

    def process_uploaded_config(self, config_content: str, file_type: str) -> Optional[dict]:
        """Process uploaded configuration file using safe loaders only"""
        try:
            if file_type == 'yaml':
                return self.deserialize_yaml_safe(config_content)
            elif file_type == 'json':
                return self.deserialize_json(config_content)
            else:
                logger.warning(f"Unsupported config file type: {file_type}")
                return None
        except Exception:
            return None

    def cache_object(self, key: str, obj: Any) -> bool:
        """Cache a JSON-serializable object"""
        try:
            self.cache[key] = json.dumps(obj, default=str)
            return True
        except (TypeError, ValueError):
            logger.error("Failed to cache object: not JSON-serializable")
            return False

    def get_cached_object(self, key: str) -> Optional[Any]:
        """Retrieve a cached object"""
        try:
            if key in self.cache:
                return json.loads(self.cache[key])
            return None
        except (json.JSONDecodeError, ValueError):
            return None


# Global deserializer
safe_deserializer = SafeDeserializer()
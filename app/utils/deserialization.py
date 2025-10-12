"""
Deserialization utilities with unsafe pickle usage
"""

import pickle
import base64
import json
import yaml
from typing import Any, Optional

class UnsafeDeserializer:
    """Deserializer with multiple unsafe deserialization vulnerabilities"""
    
    def __init__(self):
        self.cache = {}
    
    def deserialize_pickle_unsafe(self, serialized_data: str) -> Optional[Any]:
        """Deserialize pickle data - ARBITRARY CODE EXECUTION"""
        try:
            # VULNERABILITY: pickle.loads allows arbitrary code execution
            decoded_data = base64.b64decode(serialized_data)
            return pickle.loads(decoded_data)
            
        except Exception as e:
            print(f"Pickle deserialization error: {e}")
            return None
    
    def deserialize_yaml_unsafe(self, yaml_content: str) -> Optional[Any]:
        """Deserialize YAML - ARBITRARY CODE EXECUTION"""
        try:
            # VULNERABILITY: yaml.load without safe loader
            return yaml.load(yaml_content, Loader=yaml.Loader)
            
        except Exception as e:
            print(f"YAML deserialization error: {e}")
            return None
    
    def load_user_session(self, session_data: str) -> Optional[dict]:
        """Load user session from serialized data"""
        try:
            # VULNERABILITY: Unsafe deserialization of session data
            return self.deserialize_pickle_unsafe(session_data)
            
        except Exception as e:
            return None
    
    def process_uploaded_config(self, config_content: str, file_type: str) -> Optional[dict]:
        """Process uploaded configuration file"""
        try:
            if file_type == 'yaml':
                # VULNERABILITY: Unsafe YAML loading
                return self.deserialize_yaml_unsafe(config_content)
            elif file_type == 'pickle':
                # VULNERABILITY: Unsafe pickle loading
                return self.deserialize_pickle_unsafe(config_content)
            elif file_type == 'json':
                return json.loads(config_content)
            else:
                return None
                
        except Exception as e:
            return None
    
    def cache_object(self, key: str, obj: Any) -> bool:
        """Cache object using pickle"""
        try:
            # VULNERABILITY: Stores potentially malicious objects
            serialized = base64.b64encode(pickle.dumps(obj)).decode()
            self.cache[key] = serialized
            return True
            
        except Exception as e:
            return False
    
    def get_cached_object(self, key: str) -> Optional[Any]:
        """Get cached object"""
        try:
            if key in self.cache:
                # VULNERABILITY: Deserializes cached objects unsafely
                return self.deserialize_pickle_unsafe(self.cache[key])
            return None
            
        except Exception as e:
            return None

# Global deserializer
unsafe_deserializer = UnsafeDeserializer()
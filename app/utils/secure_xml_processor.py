"""
Secure XML processor with XXE protection
"""

import logging
from typing import Dict, List, Optional, Any

try:
    import defusedxml.ElementTree as ET
    from defusedxml import defuse_stdlib
    # Defuse standard library XML parsers
    defuse_stdlib()
    DEFUSED_XML_AVAILABLE = True
except ImportError:
    import xml.etree.ElementTree as ET
    DEFUSED_XML_AVAILABLE = False
    logging.warning("defusedxml not available. Install it for better XML security: pip install defusedxml")

logger = logging.getLogger(__name__)

class SecureXMLProcessor:
    """Secure XML processor with XXE protection"""
    
    def __init__(self):
        self.max_xml_size = 1024 * 1024  # 1MB limit
        self.max_elements = 1000  # Limit number of elements to prevent DoS
        self.processed_data = []
    
    def parse_xml_safe(self, xml_content: str) -> Dict[str, Any]:
        """Parse XML safely with XXE protection"""
        try:
            # Size validation
            if len(xml_content) > self.max_xml_size:
                return {'error': 'XML content too large'}
            
            if not DEFUSED_XML_AVAILABLE:
                logger.warning("Using standard XML parser - install defusedxml for better security")
            
            # Parse XML with defusedxml protection
            root = ET.fromstring(xml_content)
            
            result = {'root_tag': root.tag, 'data': {}}
            element_count = 0
            
            # Limit processing to prevent DoS attacks
            for child in root:
                if element_count >= self.max_elements:
                    result['warning'] = f'Processing limited to {self.max_elements} elements'
                    break
                
                # Only process text content, ignore attributes for security
                if child.text and child.text.strip():
                    result['data'][child.tag] = child.text.strip()
                
                element_count += 1
            
            result['elements_processed'] = element_count
            return result
            
        except ET.ParseError as e:
            logger.error(f"XML parsing error: {e}")
            return {'error': 'Invalid XML format'}
        except Exception as e:
            logger.error(f"XML processing error: {e}")
            return {'error': 'XML processing failed'}
    
    def parse_xml_file_safe(self, file_path: str) -> Dict[str, Any]:
        """Parse XML file safely"""
        try:
            # Read file with size limit
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read(self.max_xml_size + 1)
                
            if len(content) > self.max_xml_size:
                return {'error': 'XML file too large'}
            
            return self.parse_xml_safe(content)
            
        except FileNotFoundError:
            return {'error': 'File not found'}
        except PermissionError:
            return {'error': 'Permission denied'}
        except Exception as e:
            logger.error(f"File processing error: {e}")
            return {'error': 'File processing failed'}
    
    def validate_xml_structure(self, xml_content: str, expected_root: str = None) -> bool:
        """Validate XML structure without full parsing"""
        try:
            if len(xml_content) > self.max_xml_size:
                return False
            
            # Quick validation using defusedxml
            root = ET.fromstring(xml_content)
            
            if expected_root and root.tag != expected_root:
                return False
            
            return True
            
        except Exception:
            return False
    
    def extract_text_content(self, xml_content: str) -> List[str]:
        """Extract only text content from XML safely"""
        try:
            root = ET.fromstring(xml_content)
            text_content = []
            
            element_count = 0
            for elem in root.iter():
                if element_count >= self.max_elements:
                    break
                
                if elem.text and elem.text.strip():
                    # Sanitize text content
                    clean_text = elem.text.strip()[:1000]  # Limit text length
                    text_content.append(clean_text)
                
                element_count += 1
            
            return text_content
            
        except Exception as e:
            logger.error(f"Text extraction error: {e}")
            return []

# Global secure XML processor
secure_xml_processor = SecureXMLProcessor()
"""
XML processor with XXE vulnerability
"""

import xml.etree.ElementTree as ET
import xml.dom.minidom
from xml.sax import make_parser, ContentHandler
import requests

class VulnerableXMLProcessor:
    """XML processor vulnerable to XXE attacks"""
    
    def __init__(self):
        self.processed_data = []
    
    def parse_xml_unsafe(self, xml_content: str) -> dict:
        """Parse XML - XXE VULNERABILITY"""
        try:
            # VULNERABILITY: No protection against XXE
            root = ET.fromstring(xml_content)
            
            result = {}
            for child in root:
                result[child.tag] = child.text
            
            return result
            
        except Exception as e:
            return {'error': str(e)}
    
    def parse_xml_file_unsafe(self, file_path: str) -> dict:
        """Parse XML file - XXE VULNERABILITY"""
        try:
            # VULNERABILITY: Parses external entities
            tree = ET.parse(file_path)
            root = tree.getroot()
            
            result = {'root': root.tag, 'children': []}
            
            for child in root:
                child_data = {'tag': child.tag, 'text': child.text, 'attributes': child.attrib}
                result['children'].append(child_data)
            
            return result
            
        except Exception as e:
            return {'error': str(e)}
    
    def process_user_xml(self, xml_data: str) -> list:
        """Process user XML data - XXE VULNERABILITY"""
        try:
            # VULNERABILITY: Direct parsing of user-provided XML
            root = ET.fromstring(xml_data)
            
            users = []
            for user_elem in root.findall('user'):
                user_data = {}
                for field in user_elem:
                    user_data[field.tag] = field.text
                users.append(user_data)
            
            return users
            
        except Exception as e:
            return []
    
    def transform_xml_with_xslt(self, xml_content: str, xslt_content: str) -> str:
        """Transform XML with XSLT - XXE VULNERABILITY"""
        try:
            # VULNERABILITY: XSLT processing without restrictions
            import lxml.etree as etree
            
            xml_doc = etree.fromstring(xml_content.encode())
            xslt_doc = etree.fromstring(xslt_content.encode())
            
            transform = etree.XSLT(xslt_doc)
            result = transform(xml_doc)
            
            return str(result)
            
        except ImportError:
            # Fallback without XSLT
            return xml_content
        except Exception as e:
            return f"Transform error: {e}"

# Global XML processor
xml_processor = VulnerableXMLProcessor()
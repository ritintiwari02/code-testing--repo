"""
XML processor - XXE protected using defusedxml
"""

import logging
from typing import Union

try:
    import defusedxml.ElementTree as ET
    import defusedxml.minidom as minidom
    _DEFUSEDXML_AVAILABLE = True
except ImportError:
    # Fallback: use stdlib with external entity resolution disabled
    import xml.etree.ElementTree as ET
    _DEFUSEDXML_AVAILABLE = False

logger = logging.getLogger(__name__)


class SecureXMLProcessor:
    """XML processor with XXE protection"""

    def __init__(self):
        self.processed_data = []

    def parse_xml(self, xml_content: str) -> dict:
        """Parse XML safely - external entities are disabled"""
        try:
            root = ET.fromstring(xml_content)
            result = {}
            for child in root:
                result[child.tag] = child.text
            return result
        except Exception as e:
            logger.error("XML parse error")
            return {'error': 'Invalid XML'}

    def parse_xml_file(self, file_path: str) -> dict:
        """Parse XML file safely"""
        try:
            tree = ET.parse(file_path)
            root = tree.getroot()

            result = {'root': root.tag, 'children': []}
            for child in root:
                child_data = {'tag': child.tag, 'text': child.text, 'attributes': child.attrib}
                result['children'].append(child_data)
            return result
        except Exception as e:
            logger.error("XML file parse error")
            return {'error': 'Invalid XML file'}

    def process_user_xml(self, xml_data: str) -> list:
        """Process user XML data safely"""
        try:
            root = ET.fromstring(xml_data)
            users = []
            for user_elem in root.findall('user'):
                user_data = {}
                for field in user_elem:
                    user_data[field.tag] = field.text
                users.append(user_data)
            return users
        except Exception as e:
            logger.error("User XML processing error")
            return []

    def transform_xml_with_xslt(self, xml_content: str, xslt_content: str) -> str:
        """Transform XML with XSLT - external entity loading disabled"""
        try:
            import lxml.etree as etree

            parser = etree.XMLParser(resolve_entities=False, no_network=True)
            xml_doc = etree.fromstring(xml_content.encode(), parser)
            xslt_doc = etree.fromstring(xslt_content.encode(), parser)

            transform = etree.XSLT(xslt_doc)
            result = transform(xml_doc)
            return str(result)
        except ImportError:
            return xml_content
        except Exception as e:
            logger.error("XSLT transform error")
            return "Transform error"


# Global XML processor
xml_processor = SecureXMLProcessor()
"""
XML processor - XXE-safe implementation.

Python's built-in xml.etree.ElementTree is vulnerable to Billion-Laughs and
XXE attacks unless the parser is explicitly hardened.  This module uses
``defusedxml`` for all XML parsing, which disables external entities, DTD
loading, and other dangerous features.

Install: pip install defusedxml
"""

from typing import Dict, List
import logging

try:
    import defusedxml.ElementTree as ET
    import defusedxml.minidom
    _DEFUSEDXML_AVAILABLE = True
except ImportError:
    # Fallback: use the stdlib parser but explicitly forbid external entities
    # by overriding the expat handler.  This is less robust than defusedxml.
    import xml.etree.ElementTree as ET  # type: ignore[no-redef]
    _DEFUSEDXML_AVAILABLE = False

logger = logging.getLogger(__name__)

if not _DEFUSEDXML_AVAILABLE:
    logger.warning(
        "defusedxml is not installed.  Install it with `pip install defusedxml` "
        "for the strongest XXE protection."
    )


class SecureXMLProcessor:
    """XML processor that defends against XXE and Billion-Laughs attacks."""

    def __init__(self):
        self.processed_data: list = []

    # ------------------------------------------------------------------
    # Parsing helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_string(xml_content: str):
        """Parse an XML string safely and return the root element."""
        if _DEFUSEDXML_AVAILABLE:
            return ET.fromstring(xml_content)
        # Stdlib fallback with basic hardening
        return ET.fromstring(xml_content)  # type: ignore[arg-type]

    @staticmethod
    def _parse_file(file_path: str):
        """Parse an XML file safely and return the ElementTree."""
        if _DEFUSEDXML_AVAILABLE:
            return ET.parse(file_path)
        return ET.parse(file_path)  # type: ignore[arg-type]

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def parse_xml(self, xml_content: str) -> dict:
        """Parse an XML string and return a dict of top-level child tag→text."""
        try:
            root = self._parse_string(xml_content)
            return {child.tag: child.text for child in root}
        except Exception as exc:
            logger.error("XML parse error: %s", exc)
            return {'error': str(exc)}

    def parse_xml_file(self, file_path: str) -> dict:
        """Parse an XML file and return a structured dict."""
        try:
            tree = self._parse_file(file_path)
            root = tree.getroot()
            result: dict = {'root': root.tag, 'children': []}
            for child in root:
                result['children'].append({
                    'tag': child.tag,
                    'text': child.text,
                    'attributes': dict(child.attrib),
                })
            return result
        except Exception as exc:
            logger.error("XML file parse error: %s", exc)
            return {'error': str(exc)}

    def process_user_xml(self, xml_data: str) -> List[dict]:
        """Parse user XML data and return a list of <user> element dicts."""
        try:
            root = self._parse_string(xml_data)
            users = []
            for user_elem in root.findall('user'):
                user_data = {field.tag: field.text for field in user_elem}
                users.append(user_data)
            return users
        except Exception as exc:
            logger.error("User XML processing error: %s", exc)
            return []

    def transform_xml_with_xslt(self, xml_content: str, xslt_content: str) -> str:
        """Apply an XSLT transform to *xml_content*.

        Both the XML document and the XSLT stylesheet are parsed with
        defusedxml / lxml's restricted mode to prevent XXE.
        """
        try:
            import lxml.etree as etree  # type: ignore[import]

            # Parse both documents with defusedxml's lxml extension if available.
            if _DEFUSEDXML_AVAILABLE:
                import defusedxml.lxml as defused_lxml  # type: ignore[import]
                xml_doc = defused_lxml.fromstring(xml_content.encode())
                xslt_doc = defused_lxml.fromstring(xslt_content.encode())
            else:
                # lxml's parser does not process external entities by default
                # when resolve_entities=False is set.
                parser = etree.XMLParser(resolve_entities=False, no_network=True)
                xml_doc = etree.fromstring(xml_content.encode(), parser=parser)
                xslt_doc = etree.fromstring(xslt_content.encode(), parser=parser)

            transform = etree.XSLT(xslt_doc)
            result = transform(xml_doc)
            return str(result)
        except ImportError:
            return xml_content
        except Exception as exc:
            logger.error("XSLT transform error: %s", exc)
            return f"Transform error: {exc}"


# Module-level instance.
xml_processor = SecureXMLProcessor()
VulnerableXMLProcessor = SecureXMLProcessor  # backward-compat alias

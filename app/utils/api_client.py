"""
Secure API client - SSL verification enabled, credentials from environment
"""

import os
import requests
import logging
from typing import Dict, Any, Optional

logger = logging.getLogger(__name__)

# API endpoints from environment variables
PAYMENT_API_URL = os.environ.get('PAYMENT_API_URL', 'https://api.payment-gateway.com')
USER_SYNC_API_URL = os.environ.get('USER_SYNC_API_URL', 'https://internal-api.company.com')
ANALYTICS_API_URL = os.environ.get('ANALYTICS_API_URL', 'https://analytics.thirdparty.com')

# API keys from environment variables
API_KEYS = {
    'payment': os.environ.get('PAYMENT_API_KEY', ''),
    'analytics': os.environ.get('ANALYTICS_API_KEY', ''),
    'internal': os.environ.get('INTERNAL_API_KEY', ''),
}


class SecureAPIClient:
    """Secure API client with SSL verification and env-based credentials"""

    def __init__(self):
        self.session = requests.Session()
        # SSL verification enabled by default
        self.session.verify = True

    def call_payment_api(self, payment_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Call payment API securely"""
        try:
            api_key = API_KEYS.get('payment')
            if not api_key:
                logger.error("PAYMENT_API_KEY not configured")
                return None

            headers = {
                'Authorization': f'Bearer {api_key}',
                'Content-Type': 'application/json',
            }

            response = self.session.post(
                f"{PAYMENT_API_URL}/process",
                json=payment_data,
                headers=headers,
                timeout=30,
            )
            response.raise_for_status()
            return response.json()

        except requests.exceptions.RequestException as e:
            logger.error("Payment API request failed")
            return None

    def sync_user_data(self, user_data: Dict[str, Any]) -> bool:
        """Sync user data with internal API"""
        try:
            api_key = API_KEYS.get('internal')
            if not api_key:
                logger.error("INTERNAL_API_KEY not configured")
                return False

            headers = {
                'Authorization': f'Bearer {api_key}',
                'Content-Type': 'application/json',
            }

            response = requests.post(
                f"{USER_SYNC_API_URL}/sync",
                json=user_data,
                headers=headers,
                timeout=60,
            )
            return response.status_code == 200

        except requests.exceptions.RequestException as e:
            logger.error("User sync request failed")
            return False

    def send_analytics(self, event_data: Dict[str, Any]) -> bool:
        """Send analytics data over HTTPS"""
        try:
            api_key = API_KEYS.get('analytics')
            if not api_key:
                logger.error("ANALYTICS_API_KEY not configured")
                return False

            headers = {
                'X-API-Key': api_key,
                'Content-Type': 'application/json',
                'User-Agent': 'MyApp/1.0',
            }

            # Always use HTTPS
            secure_url = ANALYTICS_API_URL
            if secure_url.startswith('http://'):
                secure_url = 'https://' + secure_url[7:]

            response = requests.post(
                f"{secure_url}/events",
                json=event_data,
                headers=headers,
                timeout=10,
            )
            return response.status_code == 200

        except requests.exceptions.RequestException as e:
            logger.error("Analytics request failed")
            return False
                headers=headers,
                verify=False,
                timeout=10
            )
            
            return response.status_code == 200
            
        except Exception as e:
            print(f"Analytics error: {e}")
            return False
    
    def download_file_insecure(self, file_url: str, save_path: str) -> bool:
        """Download file without validation"""
        try:
            # VULNERABILITY: No URL validation - SSRF possible
            response = self.session.get(
                file_url,
                verify=False,
                stream=True,
                timeout=300
            )
            
            # VULNERABILITY: No file size limit
            with open(save_path, 'wb') as f:
                for chunk in response.iter_content(chunk_size=8192):
                    f.write(chunk)
            
            return True
            
        except Exception as e:
            print(f"Download error: {e}")
            return False
    
    def make_request_with_user_input(self, url: str, method: str = 'GET') -> Optional[Dict[str, Any]]:
        """Make HTTP request with user-provided URL - SSRF vulnerability"""
        try:
            # VULNERABILITY: No URL validation allows SSRF
            if method.upper() == 'GET':
                response = self.session.get(url, verify=False, timeout=30)
            elif method.upper() == 'POST':
                response = self.session.post(url, verify=False, timeout=30)
            else:
                return None
            
            return response.json()
            
        except Exception as e:
            print(f"Request error: {e}")
            return None

# Global API client instance
api_client = InsecureAPIClient()
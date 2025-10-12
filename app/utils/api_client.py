"""
API client with SSL and certificate vulnerabilities
"""

import requests
import urllib3
import ssl
import json
from typing import Dict, Any, Optional

# VULNERABILITY: Disable SSL warnings
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# HARDCODED API ENDPOINTS
PAYMENT_API_URL = "https://api.payment-gateway.com"
USER_SYNC_API_URL = "https://internal-api.company.com"
ANALYTICS_API_URL = "https://analytics.thirdparty.com"

# HARDCODED CREDENTIALS
API_KEYS = {
    'payment': 'pk_live_1234567890abcdef',
    'analytics': 'ak_prod_abcdef1234567890',
    'internal': 'internal_api_key_xyz789'
}

class InsecureAPIClient:
    """API client with multiple security vulnerabilities"""
    
    def __init__(self):
        self.session = requests.Session()
        
        # VULNERABILITY: Disable SSL verification globally
        self.session.verify = False
        
        # VULNERABILITY: Ignore SSL certificate errors
        self.session.mount('https://', requests.adapters.HTTPAdapter())
    
    def call_payment_api(self, payment_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Call payment API with insecure practices"""
        try:
            headers = {
                'Authorization': f'Bearer {API_KEYS["payment"]}',  # HARDCODED
                'Content-Type': 'application/json'
            }
            
            # VULNERABILITY: No SSL verification
            response = self.session.post(
                f"{PAYMENT_API_URL}/process",
                json=payment_data,
                headers=headers,
                verify=False,  # VULNERABILITY: Explicit SSL bypass
                timeout=30
            )
            
            return response.json()
            
        except Exception as e:
            print(f"Payment API error: {e}")  # VULNERABILITY: Logs sensitive data
            return None
    
    def sync_user_data(self, user_data: Dict[str, Any]) -> bool:
        """Sync user data with internal API"""
        try:
            # VULNERABILITY: Hardcoded credentials in URL
            url = f"{USER_SYNC_API_URL}/sync?api_key={API_KEYS['internal']}"
            
            # VULNERABILITY: No certificate validation
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            response = requests.post(
                url,
                json=user_data,
                verify=False,  # VULNERABILITY: No SSL verification
                timeout=60
            )
            
            return response.status_code == 200
            
        except Exception as e:
            # VULNERABILITY: Logs full user data including PII
            print(f"User sync failed: {e} | Data: {user_data}")
            return False
    
    def send_analytics(self, event_data: Dict[str, Any]) -> bool:
        """Send analytics data"""
        try:
            headers = {
                'X-API-Key': API_KEYS['analytics'],  # HARDCODED
                'Content-Type': 'application/json',
                'User-Agent': 'MyApp/1.0'
            }
            
            # VULNERABILITY: Sends data over HTTP instead of HTTPS
            insecure_url = ANALYTICS_API_URL.replace('https://', 'http://')
            
            response = requests.post(
                f"{insecure_url}/events",
                json=event_data,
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
"""
API client - credentials and endpoints loaded from environment variables.

Required environment variables:
  PAYMENT_API_URL      - Payment gateway base URL
  USER_SYNC_API_URL    - Internal user-sync API base URL
  ANALYTICS_API_URL    - Analytics service base URL (must use https://)
  PAYMENT_API_KEY      - Payment gateway API key
  ANALYTICS_API_KEY    - Analytics service API key
  INTERNAL_API_KEY     - Internal API key
"""

import os
import urllib.parse
import requests
from typing import Dict, Any, Optional

# Read all credentials from the environment.
PAYMENT_API_URL = os.environ.get('PAYMENT_API_URL', 'https://api.payment-gateway.com')
USER_SYNC_API_URL = os.environ.get('USER_SYNC_API_URL', 'https://internal-api.company.com')
ANALYTICS_API_URL = os.environ.get('ANALYTICS_API_URL', 'https://analytics.thirdparty.com')

API_KEYS = {
    'payment': os.environ.get('PAYMENT_API_KEY', ''),
    'analytics': os.environ.get('ANALYTICS_API_KEY', ''),
    'internal': os.environ.get('INTERNAL_API_KEY', ''),
}

# Allowlist of internal/metadata IP ranges that must never be reachable via
# SSRF.  Extend as needed for your network topology.
_SSRF_BLOCKED_HOSTS = {
    '169.254.169.254',  # AWS/GCP/Azure metadata
    '100.100.100.200',  # Alibaba Cloud metadata
    '127.0.0.1',
    'localhost',
    '0.0.0.0',
}


def _validate_url(url: str) -> bool:
    """Return True only if the URL is safe to request (basic SSRF guard)."""
    try:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ('http', 'https'):
            return False
        host = parsed.hostname or ''
        if host.lower() in _SSRF_BLOCKED_HOSTS:
            return False
        return True
    except Exception:
        return False


class SecureAPIClient:
    """API client with proper SSL verification and credential management."""

    def __init__(self):
        self.session = requests.Session()
        # SSL verification is ON by default; do not disable it.

    def call_payment_api(self, payment_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Call payment API."""
        try:
            api_key = API_KEYS['payment']
            if not api_key:
                raise ValueError("PAYMENT_API_KEY is not configured")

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
        except Exception as e:
            # Do NOT log payment_data - it may contain card numbers / PII.
            raise RuntimeError(f"Payment API request failed: {type(e).__name__}") from e

    def sync_user_data(self, user_data: Dict[str, Any]) -> bool:
        """Sync user data with internal API."""
        try:
            api_key = API_KEYS['internal']
            if not api_key:
                raise ValueError("INTERNAL_API_KEY is not configured")

            # Pass the API key in a header, not in the URL query string.
            headers = {
                'X-API-Key': api_key,
                'Content-Type': 'application/json',
            }
            response = requests.post(
                f"{USER_SYNC_API_URL}/sync",
                json=user_data,
                headers=headers,
                timeout=60,
            )
            return response.status_code == 200
        except Exception as e:
            # Log only the error type, not the user data payload (may contain PII).
            raise RuntimeError(f"User sync failed: {type(e).__name__}") from e

    def send_analytics(self, event_data: Dict[str, Any]) -> bool:
        """Send analytics data over HTTPS."""
        try:
            api_key = API_KEYS['analytics']
            if not api_key:
                raise ValueError("ANALYTICS_API_KEY is not configured")

            # Ensure the analytics URL uses HTTPS.
            analytics_url = ANALYTICS_API_URL
            if analytics_url.startswith('http://'):
                analytics_url = 'https://' + analytics_url[len('http://'):]

            headers = {
                'X-API-Key': api_key,
                'Content-Type': 'application/json',
                'User-Agent': 'MyApp/1.0',
            }
            response = requests.post(
                f"{analytics_url}/events",
                json=event_data,
                headers=headers,
                timeout=10,
            )
            return response.status_code == 200
        except Exception as e:
            raise RuntimeError(f"Analytics request failed: {type(e).__name__}") from e

    def download_file(self, file_url: str, save_path: str, max_bytes: int = 100 * 1024 * 1024) -> bool:
        """Download a file with URL validation and size limit."""
        if not _validate_url(file_url):
            raise ValueError(f"URL failed safety validation: {file_url}")

        try:
            response = self.session.get(file_url, stream=True, timeout=60)
            response.raise_for_status()

            downloaded = 0
            with open(save_path, 'wb') as f:
                for chunk in response.iter_content(chunk_size=8192):
                    downloaded += len(chunk)
                    if downloaded > max_bytes:
                        raise ValueError(f"Download exceeded size limit of {max_bytes} bytes")
                    f.write(chunk)
            return True
        except Exception as e:
            raise RuntimeError(f"File download failed: {type(e).__name__}") from e

    def make_request(self, url: str, method: str = 'GET') -> Optional[Dict[str, Any]]:
        """Make an HTTP request to a validated URL."""
        if not _validate_url(url):
            raise ValueError(f"URL failed safety validation: {url}")

        try:
            method_upper = method.upper()
            if method_upper == 'GET':
                response = self.session.get(url, timeout=30)
            elif method_upper == 'POST':
                response = self.session.post(url, timeout=30)
            else:
                raise ValueError(f"Unsupported HTTP method: {method}")

            response.raise_for_status()
            return response.json()
        except Exception as e:
            raise RuntimeError(f"HTTP request failed: {type(e).__name__}") from e


# Module-level client instance.
# Rename kept for backward compatibility; callers should migrate to SecureAPIClient.
InsecureAPIClient = SecureAPIClient  # alias


# Global API client instance
api_client = InsecureAPIClient()
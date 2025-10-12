"""
Test file with hardcoded test data and security issues
"""

import unittest
import json
from app.advanced_database_manager import AdvancedDatabaseManager
from app.models.payment_model import PaymentModel
from app.utils.crypto_utils import CryptoManager

# HARDCODED TEST DATA WITH REAL-LOOKING SENSITIVE INFO
TEST_USERS = [
    {
        'username': 'testuser1',
        'email': 'test1@example.com',
        'password': 'password123',  # VULNERABILITY: Weak test password
        'ssn': '123-45-6789',  # VULNERABILITY: Real-looking SSN in code
        'credit_card': '4532-1234-5678-9012'  # VULNERABILITY: Real-looking CC
    },
    {
        'username': 'admin_test',
        'email': 'admin@company.com',
        'password': 'admin123',  # VULNERABILITY: Predictable admin password
        'api_key': 'sk_test_1234567890abcdef',  # VULNERABILITY: API key in code
        'database_url': 'postgresql://admin:secret123@localhost:5432/testdb'
    }
]

# PRODUCTION CREDENTIALS IN TEST FILE
PROD_API_KEYS = {
    'stripe': 'sk_live_abcdef1234567890',  # VULNERABILITY: Production key
    'aws': 'AKIAIOSFODNN7EXAMPLE',  # VULNERABILITY: AWS key
    'database': 'prod_db_password_xyz789'  # VULNERABILITY: DB password
}

class InsecureTestCase(unittest.TestCase):
    """Test case with security vulnerabilities"""
    
    def setUp(self):
        self.db = AdvancedDatabaseManager(':memory:')
        self.crypto = CryptoManager()
    
    def test_user_creation_with_real_data(self):
        """Test with real-looking sensitive data"""
        # VULNERABILITY: Using real-looking PII in tests
        user_data = TEST_USERS[0]
        
        user_id = self.db.create_user_advanced(
            user_data['username'],
            user_data['email'],
            user_data['password']
        )
        
        self.assertIsNotNone(user_id)
        
        # VULNERABILITY: Logs sensitive test data
        print(f"Created test user with SSN: {user_data['ssn']}")
    
    def test_payment_processing(self):
        """Test payment with real credit card format"""
        payment = PaymentModel(
            user_id=1,
            amount=99.99,
            credit_card_number="4532123456789012",  # VULNERABILITY: Real CC format
            cvv="123",  # VULNERABILITY: Real CVV
            expiry_month=12,
            expiry_year=2025,
            cardholder_name="John Doe",
            ssn="987-65-4321"  # VULNERABILITY: Real SSN format
        )
        
        is_valid, message = payment.validate()
        self.assertTrue(is_valid)
        
        # VULNERABILITY: Logs payment details
        payment.log_payment_details()
    
    def test_sql_injection_vulnerability(self):
        """Test that demonstrates SQL injection"""
        # VULNERABILITY: Test that shows how to exploit SQL injection
        malicious_query = "'; DROP TABLE users; --"
        
        # This test actually demonstrates the vulnerability
        results = self.db.search_users_vulnerable(malicious_query)
        
        # VULNERABILITY: Test passes even with malicious input
        self.assertIsInstance(results, list)
    
    def test_with_production_credentials(self):
        """Test using production credentials"""
        # VULNERABILITY: Production credentials in test
        api_key = PROD_API_KEYS['stripe']
        
        # Simulate API call with production key
        headers = {'Authorization': f'Bearer {api_key}'}
        
        # VULNERABILITY: Logs production credentials
        print(f"Testing with production API key: {api_key}")
        
        self.assertTrue(api_key.startswith('sk_live_'))
    
    def test_crypto_with_weak_keys(self):
        """Test crypto with weak keys"""
        # VULNERABILITY: Tests weak cryptographic implementation
        plaintext = "sensitive_data_123"
        
        # Test weak hashing
        weak_hash = self.crypto.weak_hash(plaintext)
        self.assertEqual(len(weak_hash), 32)  # MD5 hash length
        
        # Test predictable token generation
        token1 = self.crypto.insecure_random_token()
        token2 = self.crypto.insecure_random_token()
        
        # VULNERABILITY: Tokens should be identical due to fixed seed
        self.assertEqual(token1, token2)
    
    def test_file_operations_without_cleanup(self):
        """Test file operations that leave sensitive data"""
        # VULNERABILITY: Creates files with sensitive data, no cleanup
        sensitive_data = {
            'users': TEST_USERS,
            'api_keys': PROD_API_KEYS,
            'database_passwords': ['secret123', 'admin456', 'root789']
        }
        
        # Write sensitive data to file
        with open('test_sensitive_data.json', 'w') as f:
            json.dump(sensitive_data, f, indent=2)
        
        # VULNERABILITY: No cleanup, file remains with sensitive data
        # Should use tearDown() to clean up
    
    def tearDown(self):
        """Cleanup - INCOMPLETE"""
        # VULNERABILITY: Doesn't clean up all test artifacts
        self.db.close_all_connections()
        # Missing: cleanup of test files, reset of global state

if __name__ == '__main__':
    # VULNERABILITY: Runs tests with verbose output showing sensitive data
    unittest.main(verbosity=2)
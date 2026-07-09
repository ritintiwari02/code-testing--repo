"""
Test suite for database, payment, and crypto functionality.

All test data uses clearly synthetic values; no real-looking PII, card
numbers, SSNs, or credentials are present.  Production API keys must never
appear in test files.
"""

import unittest
from app.advanced_database_manager import AdvancedDatabaseManager
from app.models.payment_model import PaymentModel
from app.utils.crypto_utils import CryptoManager

# ---------------------------------------------------------------------------
# Synthetic test fixtures - obviously fake data only
# ---------------------------------------------------------------------------

TEST_USERS = [
    {
        'username': 'testuser1',
        'email': 'testuser1@example.invalid',
        'password': 'TestPass1!',  # Meets policy; clearly synthetic
    },
    {
        'username': 'admintest',
        'email': 'admintest@example.invalid',
        'password': 'AdminPass2@',
    },
]


class TestUserCreation(unittest.TestCase):
    """Tests for user creation in the advanced database manager."""

    def setUp(self):
        self.db = AdvancedDatabaseManager(':memory:')
        self.crypto = CryptoManager()

    def test_user_creation(self):
        """Create a user and verify the returned ID is non-null."""
        user_data = TEST_USERS[0]
        user_id = self.db.create_user_advanced(
            user_data['username'],
            user_data['email'],
            user_data['password'],
        )
        self.assertIsNotNone(user_id)
        self.assertIsInstance(user_id, int)


class TestPaymentModel(unittest.TestCase):
    """Tests for PaymentModel validation."""

    def test_valid_payment(self):
        """A valid payment with a Luhn-correct card number should pass validation."""
        payment = PaymentModel(
            user_id=1,
            amount=99.99,
            expiry_month=12,
            expiry_year=2099,
            cardholder_name='Test User',
        )
        # 4532015112830366 is a standard Luhn-valid test card number.
        payment.set_credit_card('4532015112830366')
        payment.set_cvv('123')

        is_valid, message = payment.validate()
        self.assertTrue(is_valid, msg=message)

    def test_to_dict_excludes_sensitive_fields(self):
        """to_dict() must not expose full card number, CVV, or SSN."""
        payment = PaymentModel(user_id=1, amount=10.0)
        payment.set_credit_card('4532015112830366')
        payment.set_cvv('999')

        result = payment.to_dict()
        self.assertNotIn('credit_card_number', result)
        self.assertNotIn('cvv', result)
        self.assertNotIn('ssn', result)
        # Only last 4 digits should be present.
        self.assertIn('card_last_four', result)
        self.assertEqual(result['card_last_four'], '0366')


class TestSQLInjectionFixed(unittest.TestCase):
    """Regression tests confirming that SQL injection has been fixed."""

    def setUp(self):
        self.db = AdvancedDatabaseManager(':memory:')

    def test_search_with_sql_metacharacters(self):
        """search_users_vulnerable should return an empty list, not raise or drop tables."""
        malicious_input = "'; DROP TABLE users; --"
        results = self.db.search_users_vulnerable(malicious_input)
        # Should return an empty list without error.
        self.assertIsInstance(results, list)
        self.assertEqual(results, [])

    def test_users_table_still_exists_after_injection_attempt(self):
        """The users table must survive a SQL injection attempt."""
        self.db.search_users_vulnerable("' OR '1'='1")
        # If the table was dropped this would raise; if it survives, count is 0.
        with self.db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM users")
            count = cursor.fetchone()[0]
        self.assertIsInstance(count, int)


if __name__ == '__main__':
    unittest.main()

    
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
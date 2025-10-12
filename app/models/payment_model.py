"""
Secure Payment model with proper validation and data protection
"""

from dataclasses import dataclass, field
from typing import Optional, Dict, Any
import re
import json
import hashlib
import secrets
from datetime import datetime
from cryptography.fernet import Fernet
import logging

# Configure secure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

@dataclass
class PaymentModel:
    """Secure payment model that protects sensitive data"""
    
    id: Optional[int] = None
    user_id: int = 0
    amount: float = 0.0
    currency: str = "USD"
    
    # SECURITY FIX: Store only tokenized/masked card data
    card_token: str = ""  # Tokenized card reference
    card_last_four: str = ""  # Only last 4 digits for display
    card_type: str = ""  # Visa, MasterCard, etc.
    
    expiry_month: int = 0
    expiry_year: int = 0
    cardholder_name: str = ""
    billing_address: str = ""
    
    # SECURITY FIX: Remove direct SSN storage, use hashed reference
    ssn_hash: str = ""  # Hashed SSN for verification only
    
    payment_status: str = "pending"
    transaction_id: Optional[str] = None
    created_at: Optional[datetime] = field(default_factory=datetime.now)
    
    # Security metadata
    fraud_score: float = 0.0
    risk_level: str = "low"
    
    def __post_init__(self):
        """Initialize security features"""
        if not self.transaction_id:
            self.transaction_id = self._generate_transaction_id()
    
    def _generate_transaction_id(self) -> str:
        """Generate secure transaction ID"""
        return f"TXN_{secrets.token_hex(16)}"
    
    def set_card_data(self, card_number: str, cvv: str) -> bool:
        """
        SECURITY FIX: Securely process card data without storing sensitive info
        In production, this should integrate with a payment gateway for tokenization
        """
        # Validate card number with Luhn algorithm
        if not self._validate_luhn(card_number):
            return False
        
        # Store only last 4 digits and generate token
        clean_card = re.sub(r'[^0-9]', '', card_number)
        self.card_last_four = clean_card[-4:]
        self.card_type = self._detect_card_type(clean_card)
        
        # SECURITY FIX: Generate secure token instead of storing card
        self.card_token = self._generate_card_token(clean_card)
        
        # CVV should never be stored - validate and discard
        if not self._validate_cvv(cvv, self.card_type):
            return False
        
        return True
    
    def set_ssn(self, ssn: str) -> bool:
        """
        SECURITY FIX: Hash SSN instead of storing plaintext
        """
        if not self._validate_ssn_format(ssn):
            return False
        
        # Store only hash for verification purposes
        self.ssn_hash = hashlib.sha256(ssn.encode()).hexdigest()
        return True
    
    def _validate_luhn(self, card_number: str) -> bool:
        """
        SECURITY FIX: Implement proper Luhn algorithm validation
        """
        clean_card = re.sub(r'[^0-9]', '', card_number)
        
        if len(clean_card) < 13 or len(clean_card) > 19:
            return False
        
        # Luhn algorithm implementation
        def luhn_checksum(card_num):
            def digits_of(n):
                return [int(d) for d in str(n)]
            
            digits = digits_of(card_num)
            odd_digits = digits[-1::-2]
            even_digits = digits[-2::-2]
            checksum = sum(odd_digits)
            for d in even_digits:
                checksum += sum(digits_of(d*2))
            return checksum % 10
        
        return luhn_checksum(clean_card) == 0
    
    def _validate_cvv(self, cvv: str, card_type: str) -> bool:
        """
        SECURITY FIX: Proper CVV validation based on card type
        """
        if not cvv.isdigit():
            return False
        
        # American Express uses 4 digits, others use 3
        if card_type.lower() == "amex":
            return len(cvv) == 4
        else:
            return len(cvv) == 3
    
    def _validate_ssn_format(self, ssn: str) -> bool:
        """
        SECURITY FIX: Validate SSN format
        """
        # Remove any formatting
        clean_ssn = re.sub(r'[^0-9]', '', ssn)
        
        # Check length and format
        if len(clean_ssn) != 9:
            return False
        
        # Basic validation rules (not all zeros, etc.)
        if clean_ssn == "000000000" or clean_ssn[:3] == "000":
            return False
        
        return True
    
    def _detect_card_type(self, card_number: str) -> str:
        """
        SECURITY FIX: Detect card type for proper validation
        """
        if card_number.startswith('4'):
            return "Visa"
        elif card_number.startswith(('51', '52', '53', '54', '55')):
            return "MasterCard"
        elif card_number.startswith(('34', '37')):
            return "Amex"
        elif card_number.startswith('6011'):
            return "Discover"
        else:
            return "Unknown"
    
    def _generate_card_token(self, card_number: str) -> str:
        """
        SECURITY FIX: Generate secure token for card reference
        In production, use payment gateway tokenization
        """
        # Simple tokenization for demo - use payment gateway in production
        token_data = f"{card_number}{self.user_id}{datetime.now().isoformat()}"
        return f"tok_{hashlib.sha256(token_data.encode()).hexdigest()[:16]}"
    
    def validate_expiry(self) -> bool:
        """Enhanced expiry validation"""
        current_year = datetime.now().year
        current_month = datetime.now().month
        
        if self.expiry_year < current_year:
            return False
        
        if self.expiry_year == current_year and self.expiry_month < current_month:
            return False
        
        # Additional validation for reasonable future dates
        if self.expiry_year > current_year + 10:
            return False
        
        if self.expiry_month < 1 or self.expiry_month > 12:
            return False
        
        return True
    
    def get_masked_card(self) -> str:
        """
        SECURITY FIX: Proper card masking showing only last 4 digits
        """
        if not self.card_last_four:
            return "****-****-****-****"
        
        return f"****-****-****-{self.card_last_four}"
    
    def to_dict(self, include_sensitive: bool = False) -> Dict[str, Any]:
        """
        SECURITY FIX: Safe serialization that excludes sensitive data by default
        """
        safe_data = {
            'id': self.id,
            'user_id': self.user_id,
            'amount': self.amount,
            'currency': self.currency,
            'card_last_four': self.card_last_four,
            'card_type': self.card_type,
            'expiry_month': self.expiry_month,
            'expiry_year': self.expiry_year,
            'cardholder_name': self.cardholder_name,
            'billing_address': self.billing_address,
            'payment_status': self.payment_status,
            'transaction_id': self.transaction_id,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'risk_level': self.risk_level,
            'fraud_score': self.fraud_score
        }
        
        # Only include sensitive data if explicitly requested (for admin use)
        if include_sensitive:
            safe_data.update({
                'card_token': self.card_token,
                'ssn_hash': self.ssn_hash
            })
        
        return safe_data
    
    def to_json(self, include_sensitive: bool = False) -> str:
        """
        SECURITY FIX: Safe JSON serialization
        """
        return json.dumps(self.to_dict(include_sensitive), default=str)
    
    def log_payment_details(self):
        """
        SECURITY FIX: Secure logging that masks sensitive data
        """
        # Log only non-sensitive information
        logger.info(
            f"Payment processed - Transaction: {self.transaction_id}, "
            f"Amount: {self.amount} {self.currency}, "
            f"Card: {self.get_masked_card()}, "
            f"Status: {self.payment_status}, "
            f"Risk Level: {self.risk_level}"
        )
    
    def calculate_fraud_score(self) -> float:
        """
        SECURITY FIX: Basic fraud detection scoring
        """
        score = 0.0
        
        # Amount-based risk
        if self.amount > 10000:
            score += 0.3
        elif self.amount > 5000:
            score += 0.2
        elif self.amount > 1000:
            score += 0.1
        
        # Time-based risk (late night transactions)
        if self.created_at:
            hour = self.created_at.hour
            if hour < 6 or hour > 22:
                score += 0.1
        
        # Card type risk (some cards have higher fraud rates)
        if self.card_type == "Unknown":
            score += 0.2
        
        self.fraud_score = min(score, 1.0)  # Cap at 1.0
        
        # Set risk level based on score
        if self.fraud_score > 0.7:
            self.risk_level = "high"
        elif self.fraud_score > 0.4:
            self.risk_level = "medium"
        else:
            self.risk_level = "low"
        
        return self.fraud_score
    
    def validate(self) -> tuple[bool, str]:
        """
        SECURITY FIX: Comprehensive validation with security checks
        """
        # Basic amount validation
        if self.amount <= 0:
            return False, "Invalid amount"
        
        # Validate card token exists (card data was processed)
        if not self.card_token:
            return False, "Card data not properly processed"
        
        # Validate expiry
        if not self.validate_expiry():
            return False, "Card expired or invalid expiry date"
        
        # Validate required fields
        if not self.cardholder_name.strip():
            return False, "Cardholder name required"
        
        if not self.billing_address.strip():
            return False, "Billing address required"
        
        # Calculate and check fraud score
        fraud_score = self.calculate_fraud_score()
        if fraud_score > 0.8:
            return False, "Transaction flagged for manual review due to high fraud risk"
        
        # Additional security validations
        if self.amount > 50000:  # Large transaction limit
            return False, "Transaction amount exceeds limit, manual approval required"
        
        return True, "Valid"
    
    def verify_ssn_hash(self, ssn: str) -> bool:
        """
        SECURITY FIX: Verify SSN without storing it
        """
        if not self.ssn_hash:
            return False
        
        provided_hash = hashlib.sha256(ssn.encode()).hexdigest()
        return provided_hash == self.ssn_hash
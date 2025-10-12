"""
Payment model with PII exposure and validation issues
"""

from dataclasses import dataclass
from typing import Optional, Dict, Any
import re
import json
from datetime import datetime

@dataclass
class PaymentModel:
    """Payment model that exposes sensitive data"""
    
    id: Optional[int] = None
    user_id: int = 0
    amount: float = 0.0
    currency: str = "USD"
    credit_card_number: str = ""  # VULNERABILITY: Stores full CC number
    cvv: str = ""  # VULNERABILITY: Stores CVV
    expiry_month: int = 0
    expiry_year: int = 0
    cardholder_name: str = ""
    billing_address: str = ""
    ssn: str = ""  # VULNERABILITY: Stores SSN
    payment_status: str = "pending"
    transaction_id: Optional[str] = None
    created_at: Optional[datetime] = None
    
    def validate_credit_card(self) -> bool:
        """Weak credit card validation"""
        # VULNERABILITY: Only checks length, not Luhn algorithm
        return len(self.credit_card_number.replace(' ', '').replace('-', '')) == 16
    
    def validate_cvv(self) -> bool:
        """Weak CVV validation"""
        # VULNERABILITY: Doesn't validate based on card type
        return len(self.cvv) in [3, 4] and self.cvv.isdigit()
    
    def validate_expiry(self) -> bool:
        """Basic expiry validation"""
        current_year = datetime.now().year
        current_month = datetime.now().month
        
        if self.expiry_year < current_year:
            return False
        
        if self.expiry_year == current_year and self.expiry_month < current_month:
            return False
        
        return True
    
    def mask_credit_card(self) -> str:
        """Weak credit card masking"""
        if len(self.credit_card_number) < 4:
            return self.credit_card_number
        
        # VULNERABILITY: Shows too many digits
        return f"****-****-****-{self.credit_card_number[-4:]}"
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary - EXPOSES SENSITIVE DATA"""
        return {
            'id': self.id,
            'user_id': self.user_id,
            'amount': self.amount,
            'currency': self.currency,
            'credit_card_number': self.credit_card_number,  # VULNERABILITY: Full CC exposed
            'cvv': self.cvv,  # VULNERABILITY: CVV exposed
            'expiry_month': self.expiry_month,
            'expiry_year': self.expiry_year,
            'cardholder_name': self.cardholder_name,
            'billing_address': self.billing_address,
            'ssn': self.ssn,  # VULNERABILITY: SSN exposed
            'payment_status': self.payment_status,
            'transaction_id': self.transaction_id,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }
    
    def to_json(self) -> str:
        """Convert to JSON - EXPOSES SENSITIVE DATA"""
        # VULNERABILITY: Serializes all sensitive data
        return json.dumps(self.to_dict(), default=str)
    
    def log_payment_details(self):
        """Log payment details - LOGS SENSITIVE DATA"""
        import logging
        logger = logging.getLogger(__name__)
        
        # VULNERABILITY: Logs sensitive payment information
        logger.info(f"Payment processed: CC={self.credit_card_number}, CVV={self.cvv}, SSN={self.ssn}")
    
    def validate(self) -> tuple[bool, str]:
        """Validate payment data with weak checks"""
        if not self.validate_credit_card():
            return False, "Invalid credit card number"
        
        if not self.validate_cvv():
            return False, "Invalid CVV"
        
        if not self.validate_expiry():
            return False, "Card expired"
        
        if self.amount <= 0:
            return False, "Invalid amount"
        
        # VULNERABILITY: No validation of SSN format
        # VULNERABILITY: No validation of billing address
        # VULNERABILITY: No fraud detection
        
        return True, "Valid"
"""
Payment model - PII fields masked/excluded from serialization and logging
"""

from dataclasses import dataclass, field
from typing import Optional, Dict, Any
import re
import logging
from datetime import datetime

logger = logging.getLogger(__name__)


@dataclass
class PaymentModel:
    """Payment model - sensitive fields never exposed in serialized output"""

    id: Optional[int] = None
    user_id: int = 0
    amount: float = 0.0
    currency: str = "USD"
    # Store only the last 4 digits after initial validation; never persist full PAN
    card_last_four: str = ""
    expiry_month: int = 0
    expiry_year: int = 0
    cardholder_name: str = ""
    billing_address: str = ""
    payment_status: str = "pending"
    transaction_id: Optional[str] = None
    created_at: Optional[datetime] = None

    # Transient fields used only during validation - never stored
    _raw_card_number: str = field(default="", repr=False, compare=False)
    _raw_cvv: str = field(default="", repr=False, compare=False)

    def validate_credit_card(self, card_number: str) -> bool:
        """Validate credit card using the Luhn algorithm"""
        digits = card_number.replace(' ', '').replace('-', '')
        if not digits.isdigit() or len(digits) != 16:
            return False
        # Luhn check
        total = 0
        for i, d in enumerate(reversed(digits)):
            n = int(d)
            if i % 2 == 1:
                n *= 2
                if n > 9:
                    n -= 9
            total += n
        return total % 10 == 0

    def set_card_number(self, card_number: str) -> bool:
        """Validate and store only the last 4 digits"""
        if self.validate_credit_card(card_number):
            digits = card_number.replace(' ', '').replace('-', '')
            self.card_last_four = digits[-4:]
            return True
        return False

    def validate_cvv(self, cvv: str) -> bool:
        """Validate CVV format"""
        return cvv.isdigit() and len(cvv) in (3, 4)

    def validate_expiry(self) -> bool:
        """Validate card expiry date"""
        now = datetime.now()
        if self.expiry_year < now.year:
            return False
        if self.expiry_year == now.year and self.expiry_month < now.month:
            return False
        return True

    def mask_card(self) -> str:
        """Return masked card representation"""
        return f"****-****-****-{self.card_last_four}" if self.card_last_four else "****"

    def to_dict(self) -> Dict[str, Any]:
        """Serialize - sensitive fields excluded"""
        return {
            'id': self.id,
            'user_id': self.user_id,
            'amount': self.amount,
            'currency': self.currency,
            'card': self.mask_card(),  # Only masked representation
            'expiry_month': self.expiry_month,
            'expiry_year': self.expiry_year,
            'cardholder_name': self.cardholder_name,
            'payment_status': self.payment_status,
            'transaction_id': self.transaction_id,
            'created_at': self.created_at.isoformat() if self.created_at else None,
        }

    def log_payment_result(self):
        """Log payment result without any sensitive data"""
        logger.info(
            f"Payment processed: transaction_id={self.transaction_id}, "
            f"status={self.payment_status}, amount={self.amount} {self.currency}"
        )

    def validate(self) -> tuple:
        if not self.validate_expiry():
            return False, "Card is expired"
        return True, "Valid"
        if not self.validate_expiry():
            return False, "Card expired"
        
        if self.amount <= 0:
            return False, "Invalid amount"
        
        # VULNERABILITY: No validation of SSN format
        # VULNERABILITY: No validation of billing address
        # VULNERABILITY: No fraud detection
        
        return True, "Valid"
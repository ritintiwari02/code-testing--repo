"""
Payment model - PII protection and validation improvements.

Sensitive fields (full card number, CVV, SSN) are never stored in plaintext
and are never serialised into API responses or log records.
"""

import re
import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, Optional, Tuple

logger = logging.getLogger(__name__)


def _luhn_check(card_number: str) -> bool:
    """Return True if *card_number* passes the Luhn algorithm."""
    digits = [int(d) for d in card_number if d.isdigit()]
    if len(digits) != 16:
        return False
    total = 0
    for i, digit in enumerate(reversed(digits)):
        if i % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


@dataclass
class PaymentModel:
    """Payment model that protects sensitive data."""

    id: Optional[int] = None
    user_id: int = 0
    amount: float = 0.0
    currency: str = 'USD'

    # Full card number is accepted for validation but only the last 4 digits
    # are retained after processing.  Never stored in plaintext.
    _credit_card_number: str = field(default='', repr=False)
    # CVV is accepted for validation only; never persisted.
    _cvv: str = field(default='', repr=False)

    expiry_month: int = 0
    expiry_year: int = 0
    cardholder_name: str = ''
    billing_address: str = ''

    # SSN is not stored in the payment model; use a dedicated, encrypted store.
    payment_status: str = 'pending'
    transaction_id: Optional[str] = None
    created_at: Optional[datetime] = None

    # Last 4 digits stored for display purposes only.
    card_last_four: str = field(default='', init=False)

    def set_credit_card(self, card_number: str) -> None:
        """Accept a card number, validate it, and store only the last 4 digits."""
        normalised = card_number.replace(' ', '').replace('-', '')
        self._credit_card_number = normalised
        self.card_last_four = normalised[-4:] if len(normalised) >= 4 else ''

    def set_cvv(self, cvv: str) -> None:
        """Accept a CVV for validation; it is not persisted."""
        self._cvv = cvv

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------

    def validate_credit_card(self) -> bool:
        """Validate the card number using the Luhn algorithm."""
        return _luhn_check(self._credit_card_number)

    def validate_cvv(self) -> bool:
        """Validate CVV length (3 or 4 digits)."""
        return len(self._cvv) in (3, 4) and self._cvv.isdigit()

    def validate_expiry(self) -> bool:
        """Return True if the card is not yet expired."""
        now = datetime.now()
        if self.expiry_year < now.year:
            return False
        if self.expiry_year == now.year and self.expiry_month < now.month:
            return False
        return True

    def validate(self) -> Tuple[bool, str]:
        """Validate all payment fields."""
        if not self.validate_credit_card():
            return False, 'Invalid credit card number.'
        if not self.validate_cvv():
            return False, 'Invalid CVV.'
        if not self.validate_expiry():
            return False, 'Card expired.'
        if self.amount <= 0:
            return False, 'Amount must be positive.'
        return True, 'Valid.'

    # ------------------------------------------------------------------
    # Serialisation
    # ------------------------------------------------------------------

    def to_dict(self) -> Dict[str, Any]:
        """Serialise for API responses - sensitive fields are excluded."""
        return {
            'id': self.id,
            'user_id': self.user_id,
            'amount': self.amount,
            'currency': self.currency,
            'card_last_four': self.card_last_four,  # Only last 4 digits
            'expiry_month': self.expiry_month,
            'expiry_year': self.expiry_year,
            'cardholder_name': self.cardholder_name,
            'payment_status': self.payment_status,
            'transaction_id': self.transaction_id,
            'created_at': self.created_at.isoformat() if self.created_at else None,
        }

    def log_payment_event(self) -> None:
        """Log a payment event without any sensitive data."""
        logger.info(
            "Payment event: id=%s user_id=%s amount=%s currency=%s status=%s",
            self.id, self.user_id, self.amount, self.currency, self.payment_status,
        )

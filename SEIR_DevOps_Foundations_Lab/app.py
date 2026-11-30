"""Synthetic training application. No external systems or real customer data."""
from decimal import Decimal


def calculate_balance(deposit, withdrawal):
    """Return a new monetary balance using decimal arithmetic."""
    deposit = Decimal(str(deposit))
    withdrawal = Decimal(str(withdrawal))
    if deposit < 0 or withdrawal < 0:
        raise ValueError("amounts must be nonnegative")
    return deposit - withdrawal

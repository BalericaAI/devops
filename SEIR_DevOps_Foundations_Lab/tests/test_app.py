import pytest
from decimal import Decimal
from app import calculate_balance


def test_deposit():
    assert calculate_balance(100, 0) == Decimal('100')


def test_withdrawal():
    assert calculate_balance(100, 40) == Decimal('60')


def test_overdraft_is_calculated():
    assert calculate_balance(100, 150) == Decimal('-50')


def test_money_uses_exact_decimal():
    assert calculate_balance('0.30', '0.10') == Decimal('0.20')


def test_negative_amount_rejected():
    with pytest.raises(ValueError):
        calculate_balance(10, -1)

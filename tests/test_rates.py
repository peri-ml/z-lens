"""Unit tests for zlens.rates (offline-first USD & KZT estimates)."""

from decimal import Decimal
import pytest

from zlens.rates import estimate_fiat_from_zatoshis


def test_estimate_fiat_standard_amount():
    est = estimate_fiat_from_zatoshis(
        150_000_000,
        zec_usd_rate=Decimal("40.00"),
        usd_kzt_rate=Decimal("500.00"),
    )
    assert est.zec == Decimal("1.50000000")
    assert est.usd_amount == Decimal("60.00")
    assert est.kzt_amount == Decimal("30000.00")
    assert est.is_offline_estimate is True


def test_estimate_fiat_zero_and_invalid_inputs():
    zero_est = estimate_fiat_from_zatoshis(0)
    assert zero_est.usd_amount == Decimal("0.00")
    assert zero_est.kzt_amount == Decimal("0.00")

    with pytest.raises(ValueError):
        estimate_fiat_from_zatoshis(-1)

    with pytest.raises(ValueError):
        estimate_fiat_from_zatoshis(100_000_000, zec_usd_rate=Decimal("0"))

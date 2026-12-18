"""Unit tests for zlens.rates (offline-first USD & KZT estimates)."""

from decimal import Decimal
import pytest

from zlens.rates import estimate_fiat_from_zatoshis, parse_positive_rate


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


def test_shared_rate_parser_rejects_exponents_and_out_of_range_values():
    assert parse_positive_rate("876.40", "ZEC/USD") == Decimal("876.40")

    for bad in (
        "1e999999999",
        "0",
        "0.0000000000001",
        "1000000000001",
        "1" * 65,
    ):
        with pytest.raises(ValueError):
            parse_positive_rate(bad, "ZEC/USD")

    with pytest.raises(ValueError, match="finite decimal"):
        estimate_fiat_from_zatoshis(
            100_000_000, zec_usd_rate=Decimal("Infinity")
        )

    with pytest.raises(ValueError, match="between"):
        estimate_fiat_from_zatoshis(
            100_000_000, zec_usd_rate=Decimal("1e999999999")
        )


def test_convert_rejects_overflow_underscores_and_non_ascii_digits():
    from zlens.rates import convert_fiat_or_zec_to_zec

    for bad in ("1E999999999", "1_000", "١٢٣", "-5", "abc"):
        res = convert_fiat_or_zec_to_zec(bad, "USD")
        assert res.is_valid is False


def test_zec_amount_rejects_zero_and_more_than_eight_decimals():
    from zlens.rates import convert_fiat_or_zec_to_zec

    zero = convert_fiat_or_zec_to_zec("0", "ZEC")
    assert zero.is_valid is False
    assert "application policy" in (zero.error or "")
    assert "ZIP 321" in (zero.error or "")

    excess = convert_fiat_or_zec_to_zec("0.123456789", "ZEC")
    assert excess.is_valid is False
    assert "8 decimal" in (excess.error or "")

    valid = convert_fiat_or_zec_to_zec("0.12345678", "ZEC")
    assert valid.is_valid is True
    assert valid.zatoshis == 12_345_678

"""Unit tests for zlens.rates (offline-first USD & KZT estimates)."""

from decimal import Decimal
from pathlib import Path

import pytest

from zlens.rates import (
    DEFAULT_RATE_QUOTE_DATE,
    DEFAULT_RATE_SOURCE_NOTE,
    MAX_ZATOSHIS,
    DEFAULT_USD_KZT_RATE,
    DEFAULT_ZEC_USD_RATE,
    estimate_fiat_from_zatoshis,
    parse_positive_rate,
)


def test_default_rates_are_labeled_static_demo_snapshot():
    assert DEFAULT_ZEC_USD_RATE == Decimal("656.34")
    assert DEFAULT_USD_KZT_RATE == Decimal("464.07")
    assert DEFAULT_RATE_QUOTE_DATE == "2026-12-18"
    assert "static offline placeholder" in DEFAULT_RATE_SOURCE_NOTE.lower()
    assert "no external source is configured or verified" in DEFAULT_RATE_SOURCE_NOTE.lower()
    assert "zero network/api calls" in DEFAULT_RATE_SOURCE_NOTE.lower()


def test_estimate_fiat_standard_amount():
    est = estimate_fiat_from_zatoshis(
        150_000_000,
        zec_usd_rate=Decimal("40.00"),
        usd_kzt_rate=Decimal("2.50"),
    )
    assert est.zec == Decimal("1.50000000")
    assert est.usd_amount == Decimal("60.00")
    assert est.kzt_amount == Decimal("150.00")
    assert est.is_offline_estimate is True


def test_estimate_fiat_zero_and_invalid_inputs():
    zero_est = estimate_fiat_from_zatoshis(0)
    assert zero_est.usd_amount == Decimal("0.00")
    assert zero_est.kzt_amount == Decimal("0.00")

    with pytest.raises(ValueError):
        estimate_fiat_from_zatoshis(-1)

    with pytest.raises(ValueError):
        estimate_fiat_from_zatoshis(100_000_000, zec_usd_rate=Decimal("0"))


def test_estimate_near_rate_caps_does_not_overflow_decimal_context():
    estimate = estimate_fiat_from_zatoshis(
        MAX_ZATOSHIS,
        zec_usd_rate=Decimal("1e12"),
        usd_kzt_rate=Decimal("1e12"),
    )

    assert estimate.usd_amount == Decimal("21000000000000000000.00")
    assert estimate.kzt_amount == Decimal("21000000000000000000000000000000.00")


def test_shared_rate_parser_rejects_exponents_and_out_of_range_values():
    assert parse_positive_rate("875.40", "ZEC/USD") == Decimal("875.40")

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


def test_large_converted_amount_is_rejected_before_quantizing():
    from zlens.rates import convert_fiat_or_zec_to_zec

    result = convert_fiat_or_zec_to_zec("9" * 64, "USD")

    assert result.is_valid is False
    assert "maximum 21,000,000 ZEC supply" in (result.error or "")


def test_readme_rate_defaults_and_kzt_disclaimer_match_code():
    readme = (Path(__file__).parents[1] / "README.md").read_text(encoding="utf-8")

    assert f"{DEFAULT_ZEC_USD_RATE} USD per ZEC" in readme
    assert f"{DEFAULT_USD_KZT_RATE} KZT per USD" in readme
    assert DEFAULT_RATE_QUOTE_DATE in readme
    assert "static offline demo placeholders" in readme
    assert "not KZT settlement" in readme
    assert "876.40" not in readme
    assert "500.00" not in readme
    assert "2026-12-10" not in readme

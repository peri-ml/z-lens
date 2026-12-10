"""Offline-first fiat conversion helpers (USD & KZT) for Zcash amounts."""

from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, ROUND_DOWN, ROUND_HALF_UP
from typing import Literal, Optional

_STRICT_DEC_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)?$")
_MAX_DEC_LEN = 64

DEFAULT_ZEC_USD_RATE = Decimal("876.40")
DEFAULT_USD_KZT_RATE = Decimal("500.00")
DEFAULT_RATE_QUOTE_DATE = "2026-12-10"
DEFAULT_RATE_SOURCE_NOTE = "Offline reference quote; update before using for a payment."
ZATOSHIS_PER_ZEC = Decimal("100_000_000")
MAX_ZEC_SUPPLY = Decimal("21000000")


@dataclass(frozen=True)
class FiatEstimate:
    zec: Decimal
    zatoshis: int
    zec_usd_rate: Decimal
    usd_kzt_rate: Decimal
    usd_amount: Decimal
    kzt_amount: Decimal
    is_offline_estimate: bool = True


@dataclass(frozen=True)
class ZecConversionResult:
    is_valid: bool
    source_currency: Literal["ZEC", "USD", "KZT"]
    zec_amount: Optional[Decimal]
    zec_param_str: Optional[str]
    zatoshis: Optional[int]
    usd_amount: Optional[Decimal]
    kzt_amount: Optional[Decimal]
    error: Optional[str] = None


def _validate_rates(zec_usd_rate: Decimal, usd_kzt_rate: Decimal) -> None:
    if zec_usd_rate <= 0 or usd_kzt_rate <= 0:
        raise ValueError("Exchange rates must be positive.")


def estimate_fiat_from_zatoshis(
    zatoshis: int,
    zec_usd_rate: Decimal = DEFAULT_ZEC_USD_RATE,
    usd_kzt_rate: Decimal = DEFAULT_USD_KZT_RATE,
) -> FiatEstimate:
    """Convert zatoshis into estimated USD and KZT amounts without intermediate rounding drift."""
    if isinstance(zatoshis, bool) or not isinstance(zatoshis, int) or zatoshis < 0:
        raise ValueError("zatoshis must be a non-negative integer.")
    _validate_rates(zec_usd_rate, usd_kzt_rate)

    exact_zec = Decimal(zatoshis) / ZATOSHIS_PER_ZEC
    exact_usd = exact_zec * zec_usd_rate
    exact_kzt = exact_usd * usd_kzt_rate

    zec = exact_zec.quantize(Decimal("0.00000001"), rounding=ROUND_HALF_UP)
    usd = exact_usd.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    kzt = exact_kzt.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)

    return FiatEstimate(
        zec=zec,
        zatoshis=zatoshis,
        zec_usd_rate=zec_usd_rate,
        usd_kzt_rate=usd_kzt_rate,
        usd_amount=usd,
        kzt_amount=kzt,
        is_offline_estimate=True,
    )


def format_canonical_zec(amount: Decimal) -> str:
    """Format a positive or zero ZEC Decimal without scientific notation or trailing zeros."""
    normalized = amount.normalize()
    text = format(normalized, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return text or "0"


def convert_fiat_or_zec_to_zec(
    raw_amount: str,
    currency: Literal["ZEC", "USD", "KZT"],
    zec_usd_rate: Decimal = DEFAULT_ZEC_USD_RATE,
    usd_kzt_rate: Decimal = DEFAULT_USD_KZT_RATE,
) -> ZecConversionResult:
    """Convert a ZEC, USD, or KZT amount into a ZIP 321-compatible ZEC amount and zatoshis."""
    try:
        _validate_rates(zec_usd_rate, usd_kzt_rate)
    except ValueError as exc:
        return ZecConversionResult(
            is_valid=False,
            source_currency=currency,
            zec_amount=None,
            zec_param_str=None,
            zatoshis=None,
            usd_amount=None,
            kzt_amount=None,
            error=str(exc),
        )

    if not isinstance(raw_amount, str):
        return ZecConversionResult(
            is_valid=False,
            source_currency=currency,
            zec_amount=None,
            zec_param_str=None,
            zatoshis=None,
            usd_amount=None,
            kzt_amount=None,
            error="Amount must be a non-empty number.",
        )
    cleaned = raw_amount.strip()
    if not cleaned or len(cleaned) > _MAX_DEC_LEN or not _STRICT_DEC_RE.fullmatch(cleaned):
        return ZecConversionResult(
            is_valid=False,
            source_currency=currency,
            zec_amount=None,
            zec_param_str=None,
            zatoshis=None,
            usd_amount=None,
            kzt_amount=None,
            error="Invalid numeric amount.",
        )

    try:
        val = Decimal(cleaned)
    except InvalidOperation:
        return ZecConversionResult(
            is_valid=False,
            source_currency=currency,
            zec_amount=None,
            zec_param_str=None,
            zatoshis=None,
            usd_amount=None,
            kzt_amount=None,
            error="Invalid numeric amount.",
        )

    if not val.is_finite() or val < 0:
        return ZecConversionResult(
            is_valid=False,
            source_currency=currency,
            zec_amount=None,
            zec_param_str=None,
            zatoshis=None,
            usd_amount=None,
            kzt_amount=None,
            error="Amount must be a non-negative finite number.",
        )

    if currency == "ZEC":
        if val <= 0:
            return ZecConversionResult(
                is_valid=False,
                source_currency=currency,
                zec_amount=None,
                zec_param_str=None,
                zatoshis=None,
                usd_amount=None,
                kzt_amount=None,
                error="ZEC amount must be greater than zero.",
            )
        whole, dot, fraction = cleaned.partition(".")
        if dot and len(fraction) > 8:
            return ZecConversionResult(
                is_valid=False,
                source_currency=currency,
                zec_amount=None,
                zec_param_str=None,
                zatoshis=None,
                usd_amount=None,
                kzt_amount=None,
                error="ZEC amounts support at most 8 decimal places (1 zatoshi).",
            )
        exact_zec = val
    elif currency == "USD":
        exact_zec = val / zec_usd_rate
    elif currency == "KZT":
        exact_zec = val / (zec_usd_rate * usd_kzt_rate)
    else:
        return ZecConversionResult(
            is_valid=False,
            source_currency=currency,
            zec_amount=None,
            zec_param_str=None,
            zatoshis=None,
            usd_amount=None,
            kzt_amount=None,
            error=f"Unsupported currency {currency!r}.",
        )

    # Floor to whole zatoshis so fiat conversions never over-request ZEC above exact value
    zatoshis = int((exact_zec * ZATOSHIS_PER_ZEC).to_integral_value(rounding=ROUND_DOWN))
    zec_quantized = (Decimal(zatoshis) / ZATOSHIS_PER_ZEC).quantize(
        Decimal("0.00000001"), rounding=ROUND_DOWN
    )

    if zec_quantized > MAX_ZEC_SUPPLY:
        return ZecConversionResult(
            is_valid=False,
            source_currency=currency,
            zec_amount=None,
            zec_param_str=None,
            zatoshis=None,
            usd_amount=None,
            kzt_amount=None,
            error="Converted ZEC exceeds the maximum 21,000,000 ZEC supply.",
        )

    est = estimate_fiat_from_zatoshis(
        zatoshis, zec_usd_rate=zec_usd_rate, usd_kzt_rate=usd_kzt_rate
    )
    return ZecConversionResult(
        is_valid=True,
        source_currency=currency,
        zec_amount=zec_quantized,
        zec_param_str=format_canonical_zec(zec_quantized),
        zatoshis=zatoshis,
        usd_amount=est.usd_amount,
        kzt_amount=est.kzt_amount,
        error=None,
    )
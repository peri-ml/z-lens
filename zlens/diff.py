"""Offline semantic comparison of an invoice specification and a ZIP 321 URI."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from zlens.addresses import (
    AddressValidationResult,
    Network,
    detect_secret_or_mnemonic,
    validate_zcash_address,
)
from zlens.privacy import analyze_zip321_privacy
from zlens.rates import MAX_ZATOSHIS
from zlens.zip321 import parse_zip321_amount, parse_zip321_uri


class DiffInputError(ValueError):
    """Raised when an expected invoice or actual URI is invalid."""


@dataclass(frozen=True)
class ExpectedRecipient:
    address: str
    amount_zatoshis: int | None
    memo: str | None
    address_validation: AddressValidationResult


def _read_expected_json(source: str) -> Any:
    candidate_text = source.lstrip()
    if candidate_text.startswith(("{", "[")):
        json_text = source
    else:
        try:
            path = Path(source)
            if path.is_file():
                json_text = path.read_text(encoding="utf-8")
            elif path.suffix.lower() == ".json":
                raise DiffInputError(f"Expected JSON file does not exist: {source}")
            else:
                json_text = source
        except DiffInputError:
            raise
        except OSError as exc:
            raise DiffInputError(f"Could not read expected JSON file: {exc}") from None
        except ValueError as exc:
            raise DiffInputError(f"Invalid expected JSON input: {exc}") from None

    try:
        return json.loads(json_text)
    except json.JSONDecodeError as exc:
        raise DiffInputError(f"Expected input is not valid JSON: {exc.msg}") from None


def _parse_expected_recipients(source: str) -> list[ExpectedRecipient]:
    payload = _read_expected_json(source)
    if not isinstance(payload, dict) or set(payload) != {"recipients"}:
        raise DiffInputError("Expected JSON must contain only a 'recipients' array.")

    raw_recipients = payload["recipients"]
    if not isinstance(raw_recipients, list) or not raw_recipients:
        raise DiffInputError("Expected JSON 'recipients' must be a non-empty array.")

    recipients: list[ExpectedRecipient] = []
    networks: set[Network] = set()
    total_zatoshis = 0
    for index, raw in enumerate(raw_recipients, start=1):
        if not isinstance(raw, dict):
            raise DiffInputError(f"Expected recipient {index} must be a JSON object.")
        if set(raw) - {"address", "amount", "memo"}:
            raise DiffInputError(
                f"Expected recipient {index} may contain only address, amount, and memo."
            )

        address = raw.get("address")
        if not isinstance(address, str) or not address:
            raise DiffInputError(f"Expected recipient {index} needs a non-empty address.")
        secret_error = detect_secret_or_mnemonic(address)
        if secret_error:
            raise DiffInputError(secret_error)

        address_validation = validate_zcash_address(address)
        if not address_validation.is_valid:
            raise DiffInputError(
                f"Expected recipient {index} address is invalid: "
                f"{'; '.join(address_validation.errors)}"
            )
        networks.add(address_validation.network)

        amount_zatoshis: int | None = None
        if "amount" in raw:
            amount = raw["amount"]
            if not isinstance(amount, str):
                raise DiffInputError(
                    f"Expected recipient {index} amount must be a decimal string in ZEC."
                )
            _, amount_zatoshis, amount_error = parse_zip321_amount(amount)
            if amount_error or amount_zatoshis is None:
                raise DiffInputError(
                    f"Expected recipient {index} amount is invalid: "
                    f"{amount_error or 'invalid amount'}"
                )
            total_zatoshis += amount_zatoshis

        memo: str | None = None
        if "memo" in raw:
            memo = raw["memo"]
            if not isinstance(memo, str):
                raise DiffInputError(f"Expected recipient {index} memo must be a string.")
            secret_error = detect_secret_or_mnemonic(memo)
            if secret_error:
                raise DiffInputError(secret_error)
            if address_validation.is_transparent_only:
                raise DiffInputError(
                    f"Expected recipient {index} cannot attach a memo to a transparent address."
                )

        recipients.append(
            ExpectedRecipient(
                address=address,
                amount_zatoshis=amount_zatoshis,
                memo=memo,
                address_validation=address_validation,
            )
        )

    if len(networks) != 1:
        raise DiffInputError("Expected recipients must all use the same Zcash network.")
    if total_zatoshis > MAX_ZATOSHIS:
        raise DiffInputError("Expected recipient amounts exceed the maximum ZEC supply.")
    return recipients


def compare_invoice_to_uri(expected_source: str, actual_uri: str) -> dict[str, Any]:
    """Compare invoice recipients in order and return a deterministic report."""
    expected = _parse_expected_recipients(expected_source)
    secret_error = detect_secret_or_mnemonic(actual_uri)
    if secret_error:
        raise DiffInputError(secret_error)

    parsed = parse_zip321_uri(actual_uri)
    if not parsed.is_valid:
        raise DiffInputError(
            f"Actual ZIP 321 URI is invalid: {'; '.join(parsed.errors)}"
        )
    privacy = analyze_zip321_privacy(parsed)
    actual = parsed.recipients

    mismatches: list[dict[str, Any]] = []
    expected_addresses = [recipient.address for recipient in expected]
    actual_addresses = [recipient.address for recipient in actual]
    addresses_are_swapped = (
        len(expected_addresses) == len(actual_addresses)
        and expected_addresses != actual_addresses
        and Counter(expected_addresses) == Counter(actual_addresses)
    )
    if addresses_are_swapped:
        mismatches.append(
            {
                "type": "swapped_recipient_addresses",
                "expected": expected_addresses,
                "actual": actual_addresses,
            }
        )

    for index in range(max(len(expected), len(actual))):
        ordinal = index + 1
        if index >= len(expected):
            mismatches.append(
                {
                    "type": "extra_recipient",
                    "recipient": ordinal,
                    "actual_address": actual[index].address,
                }
            )
            continue
        if index >= len(actual):
            mismatches.append(
                {
                    "type": "missing_recipient",
                    "recipient": ordinal,
                    "expected_address": expected[index].address,
                }
            )
            continue

        expected_recipient = expected[index]
        actual_recipient = actual[index]
        actual_validation = actual_recipient.address_validation
        if (
            not addresses_are_swapped
            and expected_recipient.address != actual_recipient.address
        ):
            mismatches.append(
                {
                    "type": "recipient_address_mismatch",
                    "recipient": ordinal,
                    "expected": expected_recipient.address,
                    "actual": actual_recipient.address,
                }
            )

        if (
            expected_recipient.address_validation.is_shielded_capable
            and actual_validation.is_transparent_only
        ):
            mismatches.append(
                {
                    "type": "pool_downgrade",
                    "recipient": ordinal,
                    "expected_kind": expected_recipient.address_validation.kind.value,
                    "actual_kind": actual_validation.kind.value,
                    "detail": "A shielded-capable recipient was replaced with a transparent-only address.",
                }
            )

        if expected_recipient.amount_zatoshis != actual_recipient.amount_zatoshis:
            mismatches.append(
                {
                    "type": "amount_mismatch",
                    "recipient": ordinal,
                    "expected_zatoshis": expected_recipient.amount_zatoshis,
                    "actual_zatoshis": actual_recipient.amount_zatoshis,
                }
            )

        actual_memo = (
            actual_recipient.memo_validation.decoded_text
            if actual_recipient.memo_validation is not None
            else None
        )
        if expected_recipient.memo is not None and actual_memo is None:
            mismatches.append({"type": "memo_dropped", "recipient": ordinal})
        elif expected_recipient.memo != actual_memo:
            mismatches.append(
                {
                    "type": "memo_mismatch",
                    "recipient": ordinal,
                    "expected": expected_recipient.memo,
                    "actual": actual_memo,
                }
            )

    return {
        "is_valid": True,
        "is_match": not mismatches,
        "mismatches": mismatches,
        "actual_privacy": {
            "rating": privacy.rating.value,
            "findings": [
                {
                    "severity": finding.severity.value,
                    "title": finding.title,
                }
                for finding in privacy.findings
            ],
        },
    }


def format_diff_text(report: dict[str, Any]) -> str:
    """Render a concise deterministic human-readable diff report."""
    if not report["is_valid"]:
        return "INVALID INPUT\n" + "\n".join(f"- {error}" for error in report["errors"])

    lines = ["MATCH" if report["is_match"] else "MISMATCH"]
    if report["is_match"]:
        lines.append("Expected invoice and ZIP 321 URI match semantically.")
    else:
        for mismatch in report["mismatches"]:
            recipient = mismatch.get("recipient")
            prefix = f"Recipient {recipient}: " if recipient is not None else ""
            mismatch_type = mismatch["type"].replace("_", " ")
            details = [
                f"{key}={value}"
                for key, value in mismatch.items()
                if key not in {"type", "recipient"}
            ]
            lines.append(
                f"- {prefix}{mismatch_type}"
                + (f" ({'; '.join(details)})" if details else "")
            )

    lines.append(f"Actual URI privacy rating: {report['actual_privacy']['rating']}")
    return "\n".join(lines)


def invalid_diff_report(error: str) -> dict[str, Any]:
    """Build the common invalid-input report shape."""
    return {
        "is_valid": False,
        "is_match": False,
        "errors": [error],
        "mismatches": [],
    }

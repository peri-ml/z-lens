"""ZIP 321 Zcash Payment Request URI parser, validator, and canonical builder.

Supports:
- Single-recipient and multi-recipient payment request URIs.
- Both path-address and query-address forms.
- ZIP 321 amount grammar and exact zatoshi conversion.
- Unpadded Base64URL memos with a 512-byte limit.
- Labels, messages, and unknown optional parameters using qchar syntax.
- Required-parameter rejection and explicit custom-asset limitations.
- Address validation through zlens.addresses.

Custom asset payments are not supported by this MVP. The parser checks
their basic encoding and version-0 length, but does not validate AssetId
internals or Unified Address Orchard receivers.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote

from zlens.addresses import (
    AddressKind,
    AddressValidationResult,
    Network,
    ValidationDepth,
    validate_zcash_address,
)
from zlens.memo import (
    MemoDecodeResult,
    decode_zip321_memo,
    encode_zip321_memo,
)
from zlens.rates import format_canonical_zec

ZATOSHIS_PER_ZEC = 100_000_000
MAX_ZEC_SUPPLY = Decimal("21000000")
MAX_ZATOSHIS = 21_000_000 * ZATOSHIS_PER_ZEC

_AMOUNT_RE = re.compile(r"^[0-9]+(?:\.[0-9]{1,8})?$")
_PARAM_INDEX_RE = re.compile(r"[1-9][0-9]{0,3}")
_PARAM_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+-]*")
_PARAM_KEY_RE = re.compile(
    r"(?P<name>[A-Za-z][A-Za-z0-9+-]*)(?:\.(?P<index>[1-9][0-9]{0,3}))?"
)
_BASE64URL_RE = re.compile(r"[A-Za-z0-9_-]*")
_BAD_PERCENT_ESCAPE_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")

# RFC 3986 unreserved characters plus ZIP 321 allowed-delims, ":" and "@"
_QCHAR_RAW = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
    "0123456789"
    "-._~"
    "!$'()*+,;:@"
)

_ALLOWED_KNOWN_PARAMS = {
    "address",
    "amount",
    "memo",
    "label",
    "message",
}


@dataclass(frozen=True)
class Zip321Recipient:
    index: int
    address: str
    address_validation: AddressValidationResult
    amount_zec: Optional[Decimal]
    amount_zatoshis: Optional[int]
    memo_raw_b64: Optional[str]
    memo_validation: Optional[MemoDecodeResult]
    label: Optional[str]
    message: Optional[str]


@dataclass(frozen=True)
class Zip321ParseResult:
    is_valid: bool
    raw_uri: str
    network: Network
    recipients: List[Zip321Recipient]
    total_zec: Decimal
    total_zatoshis: int
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


@dataclass(frozen=True)
class RecipientBuildSpec:
    address: str
    amount_zec: Optional[str] = None
    memo_text: Optional[str] = None
    label: Optional[str] = None
    message: Optional[str] = None


def _result(
    uri: str,
    errors: List[str],
    warnings: Optional[List[str]] = None,
    recipients: Optional[List[Zip321Recipient]] = None,
    network: Network = Network.UNKNOWN,
    total_zec: Decimal = Decimal("0"),
    total_zatoshis: int = 0,
) -> Zip321ParseResult:
    return Zip321ParseResult(
        is_valid=not errors,
        raw_uri=uri,
        network=network,
        recipients=recipients or [],
        total_zec=total_zec,
        total_zatoshis=total_zatoshis,
        errors=errors,
        warnings=warnings or [],
    )


def parse_zip321_amount(
    amount_str: str,
) -> Tuple[Optional[Decimal], Optional[int], Optional[str]]:
    """Parse exactly; rejecting zero is Z-Lens policy, not a ZIP 321 requirement."""
    if not isinstance(amount_str, str) or not _AMOUNT_RE.fullmatch(amount_str):
        return None, None, (
            f"Invalid ZIP 321 amount {amount_str!r}. Expected "
            "1*DIGIT optionally followed by a decimal point and 1–8 digits."
        )

    whole, dot, fraction = amount_str.partition(".")
    significant_whole = whole.lstrip("0") or "0"
    normalised = significant_whole + (dot + fraction if dot else "")

    if len(significant_whole) > 8:
        return None, None, "Amount exceeds the maximum 21,000,000 ZEC supply."

    try:
        amount = Decimal(normalised)
    except InvalidOperation:
        return None, None, "Invalid decimal amount."

    if amount > MAX_ZEC_SUPPLY:
        return None, None, "Amount exceeds the maximum 21,000,000 ZEC supply."
    if amount <= 0:
        return (
            None,
            None,
            "Z-Lens application policy rejects amount=0; ZIP 321's amount "
            "grammar does not prohibit zero.",
        )

    zatoshis = int(amount * ZATOSHIS_PER_ZEC)
    return amount, zatoshis, None


def _split_param_key(
    raw_key: str,
) -> Tuple[Optional[str], Optional[int], Optional[str]]:
    """Return (parameter name, index, error) after validating ZIP 321 key syntax."""
    if "%" in raw_key:
        return None, None, "Percent-encoding is forbidden in parameter names."

    match = _PARAM_KEY_RE.fullmatch(raw_key)
    if not match:
        return None, None, f"Invalid ZIP 321 parameter name or index: {raw_key!r}."

    name = match.group("name")
    index_text = match.group("index")
    index = int(index_text) if index_text is not None else 0
    return name, index, None


def _decode_qchar_text(
    raw_value: str,
    parameter_name: str,
) -> Tuple[Optional[str], Optional[str]]:
    """Validate and decode a ZIP 321 qchar value as UTF-8."""
    if _BAD_PERCENT_ESCAPE_RE.search(raw_value):
        return None, f"{parameter_name} contains a malformed percent escape."

    encoded_bytes = bytearray()
    i = 0

    while i < len(raw_value):
        char = raw_value[i]

        if char == "%":
            try:
                encoded_bytes.append(int(raw_value[i + 1 : i + 3], 16))
            except ValueError:
                return None, f"{parameter_name} contains an invalid percent escape."
            i += 3
            continue

        if ord(char) > 127 or char not in _QCHAR_RAW:
            return None, (
                f"{parameter_name} contains a raw character not permitted "
                "by the ZIP 321 qchar grammar. Percent-encode it."
            )

        encoded_bytes.append(ord(char))
        i += 1

    try:
        return encoded_bytes.decode("utf-8"), None
    except UnicodeDecodeError:
        return None, f"{parameter_name} contains invalid UTF-8."


def _validate_req_asset(value: str) -> Optional[str]:
    """Validate basic req-asset encoding, without claiming asset support."""
    if not isinstance(value, str) or not _BASE64URL_RE.fullmatch(value):
        return "req-asset must use unpadded Base64URL characters only."

    if not value:
        return "req-asset must not be empty."

    if len(value) % 4 == 1:
        return "req-asset has an invalid Base64URL length."

    padded = value + "=" * ((4 - len(value) % 4) % 4)

    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, binascii.Error):
        return "req-asset is not valid Base64URL."

    canonical = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    if canonical != value:
        return "req-asset is not canonical unpadded Base64URL."

    if not raw:
        return "req-asset does not contain an asset encoding."

    version = raw[0]

    if version == 0 and len(raw) != 75:
        return (
            "Version-0 req-asset must decode to exactly 75 bytes "
            "(1 version byte, 8 amount bytes, and 66 AssetId bytes)."
        )

    return None


def parse_zip321_uri(uri: str) -> Zip321ParseResult:
    """Parse and validate a ZIP 321 payment request URI."""
    errors: List[str] = []
    warnings: List[str] = []

    if not isinstance(uri, str) or not uri:
        return _result(str(uri), ["Payment request URI must be a non-empty string."])

    if any(char.isspace() for char in uri):
        return _result(uri, ["URI must not contain unencoded whitespace."])

    if "#" in uri:
        return _result(uri, ["ZIP 321 URIs must not contain a fragment identifier."])

    if ":" not in uri:
        return _result(uri, ["Missing zcash: URI scheme."])

    scheme, rest = uri.split(":", 1)
    if scheme.lower() != "zcash":
        return _result(uri, [f"Invalid URI scheme {scheme!r}; expected zcash:."])

    if rest.startswith("//"):
        return _result(uri, ["Hierarchical zcash:// URI syntax is not permitted."])

    if "?" in rest:
        path_address, query_string = rest.split("?", 1)
        if not query_string:
            return _result(uri, ["Empty query string after '?' is not permitted."])
    else:
        path_address, query_string = rest, ""

    if "?" in query_string:
        return _result(uri, ["A second '?' is not permitted in the query component."])

    if path_address and not re.fullmatch(r"[A-Za-z0-9]+", path_address):
        return _result(uri, ["Path address contains characters outside ZIP 321 zcashaddress syntax."])

    per_index: Dict[int, Dict[str, str]] = {}
    seen: set[Tuple[str, int]] = set()
    has_path_address = bool(path_address)

    if path_address:
        per_index.setdefault(0, {})["address"] = path_address
        seen.add(("address", 0))

    if query_string:
        for pair in query_string.split("&"):
            if not pair:
                errors.append("Empty query parameter segment is not permitted.")
                continue

            if "=" in pair:
                raw_key, raw_value = pair.split("=", 1)
                has_equals = True
            else:
                raw_key, raw_value = pair, ""
                has_equals = False

            name, index, key_error = _split_param_key(raw_key)
            if key_error:
                errors.append(key_error)
                continue

            assert name is not None and index is not None
            identity = (name, index)

            if identity in seen:
                if name == "address" and index == 0 and has_path_address:
                    errors.append(
                        "URI must not specify both a path address and address= for recipient 0."
                    )
                else:
                    errors.append(f"Duplicate parameter {raw_key!r}.")
                continue

            seen.add(identity)

            if name in _ALLOWED_KNOWN_PARAMS and not has_equals:
                errors.append(f"Known parameter {raw_key!r} must include '=' and a value.")
                continue

            if name == "req-asset":
                if not has_equals:
                    errors.append("req-asset must include '=' and an encoded value.")
                    continue
                asset_error = _validate_req_asset(raw_value)
                if asset_error:
                    errors.append(asset_error)
                else:
                    errors.append(
                        "Unsupported feature: req-asset custom payments are not supported "
                        "by this MVP. The asset identifier and Orchard receiver are not verified."
                    )
                per_index.setdefault(index, {})[name] = raw_value
                continue

            if name.startswith("req-"):
                errors.append(
                    f"Unknown required parameter {raw_key!r}; ZIP 321 requires rejection."
                )
                continue

            if name not in _ALLOWED_KNOWN_PARAMS:
                if not _PARAM_NAME_RE.fullmatch(name):
                    errors.append(f"Invalid optional parameter name {name!r}.")
                    continue

                if has_equals:
                    _, qchar_error = _decode_qchar_text(raw_value, name)
                    if qchar_error:
                        errors.append(qchar_error)

                warnings.append(
                    f"Unknown optional parameter {raw_key!r} ignored."
                )
                continue

            per_index.setdefault(index, {})[name] = raw_value

    if not per_index:
        errors.append("URI contains no recipient addresses.")
        return _result(uri, errors, warnings)

    recipients: List[Zip321Recipient] = []
    networks_seen: set[Network] = set()
    total_zec = Decimal("0")
    total_zatoshis = 0

    for index in sorted(per_index):
        params = per_index[index]
        suffix = "" if index == 0 else f".{index}"

        if "address" not in params or not params["address"]:
            errors.append(
                f"Recipient{suffix} has parameters but no corresponding address."
            )
            continue

        if "amount" in params and "req-asset" in params:
            errors.append(
                f"Recipient{suffix} must not contain both amount and req-asset."
            )

        address = params["address"]
        address_result = validate_zcash_address(address)

        if not address_result.is_valid:
            errors.append(
                f"Recipient{suffix} address invalid: "
                f"{'; '.join(address_result.errors)}"
            )
        else:
            networks_seen.add(address_result.network)

            if (
                address_result.kind == AddressKind.UNIFIED_REV0
                and address_result.validation_depth
                == ValidationDepth.OUTER_ENVELOPE_ONLY
            ):
                warnings.append(
                    f"Recipient{suffix} Unified Address: outer envelope verified, "
                    "but internal receivers and curve points are not fully validated."
                )

        amount_zec: Optional[Decimal] = None
        amount_zatoshis: Optional[int] = None

        if "amount" in params:
            amount_zec, amount_zatoshis, amount_error = parse_zip321_amount(
                params["amount"]
            )
            if amount_error:
                errors.append(f"Recipient{suffix} amount error: {amount_error}")
            elif amount_zec is not None and amount_zatoshis is not None:
                total_zec += amount_zec
                total_zatoshis += amount_zatoshis

        memo_raw = params.get("memo")
        memo_result: Optional[MemoDecodeResult] = None

        if memo_raw is not None:
            memo_result = decode_zip321_memo(memo_raw)

            if not memo_result.is_valid:
                errors.append(
                    f"Recipient{suffix} memo error: "
                    f"{'; '.join(memo_result.errors)}"
                )

            tx_only = (
                address_result.is_transparent_only
                if address_result.is_transparent_only is not None
                else bool(address_result.is_transparent and not address_result.is_shielded_capable)
            )
            if address_result.is_valid and tx_only:
                errors.append(
                    f"Recipient{suffix} uses a transparent/TEX address, "
                    "which cannot receive a memo."
                )

        label_value: Optional[str] = None
        if "label" in params:
            label_value, label_error = _decode_qchar_text(
                params["label"], f"label{suffix}"
            )
            if label_error:
                errors.append(label_error)

        message_value: Optional[str] = None
        if "message" in params:
            message_value, message_error = _decode_qchar_text(
                params["message"], f"message{suffix}"
            )
            if message_error:
                errors.append(message_error)

        recipients.append(
            Zip321Recipient(
                index=index,
                address=address,
                address_validation=address_result,
                amount_zec=amount_zec,
                amount_zatoshis=amount_zatoshis,
                memo_raw_b64=memo_raw,
                memo_validation=memo_result,
                label=label_value,
                message=message_value,
            )
        )

    if total_zatoshis > MAX_ZATOSHIS:
        errors.append("Combined ZEC amount exceeds 21,000,000 ZEC.")

    if len(networks_seen) > 1:
        errors.append("Payment request mixes Mainnet and Testnet addresses.")
        network = Network.UNKNOWN
    elif networks_seen:
        network = next(iter(networks_seen))
    else:
        network = Network.UNKNOWN

    return _result(
        uri,
        errors,
        warnings,
        recipients,
        network,
        total_zec,
        total_zatoshis,
    )


def _invalid_build_result(
    errors: List[str],
) -> Tuple[None, Zip321ParseResult]:
    return None, _result("", errors)


def build_zip321_uri(
    recipients: List[RecipientBuildSpec],
) -> Tuple[Optional[str], Zip321ParseResult]:
    """Build a canonical ZIP 321 URI and validate the completed result."""
    if not isinstance(recipients, list) or not recipients:
        return _invalid_build_result(
            ["At least one RecipientBuildSpec is required."]
        )

    errors: List[str] = []
    query_parts: List[str] = []
    primary_address = ""
    running_zatoshis = 0

    for index, spec in enumerate(recipients):
        suffix = "" if index == 0 else f".{index}"

        if not isinstance(spec, RecipientBuildSpec):
            errors.append(f"Recipient{suffix} must be a RecipientBuildSpec.")
            continue

        address = spec.address
        address_valid = False
        address_is_transparent_only = False
        if (
            not isinstance(address, str)
            or not address
            or any(char.isspace() for char in address)
            or not re.fullmatch(r"[A-Za-z0-9]+", address)
        ):
            errors.append(f"Recipient{suffix} address has invalid type or syntax.")
        else:
            address_result = validate_zcash_address(address)
            if not address_result.is_valid:
                errors.append(
                    f"Recipient{suffix} address invalid: "
                    f"{'; '.join(address_result.errors)}"
                )
            else:
                address_valid = True
                address_is_transparent_only = (
                    address_result.is_transparent_only
                    if address_result.is_transparent_only is not None
                    else bool(address_result.is_transparent and not address_result.is_shielded_capable)
                )
                if index == 0:
                    primary_address = address
                else:
                    query_parts.append(f"address{suffix}={address}")

        if spec.amount_zec is not None:
            if not isinstance(spec.amount_zec, str):
                errors.append(f"Recipient{suffix} amount_zec must be a string.")
            elif spec.amount_zec != "":
                parsed_amt, parsed_zats, amount_error = parse_zip321_amount(spec.amount_zec)
                if amount_error or parsed_amt is None or parsed_zats is None:
                    errors.append(
                        f"Recipient{suffix} amount error: "
                        f"{amount_error or 'Invalid amount.'}"
                    )
                else:
                    running_zatoshis += parsed_zats
                    if running_zatoshis > MAX_ZATOSHIS:
                        errors.append("Combined ZEC amount exceeds 21,000,000 ZEC.")
                    query_parts.append(
                        f"amount{suffix}={format_canonical_zec(parsed_amt)}"
                    )

        if spec.memo_text is not None:
            if not isinstance(spec.memo_text, str):
                errors.append(f"Recipient{suffix} memo_text must be a string.")
            elif spec.memo_text != "":
                if address_valid and address_is_transparent_only:
                    errors.append(
                        f"Recipient{suffix} transparent/TEX address cannot receive a memo."
                    )
                encoded_memo = encode_zip321_memo(spec.memo_text)
                if not encoded_memo.is_valid or encoded_memo.encoded_base64url is None:
                    errors.append(
                        f"Recipient{suffix} memo error: "
                        f"{'; '.join(encoded_memo.errors)}"
                    )
                else:
                    query_parts.append(
                        f"memo{suffix}={encoded_memo.encoded_base64url}"
                    )

        for field_name in ("label", "message"):
            value = getattr(spec, field_name)

            if value is None or value == "":
                continue

            if not isinstance(value, str):
                errors.append(f"Recipient{suffix} {field_name} must be a string.")
                continue

            try:
                value.encode("utf-8")
            except UnicodeEncodeError:
                errors.append(
                    f"Recipient{suffix} {field_name} contains invalid Unicode."
                )
                continue

            query_parts.append(
                f"{field_name}{suffix}={quote(value, safe='')}"
            )

    if errors:
        return _invalid_build_result(errors)

    uri = f"zcash:{primary_address}"
    if query_parts:
        uri += "?" + "&".join(query_parts)

    validation = parse_zip321_uri(uri)
    if not validation.is_valid:
        return None, validation

    return uri, validation
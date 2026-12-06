"""Zcash address envelope validation (Transparent, Sapling, Unified Rev 0, TEX).

Implements:
- Base58Check verification for Transparent P2PKH/P2SH (t1, t3, tm, t2)
- BIP-173 Bech32 verification for Sapling shielded addresses (zs1, ztestsapling1)
- BIP-350 Bech32m verification for ZIP 316 Rev 0 Unified Addresses (u1, utest1)
  and ZIP 320 TEX addresses (tex1, textest1)
- Explicit detection of ZIP 316 Revision 2 (Draft) prefixes (zu1, tu1, zutest1, tutest1)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional, Tuple
import base58


class AddressKind(str, Enum):
    TRANSPARENT_P2PKH = "transparent_p2pkh"
    TRANSPARENT_P2SH = "transparent_p2sh"
    TEX = "tex_transparent_source_only"
    SAPLING = "sapling_shielded"
    UNIFIED_REV0 = "unified_rev0"
    UNIFIED_REV2_DRAFT = "unified_rev2_draft"
    UNKNOWN = "unknown"


class Network(str, Enum):
    MAINNET = "mainnet"
    TESTNET = "testnet"
    UNKNOWN = "unknown"


class ValidationDepth(str, Enum):
    COMPLETE_SYNTACTIC = "complete_syntactic_envelope"
    OUTER_ENVELOPE_ONLY = "outer_bech32_envelope_only"
    UNSUPPORTED_DRAFT = "unsupported_draft_revision"
    FAILED = "failed"


@dataclass(frozen=True)
class AddressValidationResult:
    address: str
    is_valid: bool
    kind: AddressKind
    network: Network
    checksum_scheme: Optional[str]
    checksum_verified: bool
    validation_depth: ValidationDepth
    is_transparent: bool
    is_shielded_capable: bool
    summary: str
    errors: List[str] = field(default_factory=list)


# --- Base58Check Prefix Table (2-byte version prefixes) ---
_BASE58_PREFIXES: dict[bytes, Tuple[AddressKind, Network, str]] = {
    b"\x1c\xb8": (AddressKind.TRANSPARENT_P2PKH, Network.MAINNET, "Mainnet Transparent P2PKH (t1)"),
    b"\x1c\xbd": (AddressKind.TRANSPARENT_P2SH, Network.MAINNET, "Mainnet Transparent P2SH (t3)"),
    b"\x1d\x25": (AddressKind.TRANSPARENT_P2PKH, Network.TESTNET, "Testnet Transparent P2PKH (tm)"),
    b"\x1c\xba": (AddressKind.TRANSPARENT_P2SH, Network.TESTNET, "Testnet Transparent P2SH (t2)"),
}

# --- Bech32 / Bech32m Reference Math (BIP-173 & BIP-350) ---
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_CONST = 1
_BECH32M_CONST = 0x2BC830A3
_BECH32_GEN = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]


def _bech32_polymod(values: List[int]) -> int:
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= _BECH32_GEN[i] if ((b >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp: str) -> List[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _decode_bech32_envelope(addr: str) -> Tuple[Optional[str], Optional[bytes], Optional[str], Optional[str]]:
    """Decode a Bech32 or Bech32m string without arbitrary 90-char limit (ZIP 316 allows longer UAs).

    Returns: (hrp, payload_bytes, detected_scheme ['Bech32' | 'Bech32m'], error_message)
    """
    if any(ord(x) < 33 or ord(x) > 126 for x in addr):
        return None, None, None, "Address contains invalid non-printable or whitespace ASCII characters."

    if addr.lower() != addr and addr.upper() != addr:
        return None, None, None, "Bech32/Bech32m address mixes uppercase and lowercase characters."

    normalized = addr.lower()
    pos = normalized.rfind("1")
    if pos < 1 or pos + 7 > len(normalized):
        return None, None, None, "Invalid Bech32/Bech32m separator ('1') position or payload too short."

    hrp = normalized[:pos]
    data_part = normalized[pos + 1 :]
    data: List[int] = []
    for ch in data_part:
        idx = _BECH32_CHARSET.find(ch)
        if idx == -1:
            return None, None, None, f"Invalid Bech32 character '{ch}'."
        data.append(idx)

    polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + data)
    if polymod == _BECH32_CONST:
        scheme = "Bech32"
    elif polymod == _BECH32M_CONST:
        scheme = "Bech32m"
    else:
        return hrp, None, None, "Bech32/Bech32m checksum verification failed."

    # Convert 5-bit groups (excluding 6-char checksum) to 8-bit bytes
    values = data[:-6]
    acc = 0
    bits = 0
    out = bytearray()
    for value in values:
        acc = (acc << 5) | value
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)

    if bits >= 5 or ((acc << (8 - bits)) & 0xFF) != 0:
        return hrp, None, scheme, "Invalid non-zero padding bits in Bech32/Bech32m payload."

    return hrp, bytes(out), scheme, None


def validate_zcash_address(address: str) -> AddressValidationResult:
    """Validate a Zcash address string and report verification depth honestly."""
    if not isinstance(address, str) or not address:
        return AddressValidationResult(
            address=str(address),
            is_valid=False,
            kind=AddressKind.UNKNOWN,
            network=Network.UNKNOWN,
            checksum_scheme=None,
            checksum_verified=False,
            validation_depth=ValidationDepth.FAILED,
            is_transparent=False,
            is_shielded_capable=False,
            summary="Empty or non-string address.",
            errors=["Address must be a non-empty string."],
        )

    if any(ch.isspace() for ch in address):
        return AddressValidationResult(
            address=address,
            is_valid=False,
            kind=AddressKind.UNKNOWN,
            network=Network.UNKNOWN,
            checksum_scheme=None,
            checksum_verified=False,
            validation_depth=ValidationDepth.FAILED,
            is_transparent=False,
            is_shielded_capable=False,
            summary="Address contains whitespace.",
            errors=["Address must not contain leading, trailing, or internal whitespace."],
        )

    lower = address.lower()

    # 1. ZIP 316 Revision 2 (Draft) prefix check
    if lower.startswith(("zu1", "zutest1", "tu1", "tutest1")):
        net = Network.TESTNET if "test" in lower[:7] else Network.MAINNET
        return AddressValidationResult(
            address=address,
            is_valid=False,
            kind=AddressKind.UNIFIED_REV2_DRAFT,
            network=net,
            checksum_scheme="Bech32m (Draft Rev 2)",
            checksum_verified=False,
            validation_depth=ValidationDepth.UNSUPPORTED_DRAFT,
            is_transparent=lower.startswith("tu"),
            is_shielded_capable=True,
            summary="Detected ZIP 316 Revision 2 (Draft) Unified Address prefix — unsupported in MVP.",
            errors=[
                "ZIP 316 Revision 2 (Draft) prefixes (zu/tu) are not validated as Active Revision 0 in Z-Lens MVP."
            ],
        )

    # 2. Transparent Base58Check addresses (t1, t3, tm, t2)
    if address.startswith(("t1", "t3", "tm", "t2")):
        try:
            raw = base58.b58decode_check(address)
        except Exception as exc:
            return AddressValidationResult(
                address=address,
                is_valid=False,
                kind=AddressKind.UNKNOWN,
                network=Network.UNKNOWN,
                checksum_scheme="Base58Check",
                checksum_verified=False,
                validation_depth=ValidationDepth.FAILED,
                is_transparent=True,
                is_shielded_capable=False,
                summary="Invalid Base58Check transparent address.",
                errors=[f"Base58Check decoding/checksum failed: {exc}"],
            )

        if len(raw) != 22:
            return AddressValidationResult(
                address=address,
                is_valid=False,
                kind=AddressKind.UNKNOWN,
                network=Network.UNKNOWN,
                checksum_scheme="Base58Check",
                checksum_verified=True,
                validation_depth=ValidationDepth.FAILED,
                is_transparent=True,
                is_shielded_capable=False,
                summary="Unexpected decoded payload length for transparent address.",
                errors=[f"Expected 22-byte Base58Check payload (2-byte prefix + 20-byte hash), got {len(raw)} bytes."],
            )

        prefix = raw[:2]
        info = _BASE58_PREFIXES.get(prefix)
        if info is None:
            return AddressValidationResult(
                address=address,
                is_valid=False,
                kind=AddressKind.UNKNOWN,
                network=Network.UNKNOWN,
                checksum_scheme="Base58Check",
                checksum_verified=True,
                validation_depth=ValidationDepth.FAILED,
                is_transparent=True,
                is_shielded_capable=False,
                summary="Unrecognized Zcash Base58Check version prefix.",
                errors=[f"Unknown 2-byte Base58Check prefix: 0x{prefix.hex()}."],
            )

        kind, network, label = info
        return AddressValidationResult(
            address=address,
            is_valid=True,
            kind=kind,
            network=network,
            checksum_scheme="Base58Check",
            checksum_verified=True,
            validation_depth=ValidationDepth.COMPLETE_SYNTACTIC,
            is_transparent=True,
            is_shielded_capable=False,
            summary=f"{label} — Base58Check checksum and 20-byte hash length verified.",
        )

    # 3. Bech32 / Bech32m addresses (Sapling, Unified Rev 0, ZIP 320 TEX)
    if lower.startswith(("zs1", "ztestsapling1", "u1", "utest1", "tex1", "textest1")):
        hrp, payload, scheme, err = _decode_bech32_envelope(address)
        if err is not None or payload is None or hrp is None:
            return AddressValidationResult(
                address=address,
                is_valid=False,
                kind=AddressKind.UNKNOWN,
                network=Network.UNKNOWN,
                checksum_scheme=scheme or "Bech32/Bech32m",
                checksum_verified=False,
                validation_depth=ValidationDepth.FAILED,
                is_transparent=lower.startswith(("tex1", "textest1")),
                is_shielded_capable=not lower.startswith(("tex1", "textest1")),
                summary="Bech32/Bech32m envelope validation failed.",
                errors=[err or "Unknown Bech32 decoding error."],
            )

        # 3a. Sapling (must use BIP-173 Bech32, 43-byte payload)
        if hrp in ("zs", "ztestsapling"):
            network = Network.MAINNET if hrp == "zs" else Network.TESTNET
            errors: List[str] = []
            if scheme != "Bech32":
                errors.append(f"Sapling addresses must use Bech32 checksum, but detected {scheme}.")
            if len(payload) != 43:
                errors.append(f"Sapling address payload must be 43 bytes (11B diversifier + 32B pk_d), got {len(payload)} bytes.")
            if errors:
                return AddressValidationResult(
                    address=address,
                    is_valid=False,
                    kind=AddressKind.SAPLING,
                    network=network,
                    checksum_scheme=scheme,
                    checksum_verified=(scheme == "Bech32"),
                    validation_depth=ValidationDepth.FAILED,
                    is_transparent=False,
                    is_shielded_capable=True,
                    summary="Invalid Sapling shielded address.",
                    errors=errors,
                )
            return AddressValidationResult(
                address=address,
                is_valid=True,
                kind=AddressKind.SAPLING,
                network=network,
                checksum_scheme="Bech32",
                checksum_verified=True,
                validation_depth=ValidationDepth.OUTER_ENVELOPE_ONLY,
                is_transparent=False,
                is_shielded_capable=True,
                summary=(
                    f"{'Mainnet' if network == Network.MAINNET else 'Testnet'} Sapling Shielded Address — "
                    "Bech32 checksum and 43-byte payload verified (internal Jubjub curve point not inspected)."
                ),
            )

        # 3b. ZIP 316 Revision 0 Unified Address (must use BIP-350 Bech32m)
        if hrp in ("u", "utest"):
            network = Network.MAINNET if hrp == "u" else Network.TESTNET
            if scheme != "Bech32m":
                return AddressValidationResult(
                    address=address,
                    is_valid=False,
                    kind=AddressKind.UNIFIED_REV0,
                    network=network,
                    checksum_scheme=scheme,
                    checksum_verified=False,
                    validation_depth=ValidationDepth.FAILED,
                    is_transparent=False,
                    is_shielded_capable=True,
                    summary="Unified Address must use Bech32m checksum.",
                    errors=[f"ZIP 316 Unified Addresses require Bech32m checksum, but detected {scheme}."],
                )
            # Minimum valid UA has 16-byte F4Jumble padding + at least 1 receiver (e.g., 20-byte P2PKH + 2-byte TLV header = 38 bytes)
            if len(payload) < 38:
                return AddressValidationResult(
                    address=address,
                    is_valid=False,
                    kind=AddressKind.UNIFIED_REV0,
                    network=network,
                    checksum_scheme="Bech32m",
                    checksum_verified=True,
                    validation_depth=ValidationDepth.FAILED,
                    is_transparent=False,
                    is_shielded_capable=True,
                    summary="Unified Address payload too short.",
                    errors=[f"Unified Address decoded payload must be at least 38 bytes, got {len(payload)} bytes."],
                )
            return AddressValidationResult(
                address=address,
                is_valid=True,
                kind=AddressKind.UNIFIED_REV0,
                network=network,
                checksum_scheme="Bech32m",
                checksum_verified=True,
                validation_depth=ValidationDepth.OUTER_ENVELOPE_ONLY,
                is_transparent=False,
                is_shielded_capable=True,
                summary=(
                    f"{'Mainnet' if network == Network.MAINNET else 'Testnet'} Unified Address (ZIP 316 Rev 0) — "
                    "Outer Bech32m checksum verified; internal F4Jumble TLV receivers are not inspected in MVP."
                ),
            )

        # 3c. ZIP 320 TEX Address (must use BIP-350 Bech32m, exact 20-byte P2PKH hash)
        if hrp in ("tex", "textest"):
            network = Network.MAINNET if hrp == "tex" else Network.TESTNET
            errors = []
            if scheme != "Bech32m":
                errors.append(f"ZIP 320 TEX addresses must use Bech32m checksum, but detected {scheme}.")
            if len(payload) != 20:
                errors.append(f"ZIP 320 TEX payload must be exactly 20 bytes (P2PKH hash), got {len(payload)} bytes.")
            if errors:
                return AddressValidationResult(
                    address=address,
                    is_valid=False,
                    kind=AddressKind.TEX,
                    network=network,
                    checksum_scheme=scheme,
                    checksum_verified=(scheme == "Bech32m"),
                    validation_depth=ValidationDepth.FAILED,
                    is_transparent=True,
                    is_shielded_capable=False,
                    summary="Invalid ZIP 320 TEX address.",
                    errors=errors,
                )
            return AddressValidationResult(
                address=address,
                is_valid=True,
                kind=AddressKind.TEX,
                network=network,
                checksum_scheme="Bech32m",
                checksum_verified=True,
                validation_depth=ValidationDepth.COMPLETE_SYNTACTIC,
                is_transparent=True,
                is_shielded_capable=False,
                summary=(
                    f"{'Mainnet' if network == Network.MAINNET else 'Testnet'} ZIP 320 TEX Address — "
                    "Bech32m checksum and 20-byte P2PKH payload verified (transparent-source-only; memos forbidden)."
                ),
            )

    # 4. Anything else is an unrecognized Zcash address format
    return AddressValidationResult(
        address=address,
        is_valid=False,
        kind=AddressKind.UNKNOWN,
        network=Network.UNKNOWN,
        checksum_scheme=None,
        checksum_verified=False,
        validation_depth=ValidationDepth.FAILED,
        is_transparent=False,
        is_shielded_capable=False,
        summary="Unrecognized Zcash address prefix or encoding.",
        errors=[
            "Address does not match supported Zcash prefixes (t1, t3, tm, t2, zs1, ztestsapling1, u1, utest1, tex1, textest1)."
        ],
    )
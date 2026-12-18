"""Zcash address envelope and Unified Address receiver validation.

Implements:
- Base58Check verification for Transparent P2PKH/P2SH (t1, t3, tm, t2)
- BIP-173 Bech32 verification for Sapling shielded addresses (zs1, ztestsapling1)
- BIP-350 Bech32m verification for ZIP 316 Rev 0 Unified Addresses (u1, utest1)
  and ZIP 320 TEX addresses (tex1, textest1)
- ZIP 316 F4Jumble / F4Jumble^-1 unjumbling for Unified Address payloads
- TLV receiver parsing and structural checks for ZIP 316 Unified Addresses
- Explicit detection of ZIP 316 Revision 2 (Draft) prefixes (zu1, tu1, zutest1, tutest1)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import hashlib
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
    F4JUMBLE_AND_TLV = "f4jumble_and_tlv_decoded"
    OUTER_ENVELOPE_ONLY = "outer_bech32_envelope_only"
    UNSUPPORTED_DRAFT = "unsupported_draft_revision"
    FAILED = "failed"


@dataclass(frozen=True)
class UnifiedReceiver:
    typecode: int
    kind_name: str
    payload: bytes
    is_shielded: bool
    is_transparent: bool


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
    receivers: List[UnifiedReceiver] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    has_transparent_receiver: Optional[bool] = None
    is_transparent_only: Optional[bool] = None

    def __post_init__(self) -> None:
        has_tx = self.is_transparent if self.has_transparent_receiver is None else bool(self.has_transparent_receiver)
        tx_only = (
            bool(self.is_transparent and not self.is_shielded_capable)
            if self.is_transparent_only is None
            else bool(self.is_transparent_only)
        )
        object.__setattr__(self, "has_transparent_receiver", has_tx)
        object.__setattr__(self, "is_transparent_only", tx_only)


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

# --- ZIP 316 F4Jumble Constants ---
_F4_MIN_LEN = 48
_F4_MAX_LEN = 4_194_368
_MAX_BECH32_ADDRESS_CHARS = (
    len("ztestsapling") + 1 + (_F4_MAX_LEN * 8 + 4) // 5 + 6
)
_F4_MAX_LEFT_LEN = 64
_F4_PADDING_LEN = 16
_MAX_UA_FIELD_VALUE = 0x2000000
_F4_H_PERSONAL_PREFIX = b"UA_F4Jumble_H"  # 13 bytes + [i, 0, 0] = 16 bytes
_F4_G_PERSONAL_PREFIX = b"UA_F4Jumble_G"  # 13 bytes + [i] + 2-byte LE counter = 16 bytes

# ZIP 316 Revision 0 receiver typecodes and expected byte lengths:
# 0x00 = P2PKH (20B), 0x01 = P2SH (20B), 0x02 = Sapling (43B), 0x03 = Orchard (43B)
_UA_RECEIVER_SPECS: dict[int, Tuple[str, int, bool, bool]] = {
    0x00: ("p2pkh", 20, False, True),
    0x01: ("p2sh", 20, False, True),
    0x02: ("sapling", 43, True, False),
    0x03: ("orchard", 43, True, False),
}


def _xor_exact(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError(f"XOR byte length mismatch: got {len(a)} and {len(b)}.")
    return bytes(x ^ y for x, y in zip(a, b))


def _f4_h_round(round_idx: int, msg: bytes, out_len: int) -> bytes:
    """ZIP 316 F4Jumble H_i(m) with digest_size = out_len bytes (8 * ell_L bits) and 16-byte personalization."""
    if round_idx not in (0, 1):
        raise ValueError(f"Invalid F4Jumble H round index: {round_idx}")
    if out_len <= 0:
        raise ValueError(f"Invalid F4Jumble H output length: {out_len}")
    personal = _F4_H_PERSONAL_PREFIX + bytes([round_idx, 0, 0])
    if len(personal) != 16:
        raise ValueError("F4Jumble H personalization must be 16 bytes.")
    # ZIP 316 specifies BLAKE2b-(8 * ell_L) in bits; Python blake2b digest_size is in bytes.
    h = hashlib.blake2b(digest_size=out_len, person=personal)
    h.update(msg)
    return h.digest()


def _f4_g_round(round_idx: int, msg: bytes, out_len: int) -> bytes:
    """ZIP 316 F4Jumble G_i(m) with BLAKE2b-512, 16-byte personalization including 2-byte LE counter."""
    if round_idx not in (0, 1):
        raise ValueError(f"Invalid F4Jumble G round index: {round_idx}")
    if out_len <= 0:
        raise ValueError(f"Invalid F4Jumble G output length: {out_len}")
    out = bytearray()
    block_idx = 0
    while len(out) < out_len:
        if block_idx > 0xFFFF:
            raise ValueError("F4Jumble G block counter exceeded 16-bit little-endian range.")
        counter_le = block_idx.to_bytes(2, "little")
        personal = _F4_G_PERSONAL_PREFIX + bytes([round_idx]) + counter_le
        if len(personal) != 16:
            raise ValueError("F4Jumble G personalization must be 16 bytes.")
        h = hashlib.blake2b(digest_size=64, person=personal)
        h.update(msg)
        out.extend(h.digest())
        block_idx += 1
    return bytes(out[:out_len])


def f4jumble_inv(data: bytes) -> bytes:
    """Invert a ZIP 316 F4Jumble byte sequence c || d into a || b."""
    n = len(data)
    if not (_F4_MIN_LEN <= n <= _F4_MAX_LEN):
        raise ValueError(
            f"F4Jumble input length must be in [{_F4_MIN_LEN}, {_F4_MAX_LEN}], got {n}."
        )

    left_len = min(_F4_MAX_LEFT_LEN, n // 2)
    c = data[:left_len]
    d = data[left_len:]

    # Exact ZIP 316 inverse order for c || d:
    # 1. y = c XOR H_1(d)
    # 2. x = d XOR G_1(y)
    # 3. a = y XOR H_0(x)
    # 4. b = x XOR G_0(a)
    y = _xor_exact(c, _f4_h_round(1, d, len(c)))
    x = _xor_exact(d, _f4_g_round(1, y, len(d)))
    a = _xor_exact(y, _f4_h_round(0, x, len(y)))
    b = _xor_exact(x, _f4_g_round(0, a, len(x)))
    return a + b


def _expected_ua_padding(hrp: str) -> bytes:
    """Construct expected 16-byte ZIP 316 HRP padding from ASCII HRP zero-padded on the right."""
    try:
        hrp_bytes = hrp.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("HRP must be valid ASCII for ZIP 316 padding.") from exc
    if len(hrp_bytes) > _F4_PADDING_LEN:
        raise ValueError(f"HRP {hrp!r} exceeds {_F4_PADDING_LEN}-byte ZIP 316 padding length.")
    return hrp_bytes.ljust(_F4_PADDING_LEN, b"\x00")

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


def _decode_bech32_envelope(
    addr: str,
) -> Tuple[Optional[str], Optional[bytes], Optional[str], Optional[str]]:
    """Decode a Bech32 or Bech32m string without an arbitrary 90-char limit."""
    if len(addr) > _MAX_BECH32_ADDRESS_CHARS:
        return (
            None,
            None,
            None,
            f"Address exceeds Z-Lens maximum Bech32 input length "
            f"({_MAX_BECH32_ADDRESS_CHARS} characters).",
        )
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

    values = data[:-6]
    acc = 0
    bits = 0
    out = bytearray()
    for value in values:
        acc = ((acc << 5) | value) & 0xFFFFFFFF
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)

    if bits >= 5 or ((acc << (8 - bits)) & 0xFF) != 0:
        return hrp, None, scheme, "Invalid non-zero padding bits in Bech32/Bech32m payload."

    return hrp, bytes(out), scheme, None


def _read_compact_size(buf: bytes, offset: int) -> Tuple[Optional[int], int, Optional[str]]:
    """Read a Bitcoin/Zcash CompactSize integer starting at offset."""
    if offset >= len(buf):
        return None, offset, "Unexpected end of data while reading CompactSize length."
    first = buf[offset]
    if first < 253:
        return first, offset + 1, None
    if first == 253:
        if offset + 3 > len(buf):
            return None, offset, "Truncated 16-bit CompactSize length."
        val = int.from_bytes(buf[offset + 1 : offset + 3], "little")
        if val < 253:
            return None, offset, "Non-minimal 16-bit CompactSize encoding."
        return val, offset + 3, None
    if first == 254:
        if offset + 5 > len(buf):
            return None, offset, "Truncated 32-bit CompactSize length."
        val = int.from_bytes(buf[offset + 1 : offset + 5], "little")
        if val <= 0xFFFF:
            return None, offset, "Non-minimal 32-bit CompactSize encoding."
        return val, offset + 5, None
    if offset + 9 > len(buf):
        return None, offset, "Truncated 64-bit CompactSize length."
    val = int.from_bytes(buf[offset + 1 : offset + 9], "little")
    if val <= 0xFFFFFFFF:
        return None, offset, "Non-minimal 64-bit CompactSize encoding."
    return val, offset + 9, None


def _parse_ua_tlv_receivers(
    raw_items: bytes,
) -> Tuple[List[UnifiedReceiver], bool, bool, List[str]]:
    """Parse TLV receiver entries from an unjumbled, padding-stripped ZIP 316 Rev 0 UA byte stream."""
    receivers: List[UnifiedReceiver] = []
    errors: List[str] = []
    prev_typecode: Optional[int] = None
    has_shielded = False
    has_transparent = False
    has_p2pkh = False
    has_p2sh = False

    pos = 0
    while pos < len(raw_items):
        typecode, next_pos, tc_err = _read_compact_size(raw_items, pos)
        if tc_err or typecode is None:
            errors.append(tc_err or "Invalid receiver typecode.")
            break
        if typecode > _MAX_UA_FIELD_VALUE:
            errors.append(
                f"Receiver typecode 0x{typecode:x} exceeds ZIP 316 maximum 0x{_MAX_UA_FIELD_VALUE:x}."
            )
            break
        pos = next_pos

        if prev_typecode is not None:
            if typecode == prev_typecode:
                errors.append(f"Duplicate Unified Address receiver typecode 0x{typecode:02x}.")
                break
            if typecode < prev_typecode:
                errors.append(
                    f"Non-ascending Unified Address receiver typecode 0x{typecode:02x} after 0x{prev_typecode:02x}."
                )
                break
        prev_typecode = typecode

        length, next_pos, len_err = _read_compact_size(raw_items, pos)
        if len_err or length is None:
            errors.append(len_err or "Invalid receiver length.")
            break
        if length > _MAX_UA_FIELD_VALUE:
            errors.append(
                f"Receiver typecode 0x{typecode:02x} length {length} exceeds ZIP 316 maximum 0x{_MAX_UA_FIELD_VALUE:x}."
            )
            break
        if length > len(raw_items) - next_pos:
            errors.append(
                f"Receiver typecode 0x{typecode:02x} declares {length} bytes, "
                f"but only {len(raw_items) - next_pos} bytes remain."
            )
            break
        pos = next_pos

        item_bytes = raw_items[pos : pos + length]
        pos += length

        spec = _UA_RECEIVER_SPECS.get(typecode)
        if spec is None:
            # In ZIP 316 Revision 0, unrecognized typecodes are preserved structurally as unknown
            # receivers rather than rejected under Revision 2 MUST-understand metadata rules.
            receivers.append(
                UnifiedReceiver(
                    typecode=typecode,
                    kind_name=f"unknown_0x{typecode:02x}",
                    payload=item_bytes,
                    is_shielded=False,
                    is_transparent=False,
                )
            )
            continue

        kind_name, expected_len, is_shielded, is_transparent = spec
        if length != expected_len:
            errors.append(
                f"Receiver '{kind_name}' (0x{typecode:02x}) must be {expected_len} bytes, got {length} bytes."
            )
            break

        if typecode == 0x00:
            has_p2pkh = True
        elif typecode == 0x01:
            has_p2sh = True

        has_shielded = has_shielded or is_shielded
        has_transparent = has_transparent or is_transparent
        receivers.append(
            UnifiedReceiver(
                typecode=typecode,
                kind_name=kind_name,
                payload=item_bytes,
                is_shielded=is_shielded,
                is_transparent=is_transparent,
            )
        )

    if pos != len(raw_items) and not errors:
        errors.append(f"Trailing unparsed bytes ({len(raw_items) - pos}) in Unified Address TLV stream.")

    if not errors and not receivers:
        errors.append("Unified Address contains no receiver entries.")

    if not errors and has_p2pkh and has_p2sh:
        errors.append("ZIP 316 Unified Address must not contain both P2PKH (0x00) and P2SH (0x01) receivers.")

    if not errors and not has_shielded:
        errors.append("ZIP 316 Unified Address must include at least one shielded receiver (Sapling or Orchard).")

    return receivers, has_shielded, has_transparent, errors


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

    if len(address) > _MAX_BECH32_ADDRESS_CHARS:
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
            summary="Address exceeds Z-Lens maximum input length.",
            errors=[
                f"Address exceeds Z-Lens maximum Bech32 input length "
                f"({_MAX_BECH32_ADDRESS_CHARS} characters)."
            ],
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
            is_transparent=False,
            is_shielded_capable=lower.startswith("zu"),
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

        # 3b. ZIP 316 Revision 0 Unified Address (must use BIP-350 Bech32m + F4Jumble^-1 + TLV)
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
                    is_shielded_capable=False,
                    summary="Unified Address must use Bech32m checksum.",
                    errors=[f"ZIP 316 Unified Addresses require Bech32m checksum, but detected {scheme}."],
                )
            if not (_F4_MIN_LEN <= len(payload) <= _F4_MAX_LEN):
                return AddressValidationResult(
                    address=address,
                    is_valid=False,
                    kind=AddressKind.UNIFIED_REV0,
                    network=network,
                    checksum_scheme="Bech32m",
                    checksum_verified=True,
                    validation_depth=ValidationDepth.FAILED,
                    is_transparent=False,
                    is_shielded_capable=False,
                    summary="Unified Address payload length out of ZIP 316 F4Jumble range.",
                    errors=[
                        f"Unified Address decoded payload must be between {_F4_MIN_LEN} and {_F4_MAX_LEN} bytes, got {len(payload)} bytes."
                    ],
                )

            try:
                unjumbled = f4jumble_inv(payload)
                expected_pad = _expected_ua_padding(hrp)
            except ValueError as exc:
                return AddressValidationResult(
                    address=address,
                    is_valid=False,
                    kind=AddressKind.UNIFIED_REV0,
                    network=network,
                    checksum_scheme="Bech32m",
                    checksum_verified=True,
                    validation_depth=ValidationDepth.FAILED,
                    is_transparent=False,
                    is_shielded_capable=False,
                    summary="ZIP 316 F4Jumble inverse failed.",
                    errors=[str(exc)],
                )

            if len(unjumbled) <= _F4_PADDING_LEN or unjumbled[-_F4_PADDING_LEN:] != expected_pad:
                return AddressValidationResult(
                    address=address,
                    is_valid=False,
                    kind=AddressKind.UNIFIED_REV0,
                    network=network,
                    checksum_scheme="Bech32m",
                    checksum_verified=True,
                    validation_depth=ValidationDepth.FAILED,
                    is_transparent=False,
                    is_shielded_capable=False,
                    summary="ZIP 316 HRP padding verification failed after F4Jumble inverse.",
                    errors=[f"Unjumbled Unified Address payload must end with 16-byte {hrp!r} HRP padding."],
                )

            tlv_bytes = unjumbled[:-_F4_PADDING_LEN]
            receivers, has_shielded, has_transparent, tlv_errors = _parse_ua_tlv_receivers(tlv_bytes)
            if tlv_errors:
                return AddressValidationResult(
                    address=address,
                    is_valid=False,
                    kind=AddressKind.UNIFIED_REV0,
                    network=network,
                    checksum_scheme="Bech32m",
                    checksum_verified=True,
                    validation_depth=ValidationDepth.FAILED,
                    is_transparent=has_transparent,
                    is_shielded_capable=has_shielded,
                    summary="Invalid Unified Address receiver structure after F4Jumble unjumbling.",
                    receivers=receivers,
                    errors=tlv_errors,
                )

            rx_summary = ", ".join(r.kind_name for r in receivers)
            rx_note = (
                " (includes transparent receiver; presence does not imply wallet selection)"
                if has_transparent
                else ""
            )
            return AddressValidationResult(
                address=address,
                is_valid=True,
                kind=AddressKind.UNIFIED_REV0,
                network=network,
                checksum_scheme="Bech32m",
                checksum_verified=True,
                validation_depth=ValidationDepth.F4JUMBLE_AND_TLV,
                has_transparent_receiver=has_transparent,
                is_transparent_only=False,
                is_transparent=has_transparent,
                is_shielded_capable=has_shielded,
                summary=(
                    f"{'Mainnet' if network == Network.MAINNET else 'Testnet'} Unified Address (ZIP 316 Rev 0) — "
                    f"Bech32m, F4Jumble^-1, and TLV receivers decoded [{rx_summary}]{rx_note}; "
                    "structural decoding only (not curve/key proof or wallet selection)."
                ),
                receivers=receivers,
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


_SECRET_PREFIXES = (
    "secret-extended-key-",
    "secret-spending-key-",
    "uview",
    "zxviews",
    "zxviewtestsapling",
    "zivks",
    "uivk",
    "zviews",
    "xprv",
    "xpub",
)


def detect_secret_or_mnemonic(text: str) -> str | None:
    if not isinstance(text, str):
        return None
    stripped = text.strip()
    if not stripped:
        return None
    lower = stripped.lower()
    if any(lower.startswith(prefix) for prefix in _SECRET_PREFIXES):
        return "Refused: input resembles a secret key or viewing key. Z-Lens never processes or echoes keys or seed phrases."
    compact = "".join(stripped.split())
    if len(compact) in (64, 66) and all(ch in "0123456789abcdefABCDEF" for ch in compact):
        return "Refused: input resembles a raw hex seed or private key."
    if (
        51 <= len(stripped) <= 52
        and stripped[0] in ("5", "K", "L")
        and stripped.isalnum()
    ):
        return "Refused: input resembles a WIF private key."
    try:
        from mnemonic import Mnemonic

        words = stripped.lower().split()
        if len(words) in (12, 15, 18, 21, 24) and Mnemonic("english").check(" ".join(words)):
            return "Refused: input resembles a recovery seed phrase/mnemonic. Z-Lens never processes or echoes secrets."
    except (ImportError, ValueError):
        pass
    return None

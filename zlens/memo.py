"""ZIP 321 Memo Codec & UTF-8 Byte-Budget Analyzer.

Enforces ZIP 321 rules for the `memo` parameter:
- Must be encoded as unpadded RFC 4648 Section 5 Base64URL (no '=' padding, no '+' or '/').
- Decoded raw byte length must be <= 512 bytes (Zcash shielded memo field limit).
- Supports arbitrary binary bytes as well as UTF-8 text (highlighting multi-byte UTF-8 overhead).
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
import re
from typing import List, Optional

MAX_MEMO_BYTES = 512
MAX_ENCODED_MEMO_CHARS = 683  # ceil(512 * 8 / 6) unpadded Base64URL characters
_BASE64URL_UNPADDED_RE = re.compile(r"[A-Za-z0-9_-]*")


@dataclass(frozen=True)
class MemoDecodeResult:
    is_valid: bool
    encoded: str
    raw_bytes: Optional[bytes]
    byte_length: int
    remaining_bytes: int
    is_utf8: bool
    decoded_text: Optional[str]
    hex_preview: Optional[str]
    errors: List[str] = field(default_factory=list)


@dataclass(frozen=True)
class MemoEncodeResult:
    is_valid: bool
    source_text: str
    char_count: int
    byte_length: int
    remaining_bytes: int
    encoded_base64url: Optional[str]
    errors: List[str] = field(default_factory=list)


def decode_zip321_memo(encoded: str) -> MemoDecodeResult:
    """Decode and validate an unpadded Base64URL ZIP 321 memo string."""
    if not isinstance(encoded, str):
        return MemoDecodeResult(
            is_valid=False,
            encoded=str(encoded),
            raw_bytes=None,
            byte_length=0,
            remaining_bytes=MAX_MEMO_BYTES,
            is_utf8=False,
            decoded_text=None,
            hex_preview=None,
            errors=["Memo parameter must be a string."],
        )

    if "=" in encoded:
        return MemoDecodeResult(
            is_valid=False,
            encoded=encoded,
            raw_bytes=None,
            byte_length=0,
            remaining_bytes=MAX_MEMO_BYTES,
            is_utf8=False,
            decoded_text=None,
            hex_preview=None,
            errors=["ZIP 321 forbids '=' padding characters in Base64URL memo parameters."],
        )

    if not _BASE64URL_UNPADDED_RE.fullmatch(encoded):
        return MemoDecodeResult(
            is_valid=False,
            encoded=encoded,
            raw_bytes=None,
            byte_length=0,
            remaining_bytes=MAX_MEMO_BYTES,
            is_utf8=False,
            decoded_text=None,
            hex_preview=None,
            errors=[
                "Memo contains invalid characters. Expected unpadded Base64URL alphabet (A-Z, a-z, 0-9, '-', '_')."
            ],
        )

    if len(encoded) > MAX_ENCODED_MEMO_CHARS:
        return MemoDecodeResult(
            is_valid=False,
            encoded=encoded,
            raw_bytes=None,
            byte_length=0,
            remaining_bytes=MAX_MEMO_BYTES,
            is_utf8=False,
            decoded_text=None,
            hex_preview=None,
            errors=[
                f"Encoded memo is {len(encoded)} characters, exceeding the maximum {MAX_ENCODED_MEMO_CHARS}-character length for a 512-byte memo."
            ],
        )

    # Unpadded Base64 length mod 4 cannot be 1
    if len(encoded) % 4 == 1:
        return MemoDecodeResult(
            is_valid=False,
            encoded=encoded,
            raw_bytes=None,
            byte_length=0,
            remaining_bytes=MAX_MEMO_BYTES,
            is_utf8=False,
            decoded_text=None,
            hex_preview=None,
            errors=["Invalid Base64URL string length (length mod 4 == 1)."],
        )

    padded = encoded + ("=" * ((4 - len(encoded) % 4) % 4))
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        return MemoDecodeResult(
            is_valid=False,
            encoded=encoded,
            raw_bytes=None,
            byte_length=0,
            remaining_bytes=MAX_MEMO_BYTES,
            is_utf8=False,
            decoded_text=None,
            hex_preview=None,
            errors=[f"Base64URL decoding failed: {exc}"],
        )

    # Verify canonical round-trip encoding (rejects non-zero trailing unused bits)
    canonical = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    if canonical != encoded:
        return MemoDecodeResult(
            is_valid=False,
            encoded=encoded,
            raw_bytes=None,
            byte_length=len(raw),
            remaining_bytes=MAX_MEMO_BYTES - len(raw),
            is_utf8=False,
            decoded_text=None,
            hex_preview=None,
            errors=["Non-canonical Base64URL encoding (trailing unused bits must be zero)."],
        )

    byte_len = len(raw)
    if byte_len > MAX_MEMO_BYTES:
        return MemoDecodeResult(
            is_valid=False,
            encoded=encoded,
            raw_bytes=raw,
            byte_length=byte_len,
            remaining_bytes=MAX_MEMO_BYTES - byte_len,
            is_utf8=False,
            decoded_text=None,
            hex_preview=raw[:32].hex(),
            errors=[
                f"Decoded memo is {byte_len} bytes, exceeding the Zcash 512-byte shielded memo limit by {byte_len - MAX_MEMO_BYTES} bytes."
            ],
        )

    try:
        text = raw.decode("utf-8")
        is_utf8 = True
    except UnicodeDecodeError:
        text = None
        is_utf8 = False

    return MemoDecodeResult(
        is_valid=True,
        encoded=encoded,
        raw_bytes=raw,
        byte_length=byte_len,
        remaining_bytes=MAX_MEMO_BYTES - byte_len,
        is_utf8=is_utf8,
        decoded_text=text,
        hex_preview=raw.hex(),
        errors=[],
    )


def encode_zip321_memo(text: str) -> MemoEncodeResult:
    """Encode a UTF-8 string into an unpadded Base64URL ZIP 321 memo if within 512 bytes."""
    if not isinstance(text, str):
        return MemoEncodeResult(
            is_valid=False,
            source_text=str(text),
            char_count=0,
            byte_length=0,
            remaining_bytes=MAX_MEMO_BYTES,
            encoded_base64url=None,
            errors=["Memo input must be a string."],
        )

    try:
        raw = text.encode("utf-8")
    except UnicodeEncodeError as exc:
        return MemoEncodeResult(
            is_valid=False,
            source_text=text,
            char_count=len(text),
            byte_length=0,
            remaining_bytes=MAX_MEMO_BYTES,
            encoded_base64url=None,
            errors=[f"Input text contains invalid Unicode characters (such as isolated surrogates): {exc}"],
        )

    byte_len = len(raw)
    char_count = len(text)
    if byte_len > MAX_MEMO_BYTES:
        return MemoEncodeResult(
            is_valid=False,
            source_text=text,
            char_count=char_count,
            byte_length=byte_len,
            remaining_bytes=MAX_MEMO_BYTES - byte_len,
            encoded_base64url=None,
            errors=[
                f"UTF-8 encoded memo is {byte_len} bytes ({char_count} characters), exceeding the 512-byte limit by {byte_len - MAX_MEMO_BYTES} bytes."
            ],
        )

    encoded = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    return MemoEncodeResult(
        is_valid=True,
        source_text=text,
        char_count=char_count,
        byte_length=byte_len,
        remaining_bytes=MAX_MEMO_BYTES - byte_len,
        encoded_base64url=encoded,
        errors=[],
    )
"""Unit tests for zlens.memo (ZIP 321 unpadded Base64URL & 512-byte budget rules)."""

from zlens.memo import decode_zip321_memo, encode_zip321_memo


def test_official_zip321_simple_memo():
    # Official memo vector from ZIP 321 specification examples
    encoded = "VGhpcyBpcyBhIHNpbXBsZSBtZW1vLg"
    res = decode_zip321_memo(encoded)
    assert res.is_valid is True
    assert res.is_utf8 is True
    assert res.decoded_text == "This is a simple memo."
    assert res.byte_length == 22
    assert res.remaining_bytes == 490


def test_encode_decode_roundtrip_ascii_cyrillic_and_emoji():
    # Kazakh/Russian Cyrillic (2 bytes/char) + Emoji (4 bytes/char)
    phrase = "Сәлем, Астана! Zcash 🛡️"
    enc = encode_zip321_memo(phrase)
    assert enc.is_valid is True
    assert enc.encoded_base64url is not None
    assert "=" not in enc.encoded_base64url

    dec = decode_zip321_memo(enc.encoded_base64url)
    assert dec.is_valid is True
    assert dec.decoded_text == phrase
    assert dec.byte_length == enc.byte_length


def test_512_byte_exact_boundary_and_513_byte_overflow():
    # 256 two-byte Cyrillic characters = exactly 512 bytes (683 Base64URL chars) -> VALID
    valid_512 = "Ә" * 256
    enc_ok = encode_zip321_memo(valid_512)
    assert enc_ok.is_valid is True
    assert enc_ok.byte_length == 512
    assert enc_ok.remaining_bytes == 0
    assert enc_ok.encoded_base64url is not None
    assert len(enc_ok.encoded_base64url) == 683

    dec_ok = decode_zip321_memo(enc_ok.encoded_base64url)
    assert dec_ok.is_valid is True
    assert dec_ok.byte_length == 512

    # 513 bytes (256 two-byte chars + 1 ASCII char) -> INVALID
    overflow_513 = ("Ә" * 256) + "a"
    enc_bad = encode_zip321_memo(overflow_513)
    assert enc_bad.is_valid is False
    assert enc_bad.byte_length == 513
    assert enc_bad.remaining_bytes == -1


def test_rejects_oversized_encoded_input_before_decoding():
    # 684 'A' characters (exceeds 683-char max for 512 bytes) -> rejected immediately
    oversized_encoded = "A" * 684
    res = decode_zip321_memo(oversized_encoded)
    assert res.is_valid is False
    assert "683" in res.errors[0]


def test_rejects_trailing_newline():
    # Valid Base64URL payload followed by '\n' must be rejected by .fullmatch()
    res = decode_zip321_memo("VGhpcyBpcyBhIHNpbXBsZSBtZW1vLg\n")
    assert res.is_valid is False
    assert "invalid characters" in res.errors[0].lower()


def test_rejects_padded_standard_base64_and_non_canonical():
    # '=' padding is forbidden by ZIP 321
    res_pad = decode_zip321_memo("YWJj=")
    assert res_pad.is_valid is False
    assert "padding" in res_pad.errors[0].lower()

    # '+' and '/' standard Base64 characters are forbidden
    res_std = decode_zip321_memo("ab+c/d")
    assert res_std.is_valid is False

    # Non-canonical trailing non-zero bits ("AB" encodes 0x00 with non-zero low bits; canonical is "AA")
    res_non_canon = decode_zip321_memo("AB")
    assert res_non_canon.is_valid is False
    assert "non-canonical" in res_non_canon.errors[0].lower()


def test_accepts_valid_non_utf8_binary_memo():
    # 4 raw non-UTF-8 bytes (0xff 0xfe 0xfd 0xfc) -> unpadded Base64URL "__79_A"
    res = decode_zip321_memo("__79_A")
    assert res.is_valid is True
    assert res.is_utf8 is False
    assert res.decoded_text is None
    assert res.hex_preview == "fffefdfc"
    assert res.byte_length == 4


def test_handles_isolated_unicode_surrogate_on_encode():
    # Isolated surrogate cannot be encoded as UTF-8; must return invalid result instead of raising
    res = encode_zip321_memo("bad\ud800text")
    assert res.is_valid is False
    assert res.encoded_base64url is None
    assert "unicode" in res.errors[0].lower()
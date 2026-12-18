"""Synthetic ZIP 316 F4Jumble/TLV tests; independent vectors live in test_official_vectors.py."""

import hashlib

from zlens.addresses import (
    _BECH32_CHARSET,
    _BECH32M_CONST,
    _bech32_hrp_expand,
    _bech32_polymod,
    AddressKind,
    Network,
    ValidationDepth,
    f4jumble_inv,
    validate_zcash_address,
)


def _xor_same_len(target: bytes, mask: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(target, mask[: len(target)]))


def _f4_h_test(i: int, length: int, left: bytes, out_len: int) -> bytes:
    personal = b"ZcashF4Jumble" + bytes([i, length & 0xFF, (length >> 8) & 0xFF])
    h = hashlib.blake2b(digest_size=64, person=personal)
    h.update(left)
    return h.digest()[:out_len]


def _f4_g_test(i: int, length: int, msg: bytes, out_len: int) -> bytes:
    personal = b"ZcashF4JumbleH" + bytes([i, length & 0xFF])
    out = bytearray()
    idx = 0
    while len(out) < out_len:
        h = hashlib.blake2b(digest_size=64, person=personal)
        h.update(msg)
        h.update(idx.to_bytes(4, "little"))
        out.extend(h.digest())
        idx += 1
    return bytes(out[:out_len])


def _f4jumble_fwd_test(data: bytes) -> bytes:
    """Locally generated synthetic ZIP 316 forward F4Jumble helper for tests (not an official vector)."""
    import hashlib as _hl

    n = len(data)
    if not (48 <= n <= 4_194_368):
        raise ValueError(f"Out of range length for synthetic F4Jumble forward: {n}")

    left_len = min(64, n // 2)
    a = data[:left_len]
    b = data[left_len:]

    def _h_fwd(r_idx: int, msg: bytes, out_len: int) -> bytes:
        person = b"UA_F4Jumble_H" + bytes([r_idx, 0, 0])
        return _hl.blake2b(msg, digest_size=out_len, person=person).digest()

    def _g_fwd(r_idx: int, msg: bytes, out_len: int) -> bytes:
        acc = bytearray()
        blk = 0
        while len(acc) < out_len:
            person = b"UA_F4Jumble_G" + bytes([r_idx]) + blk.to_bytes(2, "little")
            acc.extend(_hl.blake2b(msg, digest_size=64, person=person).digest())
            blk += 1
        return bytes(acc[:out_len])

    x = bytes(u ^ v for u, v in zip(b, _g_fwd(0, a, len(b))))
    y = bytes(u ^ v for u, v in zip(a, _h_fwd(0, x, len(a))))
    d = bytes(u ^ v for u, v in zip(x, _g_fwd(1, y, len(b))))
    c = bytes(u ^ v for u, v in zip(y, _h_fwd(1, d, len(a))))
    return c + d


def _encode_bech32m_test(hrp: str, raw: bytes) -> str:
    acc = 0
    bits = 0
    five_bit = []
    for b in raw:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            five_bit.append((acc >> bits) & 31)
    if bits > 0:
        five_bit.append((acc << (5 - bits)) & 31)
    target = _bech32_polymod(_bech32_hrp_expand(hrp) + five_bit + [0] * 6) ^ _BECH32M_CONST
    chk = [(target >> (5 * (5 - i))) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32_CHARSET[v] for v in (five_bit + chk))


def test_f4jumble_inverse_roundtrip_and_tlv_sapling_ua():
    from zlens.addresses import AddressKind, Network, ValidationDepth, f4jumble_inv, validate_zcash_address

    tlv = bytes([0x00, 20]) + (b"\x22" * 20) + bytes([0x02, 43]) + (b"\x11" * 43)
    jumbled = _f4jumble_fwd_test(tlv)
    assert f4jumble_inv(jumbled) == tlv

    hrp = "utest"
    padded = tlv + hrp.encode("ascii").ljust(16, b"\x00")
    ua = _encode_bech32m_test(hrp, _f4jumble_fwd_test(padded))
    res = validate_zcash_address(ua)
    assert res.is_valid is True
    assert res.kind == AddressKind.UNIFIED_REV0
    assert res.network == Network.TESTNET
    assert res.validation_depth == ValidationDepth.F4JUMBLE_AND_TLV
    assert [r.kind_name for r in res.receivers] == ["p2pkh", "sapling"]
    assert res.is_shielded_capable is True
    assert res.is_transparent is True


def test_ua_rejects_transparent_only_or_out_of_range_length():
    import pytest
    from zlens.addresses import f4jumble_inv, validate_zcash_address

    with pytest.raises(ValueError):
        f4jumble_inv(b"\x00" * 47)

    with pytest.raises(ValueError):
        f4jumble_inv(b"\x00" * 4_194_369)

    hrp = "u"
    pad_u = hrp.encode("ascii").ljust(16, b"\x00")
    trans_only_tlv = bytes([0x00, 20]) + (b"\x05" * 20) + bytes([0x04, 8]) + (b"\x07" * 8)
    assert len(trans_only_tlv + pad_u) >= 48
    trans_only_ua = _encode_bech32m_test(hrp, _f4jumble_fwd_test(trans_only_tlv + pad_u))
    res_trans = validate_zcash_address(trans_only_ua)
    assert res_trans.is_valid is False
    assert any("shielded" in e.lower() for e in res_trans.errors)


def _compact_size_encode(n: int) -> bytes:
    if n < 253:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def test_synthetic_orchard_and_multi_receiver_ua():
    from zlens.addresses import AddressKind, Network, ValidationDepth, f4jumble_inv, validate_zcash_address

    tlv = (
        _compact_size_encode(0x00) + _compact_size_encode(20) + (b"\x44" * 20)
        + _compact_size_encode(0x03) + _compact_size_encode(43) + (b"\x33" * 43)
    )
    assert 48 <= len(tlv) <= 4190
    jumbled = _f4jumble_fwd_test(tlv)
    assert f4jumble_inv(jumbled) == tlv

    hrp = "u"
    pad_u = hrp.encode("ascii").ljust(16, b"\x00")
    ua = _encode_bech32m_test(hrp, _f4jumble_fwd_test(tlv + pad_u))
    assert len(ua) > 90
    res = validate_zcash_address(ua)
    assert res.is_valid is True
    assert res.kind == AddressKind.UNIFIED_REV0
    assert res.network == Network.MAINNET
    assert res.validation_depth == ValidationDepth.F4JUMBLE_AND_TLV
    assert [r.kind_name for r in res.receivers] == ["p2pkh", "orchard"]


def test_synthetic_draft_prefix_and_malformed_tlv_cases():
    from zlens.addresses import AddressKind, ValidationDepth, validate_zcash_address

    draft_res = validate_zcash_address("zu1exampledraftprefix")
    assert draft_res.is_valid is False
    assert draft_res.kind == AddressKind.UNIFIED_REV2_DRAFT
    assert draft_res.validation_depth == ValidationDepth.UNSUPPORTED_DRAFT

    hrp = "u"
    pad_u = hrp.encode("ascii").ljust(16, b"\x00")
    dup_tlv = (
        _compact_size_encode(0x02) + _compact_size_encode(43) + (b"\x11" * 43)
        + _compact_size_encode(0x02) + _compact_size_encode(43) + (b"\x22" * 43)
    )
    dup_ua = _encode_bech32m_test(hrp, _f4jumble_fwd_test(dup_tlv + pad_u))
    dup_res = validate_zcash_address(dup_ua)
    assert dup_res.is_valid is False
    assert any("duplicate" in e.lower() for e in dup_res.errors)
# --- ZIP 316 Revision 0 Synthetic Verification Suite ---
# All test fixtures below are locally generated synthetic inputs (not official upstream vectors).

def _synth_h_ref_v3(round_idx: int, msg: bytes, out_len: int) -> bytes:
    import hashlib as _hl
    if round_idx not in (0, 1):
        raise ValueError(f"Invalid H round index: {round_idx}")
    if out_len <= 0:
        raise ValueError(f"Invalid H output length: {out_len}")
    personal = b"UA_F4Jumble_H" + bytes([round_idx, 0, 0])
    assert len(personal) == 16
    # digest_size is in bytes (ZIP 316 8 * ell_L is in bits)
    return _hl.blake2b(msg, digest_size=out_len, person=personal).digest()


def _synth_g_ref_v3(round_idx: int, msg: bytes, out_len: int) -> bytes:
    import hashlib as _hl
    if round_idx not in (0, 1):
        raise ValueError(f"Invalid G round index: {round_idx}")
    if out_len <= 0:
        raise ValueError(f"Invalid G output length: {out_len}")
    buf = bytearray()
    block_idx = 0
    while len(buf) < out_len:
        ctr_le = block_idx.to_bytes(2, "little")
        personal = b"UA_F4Jumble_G" + bytes([round_idx]) + ctr_le
        assert len(personal) == 16
        # Counter is in personalization, not appended to msg
        buf.extend(_hl.blake2b(msg, digest_size=64, person=personal).digest())
        block_idx += 1
    return bytes(buf[:out_len])


def _synth_f4_fwd_v3(plain: bytes) -> bytes:
    # Locally generated synthetic forward transformation following ZIP 316 F4Jumble
    # on input a || b (left_len = min(64, len(plain) // 2)):
    # 1. x = b XOR G0(a)  [len(b)]
    # 2. y = a XOR H0(x)  [len(a)]
    # 3. d = x XOR G1(y)  [len(b)]
    # 4. c = y XOR H1(d)  [len(a)]
    # returns c + d (not an official upstream test vector).
    n = len(plain)
    left_len = min(64, n // 2)
    a = plain[:left_len]
    b = plain[left_len:]
    g0_out = _synth_g_ref_v3(0, a, len(b))
    assert len(g0_out) == len(b)
    x = bytes(u ^ v for u, v in zip(b, g0_out))

    h0_out = _synth_h_ref_v3(0, x, len(a))
    assert len(h0_out) == len(a)
    y = bytes(u ^ v for u, v in zip(a, h0_out))

    g1_out = _synth_g_ref_v3(1, y, len(b))
    assert len(g1_out) == len(b)
    d = bytes(u ^ v for u, v in zip(x, g1_out))

    h1_out = _synth_h_ref_v3(1, d, len(a))
    assert len(h1_out) == len(a)
    c = bytes(u ^ v for u, v in zip(y, h1_out))

    return c + d


def _synth_pad_v3(hrp: str) -> bytes:
    return hrp.encode("ascii").ljust(16, b"\x00")


def _synth_cs_v3(n: int) -> bytes:
    if n < 253:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def _synth_b32m_v3(hrp: str, raw: bytes) -> str:
    from zlens.addresses import _BECH32_CHARSET, _BECH32M_CONST, _bech32_hrp_expand, _bech32_polymod
    acc = 0
    bits = 0
    vals = []
    for byte_val in raw:
        acc = (acc << 8) | byte_val
        bits += 8
        while bits >= 5:
            bits -= 5
            vals.append((acc >> bits) & 31)
    if bits > 0:
        vals.append((acc << (5 - bits)) & 31)
    polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + vals + [0] * 6) ^ _BECH32M_CONST
    chk = [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32_CHARSET[v] for v in (vals + chk))


def test_synth_f4jumble_roundtrip_lengths_and_bounds():
    # Locally generated synthetic round-trip tests (not official upstream test vectors).
    import pytest as _pt
    from zlens.addresses import _F4_MAX_LEN, _F4_MIN_LEN, f4jumble_inv

    for length in (48, 64, 127, 128, 129, 256):
        deterministic_plain = bytes(((i * 17 + length * 3 + 5) & 0xFF) for i in range(length))
        jumbled = _synth_f4_fwd_v3(deterministic_plain)
        recovered = f4jumble_inv(jumbled)
        assert recovered == deterministic_plain

    with _pt.raises(ValueError):
        f4jumble_inv(b"\x00" * (_F4_MIN_LEN - 1))

    with _pt.raises(ValueError):
        f4jumble_inv(b"\x00" * (_F4_MAX_LEN + 1))


def test_synth_hrp_padding_mainnet_testnet_and_mismatch():
    # Locally generated synthetic fixtures (not official upstream test vectors).
    from zlens.addresses import AddressKind, Network, ValidationDepth, validate_zcash_address

    sapling_tlv = _synth_cs_v3(0x02) + _synth_cs_v3(43) + (b"\x11" * 43)

    ua_main = _synth_b32m_v3("u", _synth_f4_fwd_v3(sapling_tlv + _synth_pad_v3("u")))
    res_main = validate_zcash_address(ua_main)
    assert res_main.is_valid is True
    assert res_main.kind == AddressKind.UNIFIED_REV0
    assert res_main.network == Network.MAINNET
    assert res_main.validation_depth == ValidationDepth.F4JUMBLE_AND_TLV

    ua_test = _synth_b32m_v3("utest", _synth_f4_fwd_v3(sapling_tlv + _synth_pad_v3("utest")))
    res_test = validate_zcash_address(ua_test)
    assert res_test.is_valid is True
    assert res_test.network == Network.TESTNET

    ua_wrong_pad = _synth_b32m_v3("utest", _synth_f4_fwd_v3(sapling_tlv + _synth_pad_v3("u")))
    res_wrong_pad = validate_zcash_address(ua_wrong_pad)
    assert res_wrong_pad.is_valid is False


def test_synth_sapling_only_orchard_only_and_mixed_ordered_uas():
    # Locally generated synthetic fixtures (not official upstream test vectors).
    from zlens.addresses import validate_zcash_address

    sapling_tlv = _synth_cs_v3(0x02) + _synth_cs_v3(43) + (b"\x21" * 43)
    res_sap = validate_zcash_address(_synth_b32m_v3("u", _synth_f4_fwd_v3(sapling_tlv + _synth_pad_v3("u"))))
    assert res_sap.is_valid is True
    assert [r.kind_name for r in res_sap.receivers] == ["sapling"]
    assert res_sap.is_shielded_capable is True
    assert res_sap.is_transparent is False

    orchard_tlv = _synth_cs_v3(0x03) + _synth_cs_v3(43) + (b"\x31" * 43)
    res_orch = validate_zcash_address(_synth_b32m_v3("u", _synth_f4_fwd_v3(orchard_tlv + _synth_pad_v3("u"))))
    assert res_orch.is_valid is True
    assert [r.kind_name for r in res_orch.receivers] == ["orchard"]
    assert res_orch.is_shielded_capable is True
    assert res_orch.is_transparent is False

    # Strictly ascending typecode order: 0x00 (P2PKH) before 0x02 (Sapling)
    mixed_tlv = (
        _synth_cs_v3(0x00) + _synth_cs_v3(20) + (b"\x41" * 20)
        + _synth_cs_v3(0x02) + _synth_cs_v3(43) + (b"\x22" * 43)
    )
    res_mixed = validate_zcash_address(_synth_b32m_v3("u", _synth_f4_fwd_v3(mixed_tlv + _synth_pad_v3("u"))))
    assert res_mixed.is_valid is True
    assert [r.kind_name for r in res_mixed.receivers] == ["p2pkh", "sapling"]
    assert res_mixed.is_transparent is True
    assert res_mixed.is_shielded_capable is True


def test_synth_tlv_order_duplicates_p2pkh_p2sh_and_transparent_only():
    # Locally generated synthetic fixtures (not official upstream test vectors).
    from zlens.addresses import _parse_ua_tlv_receivers, validate_zcash_address

    pad_u = _synth_pad_v3("u")
    sap_tlv = _synth_cs_v3(0x02) + _synth_cs_v3(43) + (b"\x11" * 43)
    orch_tlv = _synth_cs_v3(0x03) + _synth_cs_v3(43) + (b"\x33" * 43)
    p2pkh_tlv = _synth_cs_v3(0x00) + _synth_cs_v3(20) + (b"\x01" * 20)
    p2sh_tlv = _synth_cs_v3(0x01) + _synth_cs_v3(20) + (b"\x02" * 20)

    # Invalid ordering (0x03 before 0x02)
    res_order = validate_zcash_address(_synth_b32m_v3("u", _synth_f4_fwd_v3(orch_tlv + sap_tlv + pad_u)))
    assert res_order.is_valid is False

    # Duplicate typecode (0x02 twice)
    res_dup = validate_zcash_address(_synth_b32m_v3("u", _synth_f4_fwd_v3(sap_tlv + sap_tlv + pad_u)))
    assert res_dup.is_valid is False

    # Both P2PKH (0x00) and P2SH (0x01) in ascending order with Sapling (0x02)
    res_both = validate_zcash_address(
        _synth_b32m_v3("u", _synth_f4_fwd_v3(p2pkh_tlv + p2sh_tlv + sap_tlv + pad_u))
    )
    assert res_both.is_valid is False

    # Transparent-only TLV stream
    rx_only, has_sh, has_tr, errs = _parse_ua_tlv_receivers(p2pkh_tlv)
    assert len(rx_only) == 1
    assert has_sh is False
    assert has_tr is True
    assert any("shielded" in err.lower() for err in errs)


def test_synth_rev0_unknown_typecode_and_malformed_encodings():
    # Locally generated synthetic fixtures (not official upstream test vectors).
    from zlens.addresses import validate_zcash_address

    pad_u = _synth_pad_v3("u")
    sap_tlv = _synth_cs_v3(0x02) + _synth_cs_v3(43) + (b"\x11" * 43)

    # Unknown typecode 0xE0 in Rev 0 is preserved structurally when ascending and paired with shielded receiver
    unk_tlv = sap_tlv + _synth_cs_v3(0xE0) + _synth_cs_v3(4) + b"\x01\x02\x03\x04"
    res_unk = validate_zcash_address(_synth_b32m_v3("u", _synth_f4_fwd_v3(unk_tlv + pad_u)))
    assert res_unk.is_valid is True
    assert any(r.typecode == 0xE0 and r.kind_name == "unknown_0xe0" for r in res_unk.receivers)

    # Valid ascending Sapling (0x02, 43B) followed by Orchard (0x03) with noncanonical 3-byte CompactSize length for 43
    noncanon_orchard_tlv = sap_tlv + bytes([0x03, 0xFD, 43, 0x00]) + (b"\x05" * 43)
    res_noncanon = validate_zcash_address(
        _synth_b32m_v3("u", _synth_f4_fwd_v3(noncanon_orchard_tlv + pad_u))
    )
    assert res_noncanon.is_valid is False
    assert any("non-minimal" in err.lower() for err in res_noncanon.errors)

    # Truncated receiver payload
    trunc_tlv = sap_tlv + bytes([0x03, 43]) + (b"\x06" * 6)
    res_trunc = validate_zcash_address(_synth_b32m_v3("u", _synth_f4_fwd_v3(trunc_tlv + pad_u)))
    assert res_trunc.is_valid is False

    # Invalid known receiver length (Orchard 0x03 with 16 bytes instead of 43)
    bad_len_tlv = sap_tlv + bytes([0x03, 16]) + (b"\x07" * 16)
    res_bad_len = validate_zcash_address(_synth_b32m_v3("u", _synth_f4_fwd_v3(bad_len_tlv + pad_u)))
    assert res_bad_len.is_valid is False


def test_synth_compact_size_canonical_boundaries_and_nonminimal():
    # Direct regression test for _read_compact_size canonical encoding boundaries.
    from zlens.addresses import _read_compact_size

    # Canonical 1-byte (< 253)
    val_1, pos_1, err_1 = _read_compact_size(bytes([252]), 0)
    assert err_1 is None and val_1 == 252 and pos_1 == 1

    # Canonical 3-byte for 253 (0xFD + 253 LE)
    buf_253_ok = b"\xfd" + (253).to_bytes(2, "little")
    val_253_ok, pos_253_ok, err_253_ok = _read_compact_size(buf_253_ok, 0)
    assert err_253_ok is None and val_253_ok == 253 and pos_253_ok == 3

    # Non-minimal 3-byte for 252 (0xFD + 252 LE)
    buf_252_bad = b"\xfd" + (252).to_bytes(2, "little")
    val_252_bad, _, err_252_bad = _read_compact_size(buf_252_bad, 0)
    assert val_252_bad is None and err_252_bad is not None and "non-minimal" in err_252_bad.lower()

    # Canonical 5-byte for 0x10000 (0xFE + 0x10000 LE)
    buf_64k_ok = b"\xfe" + (0x10000).to_bytes(4, "little")
    val_64k_ok, pos_64k_ok, err_64k_ok = _read_compact_size(buf_64k_ok, 0)
    assert err_64k_ok is None and val_64k_ok == 0x10000 and pos_64k_ok == 5

    # Non-minimal 5-byte for 0xFFFF (0xFE + 0xFFFF LE)
    buf_ffff_bad = b"\xfe" + (0xFFFF).to_bytes(4, "little")
    val_ffff_bad, _, err_ffff_bad = _read_compact_size(buf_ffff_bad, 0)
    assert val_ffff_bad is None and err_ffff_bad is not None and "non-minimal" in err_ffff_bad.lower()

    # Canonical 9-byte for 0x100000000 (0xFF + 0x100000000 LE)
    buf_4g_ok = b"\xff" + (0x100000000).to_bytes(8, "little")
    val_4g_ok, pos_4g_ok, err_4g_ok = _read_compact_size(buf_4g_ok, 0)
    assert err_4g_ok is None and val_4g_ok == 0x100000000 and pos_4g_ok == 9

    # Non-minimal 9-byte for 0xFFFFFFFF (0xFF + 0xFFFFFFFF LE)
    buf_4g_bad = b"\xff" + (0xFFFFFFFF).to_bytes(8, "little")
    val_4g_bad, _, err_4g_bad = _read_compact_size(buf_4g_bad, 0)
    assert val_4g_bad is None and err_4g_bad is not None and "non-minimal" in err_4g_bad.lower()


def test_synth_ua_field_value_0x2000000_boundary_and_above():
    # Locally generated synthetic boundary checks (not official upstream test vectors).
    from zlens.addresses import _parse_ua_tlv_receivers

    # Typecode == 0x2000000 is at the boundary (fails only due to missing receiver payload bytes, not 0x2000000 limit)
    tc_at_bound = _synth_cs_v3(0x2000000) + _synth_cs_v3(1) + b"\x00"
    _, _, _, errs_tc_bound = _parse_ua_tlv_receivers(tc_at_bound)
    assert not any("exceeds zip 316 maximum" in err.lower() for err in errs_tc_bound)

    # Typecode == 0x2000001 is immediately above 0x2000000
    tc_above_bound = _synth_cs_v3(0x2000001) + _synth_cs_v3(1) + b"\x00"
    _, _, _, errs_tc_above = _parse_ua_tlv_receivers(tc_above_bound)
    assert any("0x2000000" in err.lower() for err in errs_tc_above)

    # Length == 0x2000000 is at the boundary (no large buffer allocation; rejected because buffer has only 1 byte)
    len_at_bound = _synth_cs_v3(0x02) + _synth_cs_v3(0x2000000) + b"\x00"
    _, _, _, errs_len_bound = _parse_ua_tlv_receivers(len_at_bound)
    assert not any("exceeds zip 316 maximum" in err.lower() for err in errs_len_bound)

    # Length == 0x2000001 is immediately above 0x2000000
    len_above_bound = _synth_cs_v3(0x02) + _synth_cs_v3(0x2000001) + b"\x00"
    _, _, _, errs_len_above = _parse_ua_tlv_receivers(len_above_bound)
    assert any("0x2000000" in err.lower() for err in errs_len_above)

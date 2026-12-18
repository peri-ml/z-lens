"""Unit tests for zlens.addresses (Base58Check, Bech32, Bech32m, ZIP 316/320 rules)."""

from zlens.addresses import (
    AddressKind,
    Network,
    ValidationDepth,
    validate_zcash_address,
)


def test_official_zip321_testnet_sapling_address():
    # Official Sapling testnet address from ZIP 321 specification examples
    addr = "ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez"
    res = validate_zcash_address(addr)
    assert res.is_valid is True
    assert res.kind == AddressKind.SAPLING
    assert res.network == Network.TESTNET
    assert res.checksum_scheme == "Bech32"
    assert res.checksum_verified is True
    assert res.validation_depth == ValidationDepth.OUTER_ENVELOPE_ONLY
    assert res.is_transparent is False
    assert res.is_shielded_capable is True


def test_official_zip321_testnet_transparent_address():
    # Official Transparent testnet P2PKH address from ZIP 321 specification examples
    addr = "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU"
    res = validate_zcash_address(addr)
    assert res.is_valid is True
    assert res.kind == AddressKind.TRANSPARENT_P2PKH
    assert res.network == Network.TESTNET
    assert res.checksum_scheme == "Base58Check"
    assert res.checksum_verified is True
    assert res.validation_depth == ValidationDepth.COMPLETE_SYNTACTIC
    assert res.is_transparent is True
    assert res.is_shielded_capable is False


def test_official_zip320_mainnet_tex_address():
    # Official TEX address test vector from ZIP 320 specification
    addr = "tex1s2rt77ggv6q989lr49rkgzmh5slsksa9khdgte"
    res = validate_zcash_address(addr)
    assert res.is_valid is True
    assert res.kind == AddressKind.TEX
    assert res.network == Network.MAINNET
    assert res.checksum_scheme == "Bech32m"
    assert res.checksum_verified is True
    assert res.validation_depth == ValidationDepth.COMPLETE_SYNTACTIC
    assert res.is_transparent is True
    assert res.is_shielded_capable is False


def test_checksum_corruption_is_rejected():
    # Corrupt last character of valid Sapling address
    bad_sapling = "ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kex"
    res_s = validate_zcash_address(bad_sapling)
    assert res_s.is_valid is False
    assert res_s.checksum_verified is False

    # Corrupt last character of valid transparent address
    bad_trans = "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpV"
    res_t = validate_zcash_address(bad_trans)
    assert res_t.is_valid is False
    assert res_t.checksum_verified is False


def test_mixed_case_bech32_is_rejected():
    mixed = "Tex1s2rt77ggv6q989lr49rkgzmh5slsksa9khdgte"
    res = validate_zcash_address(mixed)
    assert res.is_valid is False
    assert "mixes uppercase and lowercase" in res.errors[0]


def test_address_summaries_do_not_contain_mojibake():
    from pathlib import Path

    source = Path(__file__).parents[1] / "zlens" / "addresses.py"
    text = source.read_text(encoding="utf-8")
    assert "â" not in text


def test_zip316_rev2_draft_prefix_detection():
    res_zu = validate_zcash_address("zu1exampledraftaddress0000000000000000000000000")
    assert res_zu.is_valid is False
    assert res_zu.kind == AddressKind.UNIFIED_REV2_DRAFT
    assert res_zu.validation_depth == ValidationDepth.UNSUPPORTED_DRAFT

    res_tu = validate_zcash_address("tutest1exampledraftaddress00000000000000000000")
    assert res_tu.is_valid is False
    assert res_tu.kind == AddressKind.UNIFIED_REV2_DRAFT
    assert res_tu.network == Network.TESTNET


def test_empty_and_whitespace_addresses():
    assert validate_zcash_address("").is_valid is False
    assert validate_zcash_address(" tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU").is_valid is False


def test_bech32_input_limit_rejects_before_decode(monkeypatch):
    import zlens.addresses as addresses

    monkeypatch.setattr(addresses, "_MAX_BECH32_ADDRESS_CHARS", 8)
    too_long = validate_zcash_address("u1" + ("q" * 7))
    assert too_long.is_valid is False
    assert "maximum bech32 input length" in too_long.errors[0].lower()
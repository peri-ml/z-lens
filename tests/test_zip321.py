"""Unit tests for zlens.zip321 (ZIP 321 URI parser, validator, and canonical builder)."""

import base64
from decimal import Decimal

from zlens.addresses import Network
from zlens.zip321 import (
    RecipientBuildSpec,
    build_zip321_uri,
    parse_zip321_amount,
    parse_zip321_uri,
)

SAPLING_TEST = "ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez"
TRANSPARENT_TEST = "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU"
TEX_MAIN = "tex1s2rt77ggv6q989lr49rkgzmh5slsksa9khdgte"


def test_official_zip321_single_recipient_with_memo_and_label():
    uri = (
        f"zcash:{SAPLING_TEST}"
        "?amount=1.25"
        "&memo=VGhpcyBpcyBhIHNpbXBsZSBtZW1vLg"
        "&label=Coffee%20Shop"
        "&message=Order%20%2342"
    )
    res = parse_zip321_uri(uri)
    assert res.is_valid is True
    assert res.network == Network.TESTNET
    assert len(res.recipients) == 1
    r0 = res.recipients[0]
    assert r0.amount_zec == Decimal("1.25")
    assert r0.amount_zatoshis == 125_000_000
    assert r0.memo_validation is not None
    assert r0.memo_validation.decoded_text == "This is a simple memo."
    assert r0.label == "Coffee Shop"
    assert r0.message == "Order #42"
    assert not any("unified address" in w.lower() for w in res.warnings)


def test_uppercase_scheme_and_query_only_primary_address():
    # Uppercase ZCASH: scheme and query-only primary address
    uri = f"ZCASH:?address={SAPLING_TEST}&amount=1&memo=VGhpcyBpcyBhIHNpbXBsZSBtZW1vLg"
    res = parse_zip321_uri(uri)
    assert res.is_valid is True
    assert len(res.recipients) == 1
    assert res.recipients[0].index == 0
    assert res.recipients[0].address == SAPLING_TEST
    assert res.total_zatoshis == 100_000_000

    # Both path address and query address= must fail
    dup_primary = f"zcash:{SAPLING_TEST}?address={SAPLING_TEST}&amount=1"
    res_dup = parse_zip321_uri(dup_primary)
    assert res_dup.is_valid is False
    assert any("must not specify both" in e.lower() for e in res_dup.errors)


def test_multi_recipient_and_non_sequential_indices():
    uri = (
        f"zcash:{SAPLING_TEST}?amount=0.12345678&memo=VGhpcyBpcyBhIHNpbXBsZSBtZW1vLg"
        f"&address.2={TRANSPARENT_TEST}&amount.2=2.5&label.2=Hardware%20Vendor"
        f"&address.9999={TRANSPARENT_TEST}&amount.9999=0.5"
    )
    res = parse_zip321_uri(uri)
    assert res.is_valid is True
    assert [r.index for r in res.recipients] == [0, 2, 9999]
    assert res.total_zec == Decimal("3.12345678")
    assert res.total_zatoshis == 312_345_678


def test_parameter_index_and_name_grammar():
    # Reject .0, .01, and 5-digit .12345
    for bad_idx in ["0", "01", "12345"]:
        res = parse_zip321_uri(
            f"zcash:{SAPLING_TEST}?amount=1&address.{bad_idx}={TRANSPARENT_TEST}&amount.{bad_idx}=1"
        )
        assert res.is_valid is False

    # Invalid parameter name starting with digit or containing underscore
    assert parse_zip321_uri(f"zcash:{SAPLING_TEST}?1foo=bar").is_valid is False
    assert parse_zip321_uri(f"zcash:{SAPLING_TEST}?foo_bar=baz").is_valid is False

    # Valid unknown optional parameters WITH and WITHOUT '=' value
    res_opt = parse_zip321_uri(f"zcash:{SAPLING_TEST}?amount=1&custom-flag&x-note=Hello%20World")
    assert res_opt.is_valid is True
    assert len(res_opt.warnings) >= 2


def test_qchar_raw_restrictions_and_percent_escapes():
    # Raw '[' or ']' is forbidden in ZIP 321 qchar without percent-encoding
    res_bracket = parse_zip321_uri(f"zcash:{SAPLING_TEST}?amount=1&label=[Invoice]")
    assert res_bracket.is_valid is False
    assert any("qchar grammar" in e.lower() for e in res_bracket.errors)

    # Percent-encoded '[' and ']' (%5BInvoice%5D) and UTF-8 Cyrillic are valid
    res_encoded = parse_zip321_uri(
        f"zcash:{SAPLING_TEST}?amount=1&label=%5BInvoice%5D&message=%D0%A1%D3%99%D0%BB%D0%B5%D0%BC"
    )
    assert res_encoded.is_valid is True
    assert res_encoded.recipients[0].label == "[Invoice]"
    assert res_encoded.recipients[0].message == "Сәлем"

    # Malformed percent escape (%2G) and invalid UTF-8 (%FF) must fail
    assert parse_zip321_uri(f"zcash:{SAPLING_TEST}?amount=1&label=Bad%2G").is_valid is False
    assert parse_zip321_uri(f"zcash:{SAPLING_TEST}?amount=1&message=%FF").is_valid is False

    # Percent-encoded parameter key or amount must fail
    assert parse_zip321_uri(f"zcash:{SAPLING_TEST}?%61mount=1").is_valid is False
    assert parse_zip321_uri(f"zcash:{SAPLING_TEST}?amount=1%2E5").is_valid is False


def test_amount_grammar_and_leading_zero_robustness():
    assert parse_zip321_amount("0")[0] is None
    assert "application policy" in (parse_zip321_amount("0")[2] or "")
    assert "ZIP 321" in (parse_zip321_amount("0")[2] or "")
    assert parse_zip321_amount("0.00")[0] is None
    assert parse_zip321_amount("001.25") == (Decimal("1.25"), 125_000_000, None)
    assert parse_zip321_amount(("0" * 500) + "1.5") == (Decimal("1.5"), 150_000_000, None)
    assert parse_zip321_amount("0.00000001")[1] == 1
    assert parse_zip321_amount("21000000")[1] == 2_100_000_000_000_000

    for bad in ["0.123456789", ".5", "50.", "+1", "-1", "1,000", "1e-5", "21000001"]:
        dec, zats, err = parse_zip321_amount(bad)
        assert dec is None and zats is None and err is not None


def test_req_asset_validation_conflicts_and_unknown_req():
    # Valid 75-byte version-0 req-asset (1B version 0x00 + 8B amount + 66B AssetId)
    valid_v0_asset = base64.urlsafe_b64encode(b"\x00" + (b"\x01" * 74)).rstrip(b"=").decode("ascii")
    res_v0 = parse_zip321_uri(f"zcash:{SAPLING_TEST}?req-asset={valid_v0_asset}")
    assert res_v0.is_valid is False
    assert any("unsupported feature: req-asset" in e.lower() for e in res_v0.errors)

    # Malformed req-asset (wrong length for version 0)
    bad_v0_asset = base64.urlsafe_b64encode(b"\x00\x01\x02").rstrip(b"=").decode("ascii")
    res_bad_asset = parse_zip321_uri(f"zcash:{SAPLING_TEST}?req-asset={bad_v0_asset}")
    assert res_bad_asset.is_valid is False
    assert any("75 bytes" in e for e in res_bad_asset.errors)

    # Conflict: amount and req-asset at the same recipient index
    res_conflict = parse_zip321_uri(f"zcash:{SAPLING_TEST}?amount=1&req-asset={valid_v0_asset}")
    assert res_conflict.is_valid is False
    assert any("both amount and req-asset" in e.lower() for e in res_conflict.errors)

    # Unknown req-* parameter
    res_unknown_req = parse_zip321_uri(f"zcash:{SAPLING_TEST}?amount=1&req-unknown=1")
    assert res_unknown_req.is_valid is False
    assert any("unknown required parameter" in e.lower() for e in res_unknown_req.errors)


def test_forbids_memo_on_transparent_and_tex_addresses():
    res_t = parse_zip321_uri(f"zcash:{TRANSPARENT_TEST}?amount=1&memo=VGhpcyBpcyBhIHNpbXBsZSBtZW1vLg")
    assert res_t.is_valid is False
    assert any("transparent/tex" in e.lower() for e in res_t.errors)

    res_tex = parse_zip321_uri(f"zcash:{TEX_MAIN}?amount=1&memo=VGhpcyBpcyBhIHNpbXBsZSBtZW1vLg")
    assert res_tex.is_valid is False
    assert any("transparent/tex" in e.lower() for e in res_tex.errors)


def test_whitespace_duplicates_and_mixed_networks():
    assert parse_zip321_uri(f" zcash:{SAPLING_TEST}?amount=1").is_valid is False
    assert parse_zip321_uri(f"zcash:{SAPLING_TEST}?amount=1 ").is_valid is False

    res_dup = parse_zip321_uri(f"zcash:{SAPLING_TEST}?amount=1&amount=2")
    assert res_dup.is_valid is False
    assert any("duplicate" in e.lower() for e in res_dup.errors)

    res_mix = parse_zip321_uri(f"zcash:{SAPLING_TEST}?amount=1&address.1={TEX_MAIN}&amount.1=1")
    assert res_mix.is_valid is False
    assert any("mixes mainnet and testnet" in e.lower() for e in res_mix.errors)


def test_build_zip321_uri_roundtrip_and_strict_validation():
    uri, val = build_zip321_uri(
        [
            RecipientBuildSpec(
                address=SAPLING_TEST,
                amount_zec="3.5",
                memo_text="Рақмет! Invoice #101",
                label="Astana Consulting & Co.",
                message="Q4 Retainer",
            ),
            RecipientBuildSpec(
                address=TRANSPARENT_TEST,
                amount_zec="0.25",
                label="Tax Escrow",
            ),
        ]
    )
    assert uri is not None
    assert uri.startswith(f"zcash:{SAPLING_TEST}?")
    assert "&address.1=" in uri
    assert val.is_valid is True
    assert val.total_zatoshis == 375_000_000
    assert val.recipients[0].memo_validation is not None
    assert val.recipients[0].memo_validation.decoded_text == "Рақмет! Invoice #101"
    assert val.recipients[0].label == "Astana Consulting & Co."

    # Memo overflow rejected directly
    overflow_uri, overflow_val = build_zip321_uri(
        [RecipientBuildSpec(address=SAPLING_TEST, amount_zec="1", memo_text="Ә" * 257)]
    )
    assert overflow_uri is None
    assert overflow_val.is_valid is False

    # Injection attempt via address rejected
    inj_uri, inj_val = build_zip321_uri(
        [RecipientBuildSpec(address=f"{SAPLING_TEST}&amount.1=999", amount_zec="1")]
    )
    assert inj_uri is None
    assert inj_val.is_valid is False

    # Non-string input types rejected cleanly
    bad_type_uri, bad_type_val = build_zip321_uri(
        [RecipientBuildSpec(address=12345, amount_zec=10)]  # type: ignore[arg-type]
    )
    assert bad_type_uri is None
    assert bad_type_val.is_valid is False


def test_sapling_and_transparent_multi_recipient_no_false_ua_warning():
    uri = (
        f"zcash:{SAPLING_TEST}?amount=1.25"
        f"&address.1={TRANSPARENT_TEST}&amount.1=0.05"
    )
    parsed = parse_zip321_uri(uri)
    assert parsed.is_valid is True
    assert not any("unified address" in w.lower() for w in parsed.warnings)


def test_unified_address_outer_envelope_warning_scoped_to_ua(monkeypatch):
    import zlens.zip321 as zip321_mod
    from zlens.addresses import AddressKind, AddressValidationResult, ValidationDepth

    ua_addr = "u1testplaceholderaddress"
    fake_res = AddressValidationResult(
        address=ua_addr,
        is_valid=True,
        kind=AddressKind.UNIFIED_REV0,
        network=Network.TESTNET,
        checksum_scheme="Bech32m",
        checksum_verified=True,
        validation_depth=ValidationDepth.OUTER_ENVELOPE_ONLY,
        is_transparent=False,
        is_shielded_capable=True,
        summary="Synthetic outer-envelope-only UA test result",
    )

    real_validate = zip321_mod.validate_zcash_address

    def _stub_validate(addr: str):
        if addr == ua_addr:
            return fake_res
        return real_validate(addr)

    monkeypatch.setattr(zip321_mod, "validate_zcash_address", _stub_validate)
    parsed = zip321_mod.parse_zip321_uri(f"zcash:{ua_addr}?amount=0.25")
    assert parsed.is_valid is True
    assert any("unified address" in w.lower() for w in parsed.warnings)


def test_sapling_uri_warning_regression():
    res = parse_zip321_uri(
        f"zcash:{SAPLING_TEST}?amount=0.5&address.1={TRANSPARENT_TEST}&amount.1=0.25"
    )
    assert res.is_valid is True
    assert not any("unified address" in w.lower() for w in res.warnings)

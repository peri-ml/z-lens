"""Protocol edge, round-trip, and safety boundary tests for Z-Lens."""

import json
from zlens.__main__ import main
from zlens.addresses import AddressKind, ValidationDepth, validate_zcash_address
from zlens.zip321 import RecipientBuildSpec, build_zip321_uri, parse_zip321_uri

SAPLING_TEST = "ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez"


def test_zip321_build_and_parse_roundtrip():
    uri, built = build_zip321_uri(
        [
            RecipientBuildSpec(
                address=SAPLING_TEST,
                amount_zec="1.25",
                memo_text="Invoice #42",
                label="Demo Shop",
                message="Thank you",
            )
        ]
    )
    assert built.is_valid is True
    assert uri is not None
    reparsed = parse_zip321_uri(uri)
    assert reparsed.is_valid is True
    assert reparsed.total_zatoshis == 125_000_000
    assert reparsed.recipients[0].label == "Demo Shop"
    assert reparsed.recipients[0].message == "Thank you"
    assert reparsed.recipients[0].memo_validation is not None
    assert reparsed.recipients[0].memo_validation.decoded_text == "Invoice #42"


def test_zip321_rejects_fragments_hierarchical_and_unknown_req_params():
    assert not parse_zip321_uri(f"zcash:{SAPLING_TEST}#frag").is_valid
    assert not parse_zip321_uri(f"zcash://{SAPLING_TEST}").is_valid
    assert not parse_zip321_uri(f"zcash:{SAPLING_TEST}?req-custom=abc").is_valid


def test_address_rejects_mixed_case_and_detects_rev2_draft():
    mixed = SAPLING_TEST[:15].upper() + SAPLING_TEST[15:].lower()
    res_mixed = validate_zcash_address(mixed)
    assert res_mixed.is_valid is False

    res_draft = validate_zcash_address("zu1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq")
    assert res_draft.is_valid is False
    assert res_draft.kind == AddressKind.UNIFIED_REV2_DRAFT
    assert res_draft.validation_depth == ValidationDepth.UNSUPPORTED_DRAFT


def test_cli_refuses_mnemonic_and_secret_key(capsys):
    mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    rc = main(["addr", mnemonic])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["is_valid"] is False
    assert mnemonic not in json.dumps(out)

    rc2 = main(["inspect", "secret-extended-key-test1fakekey"])
    assert rc2 == 1
    out2 = json.loads(capsys.readouterr().out)
    assert out2["is_valid"] is False
    assert "secret-extended-key-test1fakekey" not in json.dumps(out2)

"""Unit tests for zlens.privacy (request-surface vs. on-chain posture & pool transition scenarios)."""

from decimal import Decimal

import pytest

from zlens.addresses import (
    AddressKind,
    AddressValidationResult,
    Network,
    ValidationDepth,
)
from zlens.privacy import (
    FindingSeverity,
    PoolEndpoint,
    PrivacyRating,
    analyze_pool_transition,
    analyze_zip321_privacy,
)
from zlens.zip321 import Zip321ParseResult, Zip321Recipient, parse_zip321_uri

SAPLING_TEST = "ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez"
TRANSPARENT_TEST = "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU"
TRANSPARENT_MAIN = "t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs"
TEX_MAIN = "tex1s2rt77ggv6q989lr49rkgzmh5slsksa9khdgte"


def test_invalid_zip321_uri_returns_invalid_request_report():
    parsed = parse_zip321_uri("not_a_valid_uri")
    report = analyze_zip321_privacy(parsed)
    assert report.rating == PrivacyRating.INVALID_REQUEST
    assert report.on_chain_analysis_is_hypothetical is True
    assert report.is_hypothetical is True
    assert not hasattr(report, "score")
    assert report.findings[0].severity == FindingSeverity.HIGH_RISK


def test_confirmed_sapling_request_separates_uri_surface_and_conditional_on_chain():
    uri = (
        f"zcash:{SAPLING_TEST}"
        "?amount=1.25"
        "&memo=VGhpcyBpcyBhIHNpbXBsZSBtZW1vLg"
        "&label=Coffee%20Shop"
        "&message=Order%2042"
    )
    parsed = parse_zip321_uri(uri)
    report = analyze_zip321_privacy(parsed)

    assert report.rating == PrivacyRating.SHIELDED_CAPABLE_REQUEST
    assert report.on_chain_analysis_is_hypothetical is True
    assert any("amount" in item.lower() for item in report.uri_surface_exposed)
    assert any("label" in item.lower() for item in report.uri_surface_exposed)
    assert any("message" in item.lower() for item in report.uri_surface_exposed)
    assert any("base64url" in item.lower() for item in report.uri_surface_exposed)
    assert all(isinstance(f.severity, FindingSeverity) for f in report.findings)
    assert all(f.description == f.detail for f in report.findings)


def test_uri_without_amount_does_not_claim_amounts_exposed():
    uri = f"zcash:{SAPLING_TEST}"
    parsed = parse_zip321_uri(uri)
    report = analyze_zip321_privacy(parsed)

    assert report.rating == PrivacyRating.SHIELDED_CAPABLE_REQUEST
    assert not any("amount" in item.lower() for item in report.uri_surface_exposed)


def test_undecoded_unified_address_is_conditional_not_confirmed_shielded():
    ua_addr = "u1" + ("q" * 70)
    ua_validation = AddressValidationResult(
        address=ua_addr,
        is_valid=True,
        kind=AddressKind.UNIFIED_REV0,
        network=Network.MAINNET,
        checksum_scheme="Bech32m",
        checksum_verified=True,
        validation_depth=ValidationDepth.OUTER_ENVELOPE_ONLY,
        is_transparent=False,
        is_shielded_capable=True,
        summary="Outer envelope only",
    )
    parsed = Zip321ParseResult(
        is_valid=True,
        raw_uri=f"zcash:{ua_addr}",
        network=Network.MAINNET,
        recipients=[
            Zip321Recipient(
                index=0,
                address=ua_addr,
                address_validation=ua_validation,
                amount_zec=None,
                amount_zatoshis=None,
                memo_raw_b64=None,
                memo_validation=None,
                label=None,
                message=None,
            )
        ],
        total_zec=Decimal("0"),
        total_zatoshis=0,
    )
    report = analyze_zip321_privacy(parsed)
    assert report.rating == PrivacyRating.CONDITIONAL_SHIELDED_FLOW
    assert any("unified address" in f.title.lower() for f in report.findings)


def test_mixed_recipient_request_flags_boundary_crossing():
    uri = (
        f"zcash:{SAPLING_TEST}?amount=1.0"
        f"&address.1={TRANSPARENT_TEST}&amount.1=0.25"
    )
    parsed = parse_zip321_uri(uri)
    report = analyze_zip321_privacy(parsed)

    assert report.rating == PrivacyRating.BOUNDARY_CROSSING_FLOW
    assert any(f.severity == FindingSeverity.HIGH_RISK for f in report.findings)


def test_transparent_plus_unclassified_preserves_transparent_exposure_warning():
    t_val = AddressValidationResult(
        address=TRANSPARENT_TEST,
        is_valid=True,
        kind=AddressKind.TRANSPARENT_P2PKH,
        network=Network.TESTNET,
        checksum_scheme="Base58Check",
        checksum_verified=True,
        validation_depth=ValidationDepth.COMPLETE_SYNTACTIC,
        is_transparent=True,
        is_shielded_capable=False,
        summary="Transparent",
    )
    unknown_val = AddressValidationResult(
        address="zfuture1example",
        is_valid=True,
        kind=AddressKind.UNKNOWN,
        network=Network.TESTNET,
        checksum_scheme=None,
        checksum_verified=False,
        validation_depth=ValidationDepth.OUTER_ENVELOPE_ONLY,
        is_transparent=False,
        is_shielded_capable=False,
        summary="Future type",
    )
    parsed = Zip321ParseResult(
        is_valid=True,
        raw_uri="zcash:...",
        network=Network.TESTNET,
        recipients=[
            Zip321Recipient(0, TRANSPARENT_TEST, t_val, Decimal("1"), 100_000_000, None, None, None, None),
            Zip321Recipient(1, "zfuture1example", unknown_val, Decimal("1"), 100_000_000, None, None, None, None),
        ],
        total_zec=Decimal("2"),
        total_zatoshis=200_000_000,
    )
    report = analyze_zip321_privacy(parsed)
    assert report.rating == PrivacyRating.UNSUPPORTED_FLOW
    assert any("transparent" in v.lower() for v in report.hypothetical_on_chain_visible)


def test_transparent_and_tex_requests_report_transparent_exposure():
    parsed_tex = parse_zip321_uri(f"zcash:{TEX_MAIN}?amount=2.0")
    report_tex = analyze_zip321_privacy(parsed_tex)

    assert report_tex.rating == PrivacyRating.TRANSPARENT_EXPOSURE
    assert any("tex" in f.title.lower() for f in report_tex.findings)


def test_pool_transition_rejects_address_formats_as_sender():
    for invalid_sender in (PoolEndpoint.TEX_RECIPIENT, PoolEndpoint.UNIFIED_ADDRESS_TARGET):
        report = analyze_pool_transition(invalid_sender, PoolEndpoint.TRANSPARENT_POOL)
        assert report.rating == PrivacyRating.UNSUPPORTED_FLOW
        assert any("sender" in f.title.lower() for f in report.findings)


def test_pool_transition_shielded_to_tex_explains_two_transactions():
    report = analyze_pool_transition(PoolEndpoint.SHIELDED_ORCHARD, PoolEndpoint.TEX_RECIPIENT)
    assert report.rating == PrivacyRating.BOUNDARY_CROSSING_FLOW
    assert report.on_chain_analysis_is_hypothetical is True
    assert any("first transaction" in v.lower() or "transaction 1" in v.lower() for v in report.hypothetical_on_chain_visible)
    assert any("second transaction" in v.lower() or "transaction 2" in v.lower() for v in report.hypothetical_on_chain_visible)


def test_pool_transition_unified_address_distinguishes_container_from_pool():
    report = analyze_pool_transition(PoolEndpoint.SHIELDED_ORCHARD, PoolEndpoint.UNIFIED_ADDRESS_TARGET)
    assert report.rating == PrivacyRating.CONDITIONAL_SHIELDED_FLOW
    assert any("unified address" in f.title.lower() for f in report.findings)


def test_pool_transition_cross_pool_and_same_pool_shielded():
    same_pool = analyze_pool_transition(PoolEndpoint.SHIELDED_ORCHARD, PoolEndpoint.SHIELDED_ORCHARD)
    assert same_pool.rating == PrivacyRating.CONDITIONAL_SHIELDED_FLOW
    assert any(f.severity == FindingSeverity.GOOD for f in same_pool.findings)

    cross_pool = analyze_pool_transition(PoolEndpoint.SHIELDED_SAPLING, PoolEndpoint.SHIELDED_ORCHARD)
    assert cross_pool.rating == PrivacyRating.BOUNDARY_CROSSING_FLOW
    assert any("turnstile" in f.title.lower() for f in cross_pool.findings)


def test_mixed_ua_is_not_treated_as_transparent_only():
    from zlens.addresses import AddressKind, AddressValidationResult, Network, ValidationDepth
    from zlens.zip321 import Zip321ParseResult, Zip321Recipient

    mixed_addr = AddressValidationResult(
        address="u1fakeorchardandtransparent",
        is_valid=True,
        kind=AddressKind.UNIFIED_REV0,
        network=Network.TESTNET,
        checksum_scheme="Bech32m",
        checksum_verified=True,
        validation_depth=ValidationDepth.F4JUMBLE_AND_TLV,
        is_transparent=True,
        is_shielded_capable=True,
        has_transparent_receiver=True,
        is_transparent_only=False,
        summary="Testnet UA with Orchard + transparent receiver",
    )
    assert mixed_addr.has_transparent_receiver is True
    assert mixed_addr.is_transparent_only is False

    parsed = Zip321ParseResult(
        is_valid=True,
        raw_uri="zcash:u1fakeorchardandtransparent?amount=0.1",
        network=Network.TESTNET,
        recipients=[
            Zip321Recipient(
                index=0,
                address="u1fakeorchardandtransparent",
                address_validation=mixed_addr,
                amount_zec=None,
                amount_zatoshis=None,
                memo_raw_b64=None,
                memo_validation=None,
                label=None,
                message=None,
            )
        ],
        total_zec=0,
        total_zatoshis=0,
    )
    report = analyze_zip321_privacy(parsed)
    assert report.rating == PrivacyRating.BOUNDARY_CROSSING_FLOW
    assert any("transparent receiver" in f.title.lower() for f in report.findings)


@pytest.mark.parametrize(
    ("transparent_address", "network"),
    [
        (TRANSPARENT_TEST, Network.TESTNET),
        (TRANSPARENT_MAIN, Network.MAINNET),
    ],
)
def test_mixed_ua_with_transparent_recipient_reports_cross_pool_risk(
    transparent_address, network
):
    mixed_address = "u1mixedreceiver"
    mixed_validation = AddressValidationResult(
        address=mixed_address,
        is_valid=True,
        kind=AddressKind.UNIFIED_REV0,
        network=network,
        checksum_scheme="Bech32m",
        checksum_verified=True,
        validation_depth=ValidationDepth.F4JUMBLE_AND_TLV,
        is_transparent=True,
        is_shielded_capable=True,
        has_transparent_receiver=True,
        is_transparent_only=False,
        summary="Unified Address with shielded and transparent receivers",
    )
    transparent_validation = AddressValidationResult(
        address=transparent_address,
        is_valid=True,
        kind=AddressKind.TRANSPARENT_P2PKH,
        network=network,
        checksum_scheme="Base58Check",
        checksum_verified=True,
        validation_depth=ValidationDepth.COMPLETE_SYNTACTIC,
        is_transparent=True,
        is_shielded_capable=False,
        summary="Transparent recipient",
    )
    parsed = Zip321ParseResult(
        is_valid=True,
        raw_uri=f"zcash:{mixed_address}?address.1={transparent_address}",
        network=network,
        recipients=[
            Zip321Recipient(
                0, mixed_address, mixed_validation, Decimal("0.1"), 10_000_000,
                None, None, None, None,
            ),
            Zip321Recipient(
                1, transparent_address, transparent_validation, Decimal("0.1"),
                10_000_000, None, None, None, None,
            ),
        ],
        total_zec=Decimal("0.2"),
        total_zatoshis=20_000_000,
    )

    report = analyze_zip321_privacy(parsed)

    assert report.rating == PrivacyRating.BOUNDARY_CROSSING_FLOW
    assert any(f.severity == FindingSeverity.HIGH_RISK for f in report.findings)
    assert any(
        "transparent recipient address" in item.lower()
        for item in report.hypothetical_on_chain_visible
    )
    assert any(
        "embedded transparent unified address" in item.lower()
        for item in report.hypothetical_on_chain_visible
    )


def test_privacy_findings_include_basis_field():
    from zlens.privacy import PoolEndpoint, analyze_pool_transition

    rep = analyze_pool_transition(PoolEndpoint.SHIELDED_ORCHARD, PoolEndpoint.SHIELDED_ORCHARD)
    assert rep.findings
    assert any(f.basis == "protocol" for f in rep.findings)

"""Independent Zcash protocol-vector tests, separate from synthetic tests.

Published sources:
- ZIP 321 examples: https://zips.z.cash/zip-0321
- Vendored ZIP 316 and ZIP 320 vectors: tests/data/README.md

ZIP 320 links an invalid-vector JSON file that is absent from the upstream
repository. The TEX negative cases below are therefore explicit mutations of
published valid vectors, checked against ZIP 320's rejection requirements;
they are not presented as upstream invalid-vector literals.
"""

import json
from pathlib import Path

import pytest

from zlens.addresses import (
    AddressKind,
    Network,
    ValidationDepth,
    f4jumble_inv,
    validate_zcash_address,
)
from zlens.zip321 import parse_zip321_uri

VECTOR_DATA = Path(__file__).parent / "data"


def _load_vectors(filename: str) -> list[list[object]]:
    rows = json.loads((VECTOR_DATA / filename).read_text(encoding="utf-8"))
    return rows[2:]


ZIP321_SAPLING_TEST = (
    "ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59"
    "qgmsnyfska2kez"
)
ZIP321_TRANSPARENT_TEST = "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU"

ZIP321_VALID_URIS = (
    (
        "zcash:"
        + ZIP321_SAPLING_TEST
        + "?amount=1&memo=VGhpcyBpcyBhIHNpbXBsZSBtZW1vLg"
        "&message=Thank%20you%20for%20your%20purchase"
    ),
    (
        "zcash:?address="
        + ZIP321_TRANSPARENT_TEST
        + "&amount=123.456&address.1="
        + ZIP321_SAPLING_TEST
        + "&amount.1=0.789"
        "&memo.1=VGhpcyBpcyBhIHVuaWNvZSBtZW1vIOKcqPCfpoTwn4-G8J-OmQ"
    ),
)

ZIP321_INVALID_URIS = (
    "zcash:?amount=3491405.05201255&address.1="
    + ZIP321_SAPLING_TEST
    + "&amount.1=5740296.87793245",
    "zcash:?address="
    + ZIP321_TRANSPARENT_TEST
    + "&amount=1&amount.1=2&address.2="
    + ZIP321_SAPLING_TEST,
    "zcash:?address.0=" + ZIP321_SAPLING_TEST + "&amount.0=2",
    "zcash:?amount=1.234&amount=2.345&address=" + ZIP321_TRANSPARENT_TEST,
    "zcash:"
    + ZIP321_TRANSPARENT_TEST
    + "?amount=1%30",
    "zcash:"
    + ZIP321_TRANSPARENT_TEST
    + "?%61mount=1",
    "zcash:%74mEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU?amount=1",
    "zcash://"
    + ZIP321_TRANSPARENT_TEST
    + "?amount=1",
)

OFFICIAL_F4JUMBLE_VECTORS = _load_vectors("f4jumble.json")
OFFICIAL_F4JUMBLE_LONG_VECTORS = _load_vectors("f4jumble_long.json")
OFFICIAL_UNIFIED_ADDRESS_VECTORS = _load_vectors("unified_address.json")
OFFICIAL_UNIFIED_ADDRESS_R2_VECTORS = _load_vectors("unified_address_r2.json")
OFFICIAL_TEX_VECTORS = _load_vectors("zip_0320.json")


def _expected_ua_receivers(vector: list[object]) -> list[str]:
    expected = [
        kind
        for value, kind in (
            (vector[0], "p2pkh"),
            (vector[1], "p2sh"),
            (vector[2], "sapling"),
            (vector[3], "orchard"),
        )
        if value is not None
    ]
    if vector[4] is not None:
        expected.append(f"unknown_0x{vector[4]:02x}")
    return expected


@pytest.mark.parametrize("uri", ZIP321_VALID_URIS)
def test_zip321_official_valid_examples(uri: str) -> None:
    result = parse_zip321_uri(uri)

    assert result.is_valid


@pytest.mark.parametrize("uri", ZIP321_INVALID_URIS)
def test_zip321_official_invalid_examples(uri: str) -> None:
    result = parse_zip321_uri(uri)

    assert not result.is_valid
    assert result.errors


def test_zip321_accepts_mainnet_tex_address_from_official_zip320_vector() -> None:
    result = parse_zip321_uri(
        "zcash:tex10wur2u9clts5dcpu2vc6qg93uzyj7cca2xm732?amount=1"
    )

    assert result.is_valid
    assert result.network == Network.MAINNET


@pytest.mark.parametrize(
    ("normal_hex", "jumbled_hex"),
    OFFICIAL_F4JUMBLE_VECTORS,
    ids=lambda value: f"len-{len(value) // 2}" if isinstance(value, str) else None,
)
def test_zip316_official_f4jumble_inverse(
    normal_hex: str, jumbled_hex: str
) -> None:
    assert f4jumble_inv(bytes.fromhex(jumbled_hex)) == bytes.fromhex(normal_hex)


@pytest.mark.parametrize(
    ("length", "jumbled_hash"),
    OFFICIAL_F4JUMBLE_LONG_VECTORS,
    ids=lambda value: f"length-{value}" if isinstance(value, int) else None,
)
@pytest.mark.skip(
    reason=(
        "The upstream long-vector fixture publishes only input length and "
        "BLAKE2b(jumbled), not the bytes required by f4jumble_inv."
    )
)
def test_zip316_official_long_f4jumble_vectors(
    length: int, jumbled_hash: list[int]
) -> None:
    assert length > 0
    assert len(jumbled_hash) == 64


@pytest.mark.parametrize(
    "vector",
    OFFICIAL_UNIFIED_ADDRESS_VECTORS,
    ids=lambda vector: vector[6][:12],
)
def test_zip316_official_unified_address_receiver_decoding(
    vector: list[object],
) -> None:
    address = vector[6]
    result = validate_zcash_address(address)

    assert result.is_valid
    assert result.kind == AddressKind.UNIFIED_REV0
    assert result.network == Network.MAINNET
    assert result.validation_depth == ValidationDepth.F4JUMBLE_AND_TLV
    assert [receiver.kind_name for receiver in result.receivers] == _expected_ua_receivers(
        vector
    )
    assert len(address) > 90


def test_zip316_official_vectors_include_orchard_only_and_transparent_variants() -> None:
    assert any(
        all(vector[index] is None for index in (0, 1, 2, 4))
        and vector[3] is not None
        for vector in OFFICIAL_UNIFIED_ADDRESS_VECTORS
    )
    assert any(
        (vector[0] is not None or vector[1] is not None)
        and vector[3] is not None
        for vector in OFFICIAL_UNIFIED_ADDRESS_VECTORS
    )


@pytest.mark.parametrize(
    "vector",
    OFFICIAL_UNIFIED_ADDRESS_R2_VECTORS,
    ids=lambda vector: vector[6][:12],
)
def test_zip316_official_rev2_vectors_are_explicitly_unsupported(
    vector: list[object],
) -> None:
    result = validate_zcash_address(vector[6])

    assert not result.is_valid
    assert result.kind == AddressKind.UNIFIED_REV2_DRAFT
    assert result.validation_depth == ValidationDepth.UNSUPPORTED_DRAFT
    assert result.errors == [
        "ZIP 316 Revision 2 (Draft) prefixes (zu/tu) are not validated as Active Revision 0 in Z-Lens MVP."
    ]


@pytest.mark.parametrize(
    "vector",
    OFFICIAL_TEX_VECTORS,
    ids=lambda vector: vector[2],
)
def test_zip320_official_valid_tex_vectors(vector: list[object]) -> None:
    address = vector[2]
    result = validate_zcash_address(address)

    assert result.is_valid
    assert result.kind == AddressKind.TEX
    assert result.network == Network.MAINNET
    assert result.checksum_scheme == "Bech32m"
    assert address.startswith("tex1")


@pytest.mark.parametrize(
    "invalid_address",
    (
        OFFICIAL_TEX_VECTORS[0][2][:-1] + "q",
        "tqx" + OFFICIAL_TEX_VECTORS[0][2][3:],
        "T" + OFFICIAL_TEX_VECTORS[0][2][1:],
    ),
)
def test_zip320_rejects_spec_invalid_variants_of_official_vectors(
    invalid_address: str,
) -> None:
    assert not validate_zcash_address(invalid_address).is_valid

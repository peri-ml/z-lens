"""Independent Zcash protocol-vector tests, separate from synthetic tests.

Published sources:
- ZIP 321 examples: https://zips.z.cash/zip-0321
- ZIP 316 F4Jumble and Unified Address vectors:
  https://github.com/zcash/zcash-test-vectors/tree/master/test-vectors/json
- ZIP 320 valid TEX vectors:
  https://github.com/zcash/zcash-test-vectors/blob/master/test-vectors/json/zip_0320.json

ZIP 320 links an invalid-vector JSON file that is absent from the upstream
repository. The TEX negative cases below are therefore explicit mutations of
published valid vectors, checked against ZIP 320's rejection requirements;
they are not presented as upstream invalid-vector literals.
"""

import pytest

from zlens.addresses import (
    AddressKind,
    Network,
    ValidationDepth,
    f4jumble_inv,
    validate_zcash_address,
)
from zlens.zip321 import parse_zip321_uri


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

OFFICIAL_F4JUMBLE_VECTORS = (
    (
        "5d7a8f739a2d9e945b0ce152a8049e294c4d6e66b164939daffa2ef6ee692148"
        "1cdd86b3cc4318d9614fc820905d042b",
        "0304d029141b995da5387c125970673504d6c764d91ea6c082123770c7139ccd"
        "88ee27368cd0c0921a0444c8e5858d22",
    ),
)

OFFICIAL_UNIFIED_ADDRESSES = (
    (
        "u1l8xunezsvhq8fgzfl7404m450nwnd76zshscn6nfys7vyz2ywyh4cc5daaq0c7q2"
        "su5lqfh23sp7fkf3kt27ve5948mzpfdvckzaect2jtte308mkwlycj2u0eac077wu70v"
        "qcetkxf",
        ["p2pkh", "sapling"],
    ),
    (
        "u1pg2aaph7jp8rpf6yhsza25722sg5fcn3vaca6ze27hqjw7jvvhhuxkpcg0ge9xh6"
        "drsgdkda8qjq5chpehkcpxf87rnjryjqwymdheptpvnljqqrjqzjwkc2ma6hcq666kg"
        "wfytxwac8eyex6ndgr6ezte66706e3vaqrd25dzvzkc69kw0jgywtd0cmq52q5lkw6"
        "uh7hyvzjse8ksx",
        ["p2pkh", "sapling", "orchard"],
    ),
)

OFFICIAL_TEX_ADDRESSES = (
    "tex10wur2u9clts5dcpu2vc6qg93uzyj7cca2xm732",
    "tex1rkq7seu3cukjjtusde7q8xnjne93laluyvdxu7",
    "tex1yvvrncc9czsza45pgph67g39shmxywgyvsypwn",
)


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


@pytest.mark.parametrize(("normal_hex", "jumbled_hex"), OFFICIAL_F4JUMBLE_VECTORS)
def test_zip316_official_f4jumble_inverse(normal_hex: str, jumbled_hex: str) -> None:
    assert f4jumble_inv(bytes.fromhex(jumbled_hex)) == bytes.fromhex(normal_hex)


@pytest.mark.parametrize(("address", "expected_receivers"), OFFICIAL_UNIFIED_ADDRESSES)
def test_zip316_official_unified_address_receiver_decoding(
    address: str, expected_receivers: list[str]
) -> None:
    result = validate_zcash_address(address)

    assert result.is_valid
    assert result.kind == AddressKind.UNIFIED_REV0
    assert result.network == Network.MAINNET
    assert result.validation_depth == ValidationDepth.F4JUMBLE_AND_TLV
    assert [receiver.kind_name for receiver in result.receivers] == expected_receivers
    assert len(address) > 90


@pytest.mark.parametrize("address", OFFICIAL_TEX_ADDRESSES)
def test_zip320_official_valid_tex_vectors(address: str) -> None:
    result = validate_zcash_address(address)

    assert result.is_valid
    assert result.kind == AddressKind.TEX
    assert result.network == Network.MAINNET
    assert result.checksum_scheme == "Bech32m"


@pytest.mark.parametrize(
    "invalid_address",
    (
        OFFICIAL_TEX_ADDRESSES[0][:-1] + "q",
        "tqx" + OFFICIAL_TEX_ADDRESSES[0][3:],
        "T" + OFFICIAL_TEX_ADDRESSES[0][1:],
    ),
)
def test_zip320_rejects_spec_invalid_variants_of_official_vectors(
    invalid_address: str,
) -> None:
    assert not validate_zcash_address(invalid_address).is_valid

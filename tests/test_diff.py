"""Tests for the offline CLI invoice-to-URI semantic diff."""

import json

from zlens.__main__ import main
from zlens.zip321 import RecipientBuildSpec, build_zip321_uri

SAPLING_TEST = (
    "ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59"
    "qgmsnyfska2kez"
)
TRANSPARENT_TEST = "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU"


def _build_uri(*recipients: RecipientBuildSpec) -> str:
    uri, parsed = build_zip321_uri(list(recipients))
    assert uri is not None
    assert parsed.is_valid
    return uri


def _expected(address: str, amount: str | None = None, memo: str | None = None) -> str:
    recipient = {"address": address}
    if amount is not None:
        recipient["amount"] = amount
    if memo is not None:
        recipient["memo"] = memo
    return json.dumps({"recipients": [recipient]})


def _run_json_diff(capsys, expected: str, actual: str) -> tuple[int, dict]:
    result = main(
        [
            "diff",
            "--expected",
            expected,
            "--actual",
            actual,
            "--format",
            "json",
        ]
    )
    return result, json.loads(capsys.readouterr().out)


def test_diff_exact_match_from_expected_json_file(tmp_path, capsys):
    expected_file = tmp_path / "invoice.json"
    expected_file.write_text(
        _expected(SAPLING_TEST, "0.25", "Invoice #42"),
        encoding="utf-8",
    )
    actual = _build_uri(
        RecipientBuildSpec(
            address=SAPLING_TEST,
            amount_zec="0.25",
            memo_text="Invoice #42",
        )
    )

    result, report = _run_json_diff(capsys, str(expected_file), actual)

    assert result == 0
    assert report["is_valid"] is True
    assert report["is_match"] is True
    assert report["mismatches"] == []


def test_diff_detects_split_recipient_attack_even_when_total_matches(capsys):
    expected = _expected(SAPLING_TEST, "0.05")
    actual = _build_uri(
        RecipientBuildSpec(address=SAPLING_TEST, amount_zec="0.04"),
        RecipientBuildSpec(address=SAPLING_TEST, amount_zec="0.01"),
    )

    result, report = _run_json_diff(capsys, expected, actual)

    assert result == 2
    mismatch_types = [mismatch["type"] for mismatch in report["mismatches"]]
    assert "amount_mismatch" in mismatch_types
    assert "extra_recipient" in mismatch_types


def test_diff_detects_exact_zatoshi_amount_mismatch(capsys):
    expected = _expected(SAPLING_TEST, "0.05")
    actual = _build_uri(
        RecipientBuildSpec(address=SAPLING_TEST, amount_zec="0.05000001")
    )

    result, report = _run_json_diff(capsys, expected, actual)

    assert result == 2
    mismatch = report["mismatches"][0]
    assert mismatch["type"] == "amount_mismatch"
    assert mismatch["expected_zatoshis"] == 5_000_000
    assert mismatch["actual_zatoshis"] == 5_000_001


def test_diff_detects_stripped_memo(capsys):
    expected = _expected(SAPLING_TEST, "0.25", "Invoice #42")
    actual = _build_uri(
        RecipientBuildSpec(address=SAPLING_TEST, amount_zec="0.25")
    )

    result, report = _run_json_diff(capsys, expected, actual)

    assert result == 2
    assert report["mismatches"] == [{"type": "memo_dropped", "recipient": 1}]


def test_diff_detects_shielded_to_transparent_pool_downgrade(capsys):
    expected = _expected(SAPLING_TEST, "0.1")
    actual = _build_uri(
        RecipientBuildSpec(address=TRANSPARENT_TEST, amount_zec="0.1")
    )

    result, report = _run_json_diff(capsys, expected, actual)

    assert result == 2
    mismatch_types = [mismatch["type"] for mismatch in report["mismatches"]]
    assert "recipient_address_mismatch" in mismatch_types
    assert "pool_downgrade" in mismatch_types
    assert report["actual_privacy"]["rating"] == "transparent_exposure"


def test_diff_reports_swapped_recipient_addresses(capsys):
    expected = json.dumps(
        {
            "recipients": [
                {"address": SAPLING_TEST, "amount": "0.1"},
                {"address": TRANSPARENT_TEST, "amount": "0.2"},
            ]
        }
    )
    actual = _build_uri(
        RecipientBuildSpec(address=TRANSPARENT_TEST, amount_zec="0.1"),
        RecipientBuildSpec(address=SAPLING_TEST, amount_zec="0.2"),
    )

    result, report = _run_json_diff(capsys, expected, actual)

    assert result == 2
    assert report["mismatches"][0]["type"] == "swapped_recipient_addresses"


def test_diff_reports_missing_recipient(capsys):
    expected = json.dumps(
        {
            "recipients": [
                {"address": SAPLING_TEST, "amount": "0.1"},
                {"address": TRANSPARENT_TEST, "amount": "0.2"},
            ]
        }
    )
    actual = _build_uri(
        RecipientBuildSpec(address=SAPLING_TEST, amount_zec="0.1")
    )

    result, report = _run_json_diff(capsys, expected, actual)

    assert result == 2
    assert report["mismatches"] == [
        {
            "type": "missing_recipient",
            "recipient": 2,
            "expected_address": TRANSPARENT_TEST,
        }
    ]


def test_diff_detects_modified_memo(capsys):
    expected = _expected(SAPLING_TEST, "0.25", "Invoice #42")
    actual = _build_uri(
        RecipientBuildSpec(
            address=SAPLING_TEST,
            amount_zec="0.25",
            memo_text="Invoice #43",
        )
    )

    result, report = _run_json_diff(capsys, expected, actual)

    assert result == 2
    assert report["mismatches"][0]["type"] == "memo_mismatch"


def test_diff_text_format_and_invalid_input_exit_code(capsys):
    actual = _build_uri(RecipientBuildSpec(address=SAPLING_TEST))
    expected = _expected(SAPLING_TEST)

    assert main(
        ["diff", "--expected", expected, "--actual", actual, "--format", "text"]
    ) == 0
    assert capsys.readouterr().out.startswith("MATCH\n")

    assert main(["diff", "--expected", "not-json", "--actual", actual]) == 1
    assert capsys.readouterr().out.startswith("INVALID INPUT\n")

    assert main(
        [
            "diff",
            "--expected",
            expected,
            "--actual",
            "not-a-zip321-uri",
            "--format",
            "json",
        ]
    ) == 1
    assert json.loads(capsys.readouterr().out)["is_valid"] is False

    assert main(
        ["diff", "--expected", expected, "--actual", actual, "--format", "yaml"]
    ) == 1
    assert capsys.readouterr().out.startswith("INVALID INPUT\n")

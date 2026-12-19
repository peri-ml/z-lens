"""Unit tests for Z-Lens CLI subcommands (`python -m zlens ...`)."""

import json

from zlens.__main__ import main

SAPLING_TEST = "ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez"


def test_cli_inspect_valid_uri_and_bad_usage(capsys):
    rc_bad = main([])
    assert rc_bad == 2
    err_out = capsys.readouterr().err
    assert "Usage:" in err_out

    uri = f"zcash:{SAPLING_TEST}?amount=1.5&memo=VGhpcyBpcyBhIHNpbXBsZSBtZW1vLg"
    rc_ok = main(["inspect", uri])
    assert rc_ok == 0
    stdout = capsys.readouterr().out
    payload = json.loads(stdout)
    assert payload["is_valid"] is True
    assert payload["network"] == "testnet"
    assert payload["total_zatoshis"] == 150_000_000


def test_cli_inspect_stdin(monkeypatch, capsys):
    uri = f"zcash:{SAPLING_TEST}?amount=0.5"
    monkeypatch.setattr("sys.stdin", type("FakeStdin", (), {"read": lambda self: uri})())
    rc = main(["inspect", "--stdin"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["is_valid"] is True
    assert payload["total_zatoshis"] == 50_000_000


def test_cli_addr_and_memo_commands(capsys):
    rc_addr = main(["addr", SAPLING_TEST])
    assert rc_addr == 0
    addr_out = json.loads(capsys.readouterr().out)
    assert addr_out["is_valid"] is True
    assert addr_out["kind"] == "sapling_shielded"

    rc_enc = main(["memo", "encode", "Hello Zcash"])
    assert rc_enc == 0
    enc_out = json.loads(capsys.readouterr().out)
    assert enc_out["is_valid"] is True
    assert enc_out["encoded_base64url"] == "SGVsbG8gWmNhc2g"

    rc_dec = main(["memo", "decode", enc_out["encoded_base64url"]])
    assert rc_dec == 0
    dec_out = json.loads(capsys.readouterr().out)
    assert dec_out["is_valid"] is True
    assert dec_out["decoded_text"] == "Hello Zcash"


def test_cli_addr_memo_and_build_stdin(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", type("FakeStdin", (), {"read": lambda self: SAPLING_TEST})())
    assert main(["addr", "--stdin"]) == 0
    addr_payload = json.loads(capsys.readouterr().out)
    assert addr_payload["is_valid"] is True

    monkeypatch.setattr("sys.stdin", type("FakeStdin", (), {"read": lambda self: "SGVsbG8gWmNhc2g"})())
    assert main(["memo", "decode", "--stdin"]) == 0
    memo_payload = json.loads(capsys.readouterr().out)
    assert memo_payload["is_valid"] is True
    assert memo_payload["decoded_text"] == "Hello Zcash"

    monkeypatch.setattr("sys.stdin", type("FakeStdin", (), {"read": lambda self: "Hello Zcash\r\n"})())
    assert main(["memo", "encode", "--stdin"]) == 0
    memo_payload = json.loads(capsys.readouterr().out)
    assert memo_payload["is_valid"] is True
    assert memo_payload["encoded_base64url"] == "SGVsbG8gWmNhc2g"

    monkeypatch.setattr("sys.stdin", type("FakeStdin", (), {"read": lambda self: SAPLING_TEST})())
    assert main(["build", "--stdin", "--amount", "0.25"]) == 0
    build_payload = json.loads(capsys.readouterr().out)
    assert build_payload["is_valid"] is True
    assert "amount=0.25" in build_payload["uri"]
    assert build_payload["fiat_estimate"]["is_offline_estimate"] is True
    assert build_payload["fiat_estimate"]["quote_date"] == "2026-12-18"


def test_cli_build_rejects_overflow_amount_without_decimal_exception(capsys):
    rc = main(
        [
            "build",
            SAPLING_TEST,
            "--amount",
            "100000000000000000000",
        ]
    )

    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["is_valid"] is False
    assert "maximum 21,000,000 ZEC supply" in payload["errors"][0]


def test_cli_build_rejects_secret_label_and_message(capsys):
    for option in ("--label", "--message"):
        rc = main(
            [
                "build",
                SAPLING_TEST,
                option,
                "secret-extended-key-test1fakekey",
            ]
        )

        assert rc == 1
        payload = json.loads(capsys.readouterr().out)
        assert payload["is_valid"] is False
        assert "secret" in payload["errors"][0].lower()


def test_cli_rejects_unbounded_rate_with_clean_error(capsys):
    rc = main(
        [
            "build",
            SAPLING_TEST,
            "--amount",
            "1",
            "--zec-usd",
            "1e999999999",
        ]
    )
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["is_valid"] is False
    assert "exponent notation is not accepted" in payload["errors"][0]

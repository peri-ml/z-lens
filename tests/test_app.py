from pathlib import Path

from streamlit.testing.v1 import AppTest


def test_streamlit_app_smoke():
    app_path = Path(__file__).parents[1] / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=15).run()
    assert not at.exception
    assert any(
        caption.value
        == "Offline defaults (2026-12-18): 1 ZEC = $656.34 USD, "
        "1 USD = 464.07 KZT — placeholders, not live market rates."
        for caption in at.caption
    )
    assert any("quote date 2026-12-18" in caption.value for caption in at.caption)
    assert any("embed the full payment URI" in caption.value for caption in at.caption)


def test_custom_rates_do_not_display_default_quote_date():
    app_path = Path(__file__).parents[1] / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=15).run()
    at.text_input[0].set_value("700").run()

    assert not at.exception
    assert not any("2026-12-18" in caption.value for caption in at.caption)


def test_streamlit_rate_error_is_shown_without_crashing():
    app_path = Path(__file__).parents[1] / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=15).run()
    at.text_input[0].set_value("1e999999999")
    at.run()

    assert not at.exception
    assert any("exponent notation is not accepted" in error.value for error in at.error)


def test_secret_in_inspect_tab_does_not_blank_downstream_tabs():
    app_path = Path(__file__).parents[1] / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=15).run()
    at.text_area(key="inspect_uri_input").set_value("secret-extended-key-test1fakekey")
    at.run()

    assert not at.exception
    assert any(
        "Zcash pool-to-pool privacy simulator" in item.value
        for item in at.subheader
    )


def test_secret_in_address_and_memo_tools_does_not_blank_downstream_tabs():
    app_path = Path(__file__).parents[1] / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=15).run()
    address_input = next(
        item
        for item in at.text_input
        if item.label.startswith("Enter any Zcash address")
    )
    address_input.set_value("secret-extended-key-test1fakekey")
    at.run()

    assert not at.exception
    assert any(
        "Zcash pool-to-pool privacy simulator" in item.value
        for item in at.subheader
    )


def test_secret_memos_do_not_blank_downstream_tabs():
    app_path = Path(__file__).parents[1] / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=15).run()
    memo_input = next(
        item for item in at.text_area if item.label.startswith("Plaintext Memo")
    )
    memo_input.set_value("secret-extended-key-test1fakekey")
    at.run()

    assert not at.exception
    assert any(
        "Zcash pool-to-pool privacy simulator" in item.value
        for item in at.subheader
    )


def test_builder_rejects_secret_in_label_and_message():
    app_path = Path(__file__).parents[1] / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=15).run()
    at.text_input(key="build_lbl_0").set_value("secret-extended-key-test1fakekey")
    at.text_input(key="build_msg_0").set_value("secret-extended-key-test1fakekey")
    at.button[2].click().run()

    assert not at.exception
    assert any("Label rejected" in error.value for error in at.error)
    assert any("Message rejected" in error.value for error in at.error)
    assert all(
        "secret-extended-key-test1fakekey" not in code.value
        for code in at.code
    )
    at.radio[0].set_value("Decode Base64URL -> UTF-8/Hex").run()
    encoded_input = next(
        item for item in at.text_input if item.label.startswith("Unpadded Base64URL Memo")
    )
    encoded_input.set_value("secret-extended-key-test1fakekey")
    at.run()

    assert not at.exception
    assert any(
        "Zcash pool-to-pool privacy simulator" in item.value
        for item in at.subheader
    )


def test_qr_failure_shows_generator_error():
    app_path = Path(__file__).parents[1] / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=15).run()
    at.text_input(key="build_lbl_0").set_value("x" * 10_000)
    at.button[2].click().run()

    assert not at.exception
    failure_alerts = [
        alert.value
        for alert in [*at.warning, *at.error]
        if alert.value and "QR generation failed" in alert.value
    ]
    assert failure_alerts


def test_qr_runtime_error_is_surfaced(monkeypatch):
    import qrcode

    def fail_qr_make(self, *args, **kwargs):
        raise RuntimeError("forced QR failure")

    monkeypatch.setattr(qrcode.QRCode, "make", fail_qr_make)
    app_path = Path(__file__).parents[1] / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=15).run()
    at.button[2].click().run()

    assert not at.exception
    assert any(
        warning.value == "QR generation failed (RuntimeError): forced QR failure"
        for warning in at.warning
    )

from pathlib import Path

from streamlit.testing.v1 import AppTest


def test_streamlit_app_smoke():
    app_path = Path(__file__).parents[1] / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=15).run()
    assert not at.exception


def test_streamlit_rate_error_is_shown_without_crashing():
    app_path = Path(__file__).parents[1] / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=15).run()
    at.text_input[0].set_value("1e999999999")
    at.run()

    assert not at.exception
    assert any("exponent notation is not accepted" in error.value for error in at.error)


def test_qr_failure_shows_generator_error():
    app_path = Path(__file__).parents[1] / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=15).run()
    at.text_input(key="build_lbl_0").set_value("x" * 10_000)
    at.button[2].click().run()

    assert not at.exception
    assert any("QR generation failed (ValueError): Invalid version" in warning.value for warning in at.warning)

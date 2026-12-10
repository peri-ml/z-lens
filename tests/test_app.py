from pathlib import Path


def test_streamlit_app_smoke():
    try:
        from streamlit.testing.v1 import AppTest
    except ImportError:
        return

    app_path = Path(__file__).parents[1] / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=15).run()
    assert not at.exception

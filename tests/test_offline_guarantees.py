"""Static guardrails for Z-Lens's offline-only application behavior."""

import ast
from pathlib import Path


ROOT = Path(__file__).parents[1]
NETWORK_MODULES = {
    "aiohttp",
    "http.client",
    "httpx",
    "requests",
    "socket",
    "urllib.request",
    "websocket",
    "websockets",
}
NETWORK_CALLS = {
    "create_connection",
    "getblock",
    "getblockchaininfo",
    "getrawtransaction",
    "sendrawtransaction",
    "sendtoaddress",
    "urlopen",
}


def test_application_sources_have_no_live_network_or_rpc_calls():
    source_files = [ROOT / "app.py", *sorted((ROOT / "zlens").glob("*.py"))]
    for path in source_files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported_modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                imported_modules = [node.module or ""]
            else:
                imported_modules = []
            assert not any(
                module in NETWORK_MODULES
                or any(module.startswith(f"{blocked}.") for blocked in NETWORK_MODULES)
                for module in imported_modules
            ), f"{path.name} imports a network module"

            if isinstance(node, ast.Call):
                func = node.func
                name = func.id if isinstance(func, ast.Name) else (
                    func.attr if isinstance(func, ast.Attribute) else ""
                )
                assert name not in NETWORK_CALLS, (
                    f"{path.name} calls a network or RPC function: {name}"
                )


def test_streamlit_usage_statistics_are_disabled():
    config = (ROOT / ".streamlit" / "config.toml").read_text(encoding="utf-8")

    assert "[browser]" in config
    assert "gatherUsageStats = false" in config


def test_readme_documents_offline_mode_and_ai_assistance():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    assert "Network used: none / offline (formats & heuristics only)" in readme
    assert "GitHub Copilot and Claude" in readme
    assert "Before Build Weekend" in readme
    assert "During Build Weekend" in readme
    assert "4a005c6" in readme
    assert "Demo video:** Pending / Not applicable" in readme
    assert "`0` — exact semantic match" in readme
    assert "`1` — invalid expected specification or actual URI" in readme
    assert "`2` — mismatch or suspected tampering" in readme
    assert "To be added before submission" not in readme

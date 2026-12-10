# Z-Lens

Offline-first Zcash payment URI (**ZIP 321**), address (**ZIP 316 / ZIP 320 / Sapling / Base58Check**), memo, and privacy inspection workbench with both a CLI (`python -m zlens`) and a Streamlit UI (`app.py`).

## Features & Protocol Scope

- **ZIP 321 Payment URIs**: Parses, validates, and builds single- and multi-recipient `zcash:` URIs (`amount`, `memo`, `label`, `message`), rejecting fragments (`#`), hierarchical `zcash://` URIs, and unsupported `req-*` parameters.
- **Address & Receiver Inspection**: Validates Sapling Bech32 (`z...` / `ztestsapling...`), TEX Bech32m (`tex1...` / `textest1...` per ZIP 320), transparent Base58Check (`t1...` / `t2...` / `tm...` / `t3...`), and Unified Addresses (`u1...` / `utest1...` per ZIP 316) with F4Jumble and TLV receiver decoding (`has_transparent_receiver` vs. `is_transparent_only`).
- **Memo Encoding & Decoding**: Handles unpadded Base64URL encoding/decoding and UTF-8 / 512-byte ZIP 321 memo constraints.
- **Privacy & Pool Analysis**: Classifies transparent exposure, ZIP 320 two-transaction deshielding considerations, and wallet-dependent Unified Address receiver selection, tagging findings by `basis` (`protocol`, `spec`, or `app-heuristic`).
- **Secret & Mnemonic Guard**: Refuses inputs resembling recovery seed phrases or secret/viewing keys without echoing sensitive values.
- **Offline Rate & Fiat Estimates**: Converts between ZEC, zatoshis, USD, and KZT using explicit or default offline-configured rates (`is_offline_estimate=True`) with strict ASCII decimal validation to prevent `decimal.Overflow` or underscore/non-ASCII surprises.

## Setup & Tests

```powershell
.\.venv\Scripts\python.exe -m pip install --no-deps -e .
.\.venv\Scripts\python.exe -m pytest -v
```

## CLI Usage

```powershell
.\.venv\Scripts\python.exe -m zlens inspect "zcash:ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez?amount=0.5"
.\.venv\Scripts\python.exe -m zlens inspect --stdin
.\.venv\Scripts\python.exe -m zlens addr --stdin
.\.venv\Scripts\python.exe -m zlens memo encode "Invoice #42"
.\.venv\Scripts\python.exe -m zlens memo decode --stdin
.\.venv\Scripts\python.exe -m zlens build --stdin --amount 0.25
```

## Streamlit Workbench

```powershell
.\.venv\Scripts\streamlit.exe run app.py
```

# Z-Lens

## Project and team

- **Project:** Z-Lens
- **Primary challenge:** Category VI — Developer Tools & Infrastructure
- **Team:** peri-ml — solo developer
- **Project license:** MIT; see [LICENSE](./LICENSE).

## Problem and solution

Z-Lens is for Zcash developers, wallet integrators, merchants, and users who need to inspect or prepare payment links without manually decoding URI parameters or address encodings. It provides a Python CLI and a local Streamlit workbench for validating ZIP 321 payment URIs, inspecting Zcash addresses and Unified Address receivers, reviewing privacy implications, and encoding or decoding memos.

The current workbench includes:

- CLI URI inspection, address validation, memo tools, and ZIP 321 URI generation.
- Streamlit inspection and generation workbench, including multi-recipient payments.
- Offline ZEC/USD/KZT amount conversion using explicitly labeled static demo snapshot defaults.
- QR-code generation for payment URIs.
- Privacy and heuristic wallet-compatibility notes.

For the main workflow, inspect a URI or enter recipient addresses and amounts in the builder, optionally add a shielded memo, validate the resulting ZIP 321 URI, and display its QR code. The tool does not construct or broadcast a transaction.

## Zcash integration or contribution

Z-Lens helps developers and merchants handle the payment formats used by the Zcash ecosystem. It implements parsing or structural checks for ZIP 321 payment URIs and memos, ZIP 316 Revision 0 Unified Addresses and F4Jumble, ZIP 320 TEX addresses, Base58Check transparent addresses, and Bech32/Bech32m Sapling, Unified, and TEX encodings.

The address and URI tools recognize mainnet and testnet formats. They do not connect to either network, query chain state, construct transactions, or broadcast payments.

Network used: none / offline (formats & heuristics only)

Protocol-defined encoding, checksum, URI grammar, and receiver-format rules are distinguished from Z-Lens application behavior and heuristics. A successful result means the input passed the checks Z-Lens implements; it is not a guarantee of wallet behavior, receiver selection, curve-point validity, spendability, or transaction acceptance.

## Privacy boundary

Z-Lens makes no external address, chain, or fiat-rate lookups and sends no address or URI inputs to an external service. A local app keeps session inputs in process memory; anyone with access to the process or screen can see them. A remotely hosted instance is visible to its operator.

Addresses, requested amounts, labels, and messages are plaintext in a ZIP 321 URI and its QR code. A memo is Base64URL-encoded, not encrypted, in the URI, so anyone who sees the URI or QR can decode it. Labels and messages are not written on-chain. Transparent outputs expose destination addresses and amounts publicly. Shielded outputs conceal recipient addresses and amounts from public observers, and memo contents are encrypted in the shielded note.

## Installation and running

**Prerequisites:** Python 3.11 or newer (from `pyproject.toml`) on Windows, macOS, or Linux. The project requires no secrets, API keys, or network-service configuration.

Runtime dependencies declared by the project are Streamlit, `qrcode[pil]`, `base58`, and `mnemonic`. Pytest is the development/test dependency.

Create and install a virtual environment:

```powershell
# Windows PowerShell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e .
```

For testing, install the development extra instead of the runtime-only install above:

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

On macOS or Linux, use the equivalent commands:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e .
# For tests, use this development install instead of the runtime-only install:
.venv/bin/python -m pip install -e ".[dev]"
```

Run the CLI and Streamlit workbench from the repository root:

```powershell
.\.venv\Scripts\python.exe -m zlens --help
.\.venv\Scripts\streamlit.exe run app.py
```

On macOS or Linux, use `.venv/bin/python -m zlens --help` and `.venv/bin/streamlit run app.py`.

To compare a trusted invoice with an untrusted payment URI, provide an expected JSON object or a path to a JSON file:

```json
{
  "recipients": [
    {
      "address": "ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez",
      "amount": "0.25",
      "memo": "Invoice #42"
    }
  ]
}
```

```powershell
.\.venv\Scripts\python.exe -m zlens diff --expected .\invoice.json --actual "zcash:ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez?amount=0.25&memo=SW52b2ljZSAjNDI" --format json
```

The diff compares recipient order, addresses, exact zatoshi amounts, and decoded memos; it is fully offline. Expected amounts are decimal ZEC strings to avoid JSON floating-point ambiguity.

## `zlens diff` exit codes

- `0` — exact semantic match.
- `1` — invalid expected specification or actual URI.
- `2` — mismatch or suspected tampering, including changed, missing, extra, or reordered recipients.

## Testing

Run the complete test suite on Windows:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

On macOS or Linux, run `.venv/bin/python -m pytest -q`. The offline suite includes published ZIP 321 examples, ZIP 316 Unified Address and F4Jumble vectors, published valid ZIP 320 TEX vectors, and CLI regression tests. The ZIP 320 specification links to an invalid-vector JSON file that is absent from the cited upstream repository; ZIP 320 negative cases in this suite are explicitly spec-derived mutations of published valid vectors.

Reproduce the core CLI demonstration in PowerShell:

1. Inspect the published ZIP 321 single-recipient example:

   ```powershell
   .\.venv\Scripts\python.exe -m zlens inspect "zcash:ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez?amount=1&memo=VGhpcyBpcyBhIHNpbXBsZSBtZW1vLg&message=Thank%20you%20for%20your%20purchase"
   ```

2. Build and validate a testnet Sapling payment URI with a memo:

   ```powershell
   .\.venv\Scripts\python.exe -m zlens build --amount 0.25 --currency ZEC --memo "Demo payment" ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez
   ```

3. Run `.\.venv\Scripts\streamlit.exe run app.py` to use the browser workbench and generate a QR code for a validated URI. On macOS or Linux, replace the Windows executable path with `.venv/bin/streamlit`.

## Limitations

- No live wallet integration, chain lookups, transaction construction, or broadcasting. ZIP 321 custom-asset `req-asset` payments are not implemented.
- Unified Address checking is structural: Z-Lens checks the envelope, F4Jumble, and receiver TLV layout, but cannot verify curve points or predict which receiver a wallet will select.
- Wallet-compatibility notes are advisory heuristics, not guarantees of behavior in Zashi, YWallet, Nighthawk, Edge, or other wallets.
- Secret and mnemonic detection is a best-effort heuristic; it cannot identify every sensitive value. Do not treat it as a substitute for avoiding sensitive input.
- The default conversion inputs are **656.34 USD per ZEC** and **464.07 KZT per USD**, labeled with demo date **2026-12-18**. Source/placeholder note: these are static offline demo placeholders; no external source is configured or independently verified, and rates are not fetched or refreshed (zero network/API calls). User-entered rates are also offline and are not independently verified; do not use these estimates for payment decisions.
- A KZT-denominated request is converted into a ZEC amount; it is **not KZT settlement**, and no KZT is sent.
- Z-Lens intentionally rejects `amount=0` as an application policy. This is **not** a ZIP 321 restriction; ZIP 321's amount grammar does not itself prohibit zero.
- QR codes encode the full payment URI. Share them only with intended recipients.

## Existing work & AI assistance

Before Build Weekend, the project had a CLI and Streamlit prototype for ZIP 321 URI building and inspection, Zcash address and memo tools, and privacy analysis. During Build Weekend, the prototype was hardened and extended with additional offline/privacy checks, complete official protocol-vector tests, the invoice-to-URI `diff` command, and CI. The work was contributed by peri-ml as a solo developer.

AI disclosure: GitHub Copilot and Claude assisted with coding and documentation. The developer reviewed the changes and verified them with local tests.

## Project notes

- The declared reused libraries are Streamlit, `qrcode[pil]`, `base58`, and `mnemonic`; pytest is listed as a development dependency.
- The project license is MIT. `pyproject.toml` and `requirements.txt` list dependency names and versions, but do not specify their individual licenses; each dependency's upstream license and notices continue to apply.

## Submitted version & demo

- **Submitted version:** commit `6d624c73dde613068c70f133d12084b486685719`
- **Demo video:** https://t.me/zcashkz/595/1572
- **Testnet verification:** Zcash Testnet on Zingo PC (`0.1 TAZ`, TXID `dcad5f18...1164862b`, memo `zlens-testnet-check-01`)
## Project links

- **Repository:** https://github.com/peri-ml/z-lens
- **Application URL:** Not applicable — runs locally/offline via CLI and Streamlit.

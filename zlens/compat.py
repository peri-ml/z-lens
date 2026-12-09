"""Heuristic wallet-compatibility notes for ZIP 321 payment requests."""

from __future__ import annotations

from zlens.addresses import AddressKind
from zlens.zip321 import Zip321ParseResult


def get_wallet_compatibility_notes(parsed: Zip321ParseResult) -> list[str]:
    """Return heuristic compatibility notes for common Zcash wallets (non-exhaustive)."""
    if not parsed.is_valid or not parsed.recipients:
        return []

    notes: list[str] = []
    if len(parsed.recipients) > 1:
        notes.append(
            "Multi-recipient URI (address.1+): Supported by ZIP 321-capable wallets such as Zashi, "
            "though some wallets or older builds only process the primary recipient."
        )
    if any(r.address_validation.kind == AddressKind.TEX for r in parsed.recipients):
        notes.append(
            "ZIP 320 TEX recipient (tex1...): Requires transparent inputs; wallets funding from shielded "
            "funds must unshield first (two-step flow) and reject memos on TEX outputs."
        )
    if any(r.memo_raw_b64 is not None for r in parsed.recipients):
        notes.append(
            "Memo attached: Only delivered to shielded receivers (Orchard/Sapling); YWallet, Zashi, "
            "and Nighthawk handle shielded memos differently depending on pool selection."
        )
    if any(r.address_validation.kind == AddressKind.UNIFIED_REV0 for r in parsed.recipients):
        notes.append(
            "Unified Address (u1/utest1): Modern wallets (Zashi, YWallet, Edge, Nighthawk) negotiate "
            "supported pools; inspect decoded TLV receivers to confirm shielded vs. transparent entries."
        )
    if not notes:
        notes.append(
            "Standard single-recipient request: Broadly compatible across ZIP 321-supporting Zcash wallets."
        )
    return notes

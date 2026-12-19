"""Zcash Privacy Posture & Pool-Transition Risk Analyzer.

Evaluates metadata exposure and linkability risks while strictly distinguishing:
1. Observed payment-request URI surface exposure (links, QR codes, logs) vs. hypothetical on-chain visibility.
2. Address formats (Unified Address, Sapling, Transparent P2PKH/P2SH, ZIP 320 TEX) vs. Zcash value
   pools (Orchard, Sapling, Transparent).
3. Unified Address validation depth (`F4JUMBLE_AND_TLV` decoded receivers vs.
   `OUTER_ENVELOPE_ONLY` outer-envelope-only checks) and wallet pool selection.
4. Hypothetical pool-to-pool transaction flows (`analyze_pool_transition`), including the
   two-transaction deshielding flow required by ZIP 320 TEX recipients.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from zlens.addresses import AddressKind, ValidationDepth
from zlens.zip321 import Zip321ParseResult


class FindingSeverity(str, Enum):
    GOOD = "good"
    INFO = "info"
    WARNING = "warning"
    HIGH_RISK = "high_risk"


class PrivacyRating(str, Enum):
    SHIELDED_CAPABLE_REQUEST = "shielded_capable_request"
    CONDITIONAL_SHIELDED_FLOW = "conditional_shielded_flow"
    BOUNDARY_CROSSING_FLOW = "boundary_crossing_flow"
    TRANSPARENT_EXPOSURE = "transparent_exposure"
    UNSUPPORTED_FLOW = "unsupported_flow"
    INVALID_REQUEST = "invalid_request"


class PoolEndpoint(str, Enum):
    """Represents a sender funding pool or a recipient address/pool target in a hypothetical flow."""

    SHIELDED_ORCHARD = "shielded_orchard"
    SHIELDED_SAPLING = "shielded_sapling"
    UNIFIED_ADDRESS_TARGET = "unified_address_target"
    TRANSPARENT_POOL = "transparent_pool"
    TEX_RECIPIENT = "tex_recipient"


@dataclass(frozen=True)
class PrivacyFinding:
    severity: FindingSeverity
    title: str
    detail: str
    basis: str = "app-heuristic"

    @property
    def description(self) -> str:
        return self.detail


@dataclass(frozen=True)
class PrivacyAuditReport:
    rating: PrivacyRating
    headline: str
    on_chain_analysis_is_hypothetical: bool = True
    uri_surface_exposed: list[str] = field(default_factory=list)
    hypothetical_on_chain_visible: list[str] = field(default_factory=list)
    hypothetical_on_chain_hidden: list[str] = field(default_factory=list)
    findings: list[PrivacyFinding] = field(default_factory=list)

    @property
    def is_hypothetical(self) -> bool:
        return self.on_chain_analysis_is_hypothetical


_SHIELDED_POOLS = (PoolEndpoint.SHIELDED_ORCHARD, PoolEndpoint.SHIELDED_SAPLING)
_MEMO_LIMIT = "maximum 512 bytes"


def _report(
    rating: PrivacyRating,
    headline: str,
    *,
    uri_exposed: list[str] | None = None,
    visible: list[str] | None = None,
    hidden: list[str] | None = None,
    findings: list[PrivacyFinding] | None = None,
) -> PrivacyAuditReport:
    return PrivacyAuditReport(
        rating=rating,
        headline=headline,
        on_chain_analysis_is_hypothetical=True,
        uri_surface_exposed=list(uri_exposed or ()),
        hypothetical_on_chain_visible=list(visible or ()),
        hypothetical_on_chain_hidden=list(hidden or ()),
        findings=list(findings or ()),
    )


def _ua_receiver_summary(recipient) -> str:
    val = recipient.address_validation
    receivers = getattr(val, "receivers", None) or ()
    if receivers:
        kinds = ", ".join(r.kind_name for r in receivers)
        return f"decoded F4Jumble/TLV receivers [{kinds}]"
    if val.validation_depth == ValidationDepth.F4JUMBLE_AND_TLV:
        return "decoded via F4Jumble/TLV"
    return "checked only at outer Bech32m envelope (internal receivers not decoded)"


def analyze_zip321_privacy(parsed: Zip321ParseResult) -> PrivacyAuditReport:
    """Audit request-surface exposure and hypothetical on-chain posture for a ZIP 321 URI."""
    if not parsed.is_valid or not parsed.recipients:
        return _report(
            PrivacyRating.INVALID_REQUEST,
            "Cannot audit privacy posture: payment request URI failed ZIP 321 validation.",
            findings=[
                PrivacyFinding(
                    severity=FindingSeverity.HIGH_RISK,
                    title="Invalid Payment Request",
                    detail="Resolve all ZIP 321 syntax and protocol errors before evaluating privacy posture.",
                )
            ],
        )

    findings: list[PrivacyFinding] = []
    uri_exposed: list[str] = [
        "All recipient addresses and parameter structure to anyone who views or logs the URI/QR code",
    ]
    if any(r.amount_zec is not None for r in parsed.recipients):
        uri_exposed.append("Requested ZEC amounts are visible in plaintext inside the URI/QR code")

    transparent_recipients = [
        r
        for r in parsed.recipients
        if (
            (
                r.address_validation.is_transparent_only
                if r.address_validation.is_transparent_only is not None
                else bool(r.address_validation.is_transparent and not r.address_validation.is_shielded_capable)
            )
            or r.address_validation.kind == AddressKind.TEX
        )
    ]
    tex_recipients = [
        r for r in parsed.recipients if r.address_validation.kind == AddressKind.TEX
    ]
    mixed_ua_recipients = [
        r
        for r in parsed.recipients
        if r.address_validation.kind == AddressKind.UNIFIED_REV0
        and r.address_validation.has_transparent_receiver is True
        and r.address_validation.is_shielded_capable
    ]
    undecoded_ua_recipients = [
        r
        for r in parsed.recipients
        if r.address_validation.kind == AddressKind.UNIFIED_REV0
        and r.address_validation.validation_depth != ValidationDepth.F4JUMBLE_AND_TLV
    ]
    confirmed_shielded_recipients = [
        r
        for r in parsed.recipients
        if r not in transparent_recipients
        and r not in mixed_ua_recipients
        and r not in undecoded_ua_recipients
        and r.address_validation.is_shielded_capable
    ]

    classified_count = (
        len(transparent_recipients)
        + len(mixed_ua_recipients)
        + len(undecoded_ua_recipients)
        + len(confirmed_shielded_recipients)
    )
    unclassified_count = len(parsed.recipients) - classified_count

    memo_count = sum(1 for r in parsed.recipients if r.memo_raw_b64 is not None)
    label_or_msg_count = sum(
        1 for r in parsed.recipients if (r.label is not None or r.message is not None)
    )

    if label_or_msg_count > 0:
        uri_exposed.append(
            f"Plaintext request metadata (`label` / `message` on {label_or_msg_count} recipient(s)) "
            "is visible in the URI string itself, though never broadcast on-chain"
        )
        findings.append(
            PrivacyFinding(
                severity=FindingSeverity.INFO,
                title="Request-Layer Metadata (`label` / `message`) Present",
                detail=(
                    "ZIP 321 `label` and `message` parameters are local wallet/invoice metadata. "
                    "They are never written to the Zcash blockchain, but anyone who intercepts the URI "
                    "or QR code can read them in plaintext."
                ),
            )
        )

    if memo_count > 0:
        uri_exposed.append(
            f"Unencrypted Base64URL `memo` bytes ({memo_count} recipient(s)) inside the URI link before broadcast"
        )

    if unclassified_count > 0:
        visible = (
            [
                f"Confirmed transparent recipient address(es) and exact ZEC amounts for {len(transparent_recipients)} transparent output(s)"
            ]
            if transparent_recipients
            else []
        )
        findings.append(
            PrivacyFinding(
                severity=FindingSeverity.WARNING,
                title="Unclassified Recipient Address Type",
                detail=(
                    f"{unclassified_count} recipient(s) could not be classified into a known Zcash pool "
                    "or address container; Z-Lens will not assume shielded execution."
                ),
            )
        )
        return _report(
            PrivacyRating.UNSUPPORTED_FLOW,
            "Unsupported Classification -- One or more recipient address types cannot be classified.",
            uri_exposed=uri_exposed,
            visible=visible,
            findings=findings,
        )

    if mixed_ua_recipients and not transparent_recipients:
        visible = [
            "The embedded transparent receiver and exact ZEC amount may become public if the wallet selects it",
            "Shielded receiver details remain hidden if the wallet selects Orchard or Sapling",
        ]
        hidden = [
            f"Encrypted memo payloads ({_MEMO_LIMIT}; supported only if a shielded receiver is selected)",
        ]
        ua_details = "; ".join(_ua_receiver_summary(r) for r in mixed_ua_recipients)
        findings.append(
            PrivacyFinding(
                severity=FindingSeverity.WARNING,
                title="Unified Address Contains a Transparent Receiver",
                detail=(
                    f"{len(mixed_ua_recipients)} decoded Unified Address recipient(s) include both "
                    "shielded and transparent receivers; wallet selection determines the actual on-chain flow."
                ),
                basis="protocol",
            )
        )
        findings.append(
            PrivacyFinding(
                severity=FindingSeverity.INFO,
                title="Unified Address Receiver Selection",
                detail=f"Decoded receiver structure: {ua_details}.",
                basis="protocol",
            )
        )
        return _report(
            PrivacyRating.BOUNDARY_CROSSING_FLOW,
            "Boundary-Crossing Request -- A decoded Unified Address contains an embedded transparent receiver.",
            uri_exposed=uri_exposed,
            visible=visible,
            hidden=hidden,
            findings=findings,
        )

    if not transparent_recipients and not undecoded_ua_recipients and confirmed_shielded_recipients:
        visible = [
            "If funded from a shielded pool: only transaction structure (proofs, nullifiers, note commitments, and miner fee)",
            "If funded from transparent UTXOs: the sender's transparent address(es) and total ZEC entering the shielded pool",
            "Shielded output note structure is observable on-chain; wallet change outputs and transaction splitting vary by wallet and do not hide on-chain note counts.",
        ]
        hidden = [
            "Recipient shielded addresses (encrypted inside Sapling or Unified shielded note ciphertexts)",
            "Individual recipient ZEC amounts when funded from a shielded balance",
            f"Encrypted memo payloads ({_MEMO_LIMIT}; readable only by holders of the recipient viewing key)",
        ]
        findings.append(
            PrivacyFinding(
                severity=FindingSeverity.GOOD,
                title="All Recipients Confirmed Shielded-Capable",
                detail=(
                    "Every listed recipient is confirmed shielded-capable. Actual on-chain privacy still "
                    "depends on funding from a shielded pool and wallet receiver selection."
                ),
            )
        )
        if memo_count > 0:
            findings.append(
                PrivacyFinding(
                    severity=FindingSeverity.GOOD,
                    title=f"Shielded Memo Encryption on Broadcast ({memo_count})",
                    detail=(
                        f"While Base64URL-encoded in the URI string, memo payloads ({_MEMO_LIMIT}) are "
                        "encrypted inside shielded note plaintexts once broadcast on-chain."
                    ),
                )
            )
        if len(parsed.recipients) > 1:
            findings.append(
                PrivacyFinding(
                    severity=FindingSeverity.INFO,
                    title="Multi-Recipient Transaction Construction",
                    detail=(
                        f"This request specifies {len(parsed.recipients)} recipients. Shielded output note "
                        "counts are visible on-chain if bundled into one transaction, while actual wallet "
                        "splitting/change behavior depends on the sending wallet."
                    ),
                )
            )
        return _report(
            PrivacyRating.SHIELDED_CAPABLE_REQUEST,
            "Shielded-Capable Request -- All recipients are confirmed shielded-capable; actual on-chain privacy depends on sender funding and wallet selection.",
            uri_exposed=uri_exposed,
            visible=visible,
            hidden=hidden,
            findings=findings,
        )

    if not transparent_recipients and undecoded_ua_recipients:
        visible = [
            "If paid to shielded receivers from a shielded pool: proofs, nullifiers, note commitments, and miner fee",
            "If a Unified Address only contains a transparent receiver (or wallet falls back to transparent): public output address and exact ZEC amount",
            "If funded from transparent UTXOs: sender transparent address(es) and exact ZEC value entering the selected receiver",
        ]
        hidden = [
            "Recipient shielded addresses (when paid to an Orchard or Sapling receiver inside the Unified Address)",
            f"Encrypted memo payloads ({_MEMO_LIMIT}; supported only when paid to a shielded receiver)",
        ]
        ua_details = "; ".join(_ua_receiver_summary(r) for r in undecoded_ua_recipients)
        findings.append(
            PrivacyFinding(
                severity=FindingSeverity.WARNING,
                title="Unified Address Receiver Selection Depends on Wallet",
                detail=(
                    f"{len(undecoded_ua_recipients)} Unified Address recipient(s) ({ua_details}) may "
                    "bundle Orchard, Sapling, and/or transparent receivers; Z-Lens cannot guarantee which "
                    "pool the sending wallet selects."
                ),
            )
        )
        if memo_count > 0:
            findings.append(
                PrivacyFinding(
                    severity=FindingSeverity.INFO,
                    title=f"Memo Attachment Requires Shielded Receiver ({memo_count})",
                    detail=(
                        f"Encrypted memo payloads ({_MEMO_LIMIT}) can only be delivered if the Unified Address "
                        "includes a shielded receiver (Orchard or Sapling) supported by the sending wallet."
                    ),
                )
            )
        return _report(
            PrivacyRating.CONDITIONAL_SHIELDED_FLOW,
            "Conditional Shielded Request -- Includes Unified Address(es) whose active pool depends on wallet receiver selection.",
            uri_exposed=uri_exposed,
            visible=visible,
            hidden=hidden,
            findings=findings,
        )

    if (
        confirmed_shielded_recipients
        or undecoded_ua_recipients
        or mixed_ua_recipients
    ) and transparent_recipients:
        visible = [
            f"Transparent recipient address(es) (or P2PKH hashes for TEX) and exact ZEC amounts for {len(transparent_recipients)} transparent output(s)",
            "If bundled in a single transaction: shared block/timestamp linking the transparent outputs with the shielded spend",
            "If funded transparently: sender transparent UTXO inputs and exact amounts for every output",
        ]
        if mixed_ua_recipients:
            visible.extend(
                [
                    "Embedded transparent Unified Address receiver(s) and exact ZEC amounts may also become public if selected by the wallet",
                    "Shielded receiver details in mixed Unified Addresses remain hidden if the wallet selects Orchard or Sapling",
                ]
            )
        hidden = [
            "Shielded recipient address(es) for outputs paid to shielded receivers",
            f"Encrypted memo payloads ({_MEMO_LIMIT}) attached to shielded outputs",
        ]
        if mixed_ua_recipients:
            ua_details = "; ".join(
                _ua_receiver_summary(r) for r in mixed_ua_recipients
            )
            findings.extend(
                [
                    PrivacyFinding(
                        severity=FindingSeverity.WARNING,
                        title="Unified Address Contains a Transparent Receiver",
                        detail=(
                            f"{len(mixed_ua_recipients)} decoded Unified Address recipient(s) include both "
                            "shielded and transparent receivers; wallet selection determines the actual on-chain flow."
                        ),
                        basis="protocol",
                    ),
                    PrivacyFinding(
                        severity=FindingSeverity.INFO,
                        title="Unified Address Receiver Selection",
                        detail=f"Decoded receiver structure: {ua_details}.",
                        basis="protocol",
                    ),
                ]
            )
        findings.append(
            PrivacyFinding(
                severity=FindingSeverity.HIGH_RISK,
                title="Cross-Pool Boundary & Correlation Risk",
                detail=(
                    "This request combines transparent-only recipients with shielded/Unified recipients. "
                    "If executed in one transaction (or sequentially in close succession), the public transparent "
                    "amounts and timestamps create correlation heuristics against the shielded activity."
                ),
            )
        )
        if undecoded_ua_recipients:
            ua_details = "; ".join(_ua_receiver_summary(r) for r in undecoded_ua_recipients)
            findings.append(
                PrivacyFinding(
                    severity=FindingSeverity.WARNING,
                    title="Unified Address Receiver Selection Unverified",
                    detail=(
                        f"{len(undecoded_ua_recipients)} Unified Address recipient(s) ({ua_details}); "
                        "actual selected pool depends on the sending wallet."
                    ),
                )
            )
        if tex_recipients:
            findings.append(
                PrivacyFinding(
                    severity=FindingSeverity.WARNING,
                    title="ZIP 320 TEX Two-Transaction Requirement",
                    detail=(
                        f"{len(tex_recipients)} recipient(s) use ZIP 320 TEX addresses (transparent P2PKH "
                        "addresses requiring transparent inputs). Paying a TEX recipient from shielded funds "
                        "requires two transactions: (1) unshielding to an ephemeral transparent address, "
                        "then (2) sending a transparent transaction to the TEX address."
                    ),
                )
            )
        return _report(
            PrivacyRating.BOUNDARY_CROSSING_FLOW,
            "Mixed-Recipient Request -- Combining transparent recipients with shielded/Unified recipients introduces boundary-crossing and correlation risks.",
            uri_exposed=uri_exposed,
            visible=visible,
            hidden=hidden,
            findings=findings,
        )

    visible = [
        "Every recipient's transparent P2PKH/P2SH address (TEX addresses decode to a standard transparent P2PKH hash)",
        "Exact ZEC amount transferred to each recipient",
        "If funded from transparent UTXOs: sender transparent address(es), input UTXO graph, and transparent change outputs",
        "If funded from shielded notes: the exact ZEC amount unshielded into transparent outputs",
    ]
    hidden = [
        "Sender's shielded note history and remaining shielded balance (only if funded via unshielding)",
        "Off-chain wallet metadata (`label` / `message`) not included on-chain",
    ]
    findings.append(
        PrivacyFinding(
            severity=FindingSeverity.HIGH_RISK,
            title="Public Transparent Outputs (No Output Privacy)",
            detail=(
                "All listed recipients are transparent-only. Every recipient address and exact ZEC amount "
                "will be permanently recorded in cleartext on the public Zcash ledger."
            ),
        )
    )
    if tex_recipients:
        findings.append(
            PrivacyFinding(
                severity=FindingSeverity.WARNING,
                title="ZIP 320 TEX Transparent-Source-Only Semantics",
                detail=(
                    "TEX is a Bech32m encoding of a transparent P2PKH address, not a shielded pool. "
                    "Wallets must fund TEX outputs exclusively from transparent inputs -- if paying from "
                    "shielded funds, a compliant wallet must first unshield to an ephemeral transparent "
                    "address in a separate transaction before paying the TEX address."
                ),
            )
        )
    return _report(
        PrivacyRating.TRANSPARENT_EXPOSURE,
        "Transparent Output Exposure -- All recipients require cleartext transparent outputs with publicly visible addresses and exact ZEC amounts.",
        uri_exposed=uri_exposed,
        visible=visible,
        hidden=hidden,
        findings=findings,
    )


def analyze_pool_transition(sender: PoolEndpoint, receiver: PoolEndpoint) -> PrivacyAuditReport:
    """Analyze hypothetical on-chain observability for a sender-pool -> receiver-target flow."""
    if sender in (PoolEndpoint.TEX_RECIPIENT, PoolEndpoint.UNIFIED_ADDRESS_TARGET):
        return _report(
            PrivacyRating.UNSUPPORTED_FLOW,
            f"Invalid Sender Selection -- '{sender.value}' is a recipient address format, not a sender funding value pool.",
            findings=[
                PrivacyFinding(
                    severity=FindingSeverity.HIGH_RISK,
                    title="Address Format Selected as Sender Pool",
                    detail=(
                        "Unified Addresses and ZIP 320 TEX strings are destination address encodings rather "
                        "than Zcash value pools. Select Orchard, Sapling, or Transparent Pool as the sender."
                    ),
                )
            ],
        )

    sender_is_shielded = sender in _SHIELDED_POOLS
    receiver_is_shielded_pool = receiver in _SHIELDED_POOLS

    if receiver == PoolEndpoint.UNIFIED_ADDRESS_TARGET:
        if sender_is_shielded:
            return _report(
                PrivacyRating.CONDITIONAL_SHIELDED_FLOW,
                "Hypothetical Shielded -> Unified Address Flow -- Privacy depends on the receivers inside the Unified Address and wallet pool selection.",
                visible=[
                    "Zero-knowledge proof validity, spent nullifier(s), new note commitment(s), and miner fee",
                    "Any value delta crossing a pool turnstile if the wallet selects a different pool than the sender's",
                    "If the Unified Address only contains a transparent receiver (or wallet falls back to transparent): public output address and exact amount",
                ],
                hidden=[
                    "Sender and receiver shielded addresses (when paid to an Orchard or Sapling receiver)",
                    "Exact transfer amount within the same shielded pool",
                    f"Encrypted memo payload ({_MEMO_LIMIT})",
                ],
                findings=[
                    PrivacyFinding(
                        severity=FindingSeverity.INFO,
                        title="Unified Address Is a Container, Not a Pool (ZIP 316)",
                        detail=(
                            "A Unified Address bundles receivers for one or more pools (such as Orchard, Sapling, "
                            "or Transparent). Modern wallets prefer the highest-privacy receiver supported by both "
                            "sender and Unified Address; Z-Lens inspects decoded receivers when provided and models "
                            "wallet pool selection hypothetically."
                        ),
                    )
                ],
            )

        return _report(
            PrivacyRating.BOUNDARY_CROSSING_FLOW,
            "Hypothetical Transparent -> Unified Address Flow -- Public UTXO inputs and entry amount are visible on-chain.",
            visible=[
                "Sender transparent address(es), spent UTXOs, and any transparent change output",
                "Exact ZEC amount entering the selected receiver pool",
            ],
            hidden=[
                "Destination shielded receiver address (if the wallet selects an Orchard or Sapling receiver)",
                f"Encrypted memo payload ({_MEMO_LIMIT}; when sent to a shielded receiver)",
            ],
            findings=[
                PrivacyFinding(
                    severity=FindingSeverity.WARNING,
                    title="Public Funding Boundary",
                    detail=(
                        "Funding from a transparent UTXO exposes the sender address and exact ZEC amount "
                        "entering the destination receiver, even when the Unified Address uses a shielded receiver."
                    ),
                )
            ],
        )

    if sender_is_shielded and receiver_is_shielded_pool:
        cross_pool = sender != receiver
        visible = [
            "Zero-knowledge proof validity, spent note nullifier(s), new note commitment(s), and miner fee",
            "Shielded input spend count and shielded output note structure",
        ]
        hidden = [
            "Sender and receiver shielded payment addresses",
            "Exact transfer amount within a single shielded pool",
            f"Encrypted memo field ({_MEMO_LIMIT}; accessible only via viewing key)",
        ]
        findings = [
            PrivacyFinding(
                severity=FindingSeverity.GOOD,
                title="End-to-End Shielded Note Transfer",
                basis="protocol",
                detail=(
                    "Addresses, note values, and encrypted memos are protected by Zcash zero-knowledge proofs "
                    "and note ciphertext encryption."
                ),
            )
        ]
        if cross_pool:
            visible.append("Net ZEC value crossing the Sapling <-> Orchard turnstile (visible at the pool boundary)")
            findings.append(
                PrivacyFinding(
                    severity=FindingSeverity.WARNING,
                    title="Cross-Pool Turnstile Value Visibility",
                    detail=(
                        "Transferring between Sapling and Orchard reveals the net ZEC amount crossing the "
                        "protocol turnstile between pools, although sender and receiver addresses remain encrypted."
                    ),
                )
            )
        return _report(
            PrivacyRating.BOUNDARY_CROSSING_FLOW if cross_pool else PrivacyRating.CONDITIONAL_SHIELDED_FLOW,
            "Hypothetical Shielded -> Shielded Flow -- Addresses and memos remain encrypted; transaction structure and fees remain observable.",
            visible=visible,
            hidden=hidden,
            findings=findings,
        )

    if sender == PoolEndpoint.TRANSPARENT_POOL and receiver_is_shielded_pool:
        return _report(
            PrivacyRating.BOUNDARY_CROSSING_FLOW,
            "Hypothetical Transparent -> Shielded Flow (Shielding) -- Funding UTXOs and shielded entry amount are public; destination address is encrypted.",
            visible=[
                "Sender transparent address(es), input UTXO history, and transparent change outputs",
                "Exact ZEC amount entering the destination shielded pool",
                "Miner fee and shielded output note structure",
            ],
            hidden=[
                "Destination shielded address (Orchard or Sapling)",
                f"Encrypted memo payload ({_MEMO_LIMIT})",
                "Subsequent shielded-to-shielded hops after shielding",
            ],
            findings=[
                PrivacyFinding(
                    severity=FindingSeverity.WARNING,
                    title="Public Shielding Boundary",
                    detail=(
                        "An observer can see the transparent sender and exact ZEC amount entering the "
                        "shielded pool, which can enable timing/amount correlation if immediately unshielded."
                    ),
                ),
                PrivacyFinding(
                    severity=FindingSeverity.GOOD,
                    title="Prevents Direct Output Address Disclosure",
                    detail="The recipient's shielded address and encrypted memo are not revealed on-chain.",
                ),
            ],
        )

    if sender_is_shielded and receiver == PoolEndpoint.TEX_RECIPIENT:
        return _report(
            PrivacyRating.BOUNDARY_CROSSING_FLOW,
            "Hypothetical Shielded -> ZIP 320 TEX Flow -- Requires two separate transactions via an ephemeral transparent address.",
            visible=[
                "First transaction (Unshielding): exact ZEC amount exiting the shielded pool into an ephemeral transparent address",
                "Second transaction (Transparent Transfer): ephemeral transparent input, destination TEX P2PKH hash, and exact ZEC amount",
                "Timing and exact-amount link between the first transaction and second transaction",
            ],
            hidden=[
                "Your underlying shielded address and remaining shielded balance",
                "Prior shielded transaction history",
            ],
            findings=[
                PrivacyFinding(
                    severity=FindingSeverity.WARNING,
                    title="ZIP 320 Two-Transaction Deshielding Requirement",
                    basis="spec",
                    detail=(
                        "ZIP 320 TEX addresses decode to a standard transparent P2PKH address and require "
                        "transparent-only inputs. A compliant wallet cannot spend shielded notes directly to a "
                        "TEX address; it must first unshield to a fresh transparent address (first transaction) and then "
                        "broadcast a transparent transfer to the TEX address (second transaction)."
                    ),
                ),
                PrivacyFinding(
                    severity=FindingSeverity.HIGH_RISK,
                    title="Memos Forbidden on TEX Outputs",
                    detail="Because the final output is a transparent P2PKH script, no encrypted memo can be attached.",
                ),
            ],
        )

    if sender_is_shielded and receiver == PoolEndpoint.TRANSPARENT_POOL:
        return _report(
            PrivacyRating.BOUNDARY_CROSSING_FLOW,
            "Hypothetical Shielded -> Transparent Flow (Unshielding) -- Recipient address and unshielded ZEC amount are public.",
            visible=[
                "Destination transparent address (t1 P2PKH or t3 P2SH)",
                "Exact ZEC amount exiting the shielded pool",
                "Miner fee and shielded spend nullifier(s)",
            ],
            hidden=[
                "Sender shielded address and unspent shielded note values",
                "Prior shielded-to-shielded transaction graph",
            ],
            findings=[
                PrivacyFinding(
                    severity=FindingSeverity.WARNING,
                    title="Public Exit Amount & Recipient",
                    detail=(
                        "While the sender's shielded address is not disclosed, the recipient's transparent "
                        "address and exact ZEC payout are publicly visible on-chain."
                    ),
                )
            ],
        )

    return _report(
        PrivacyRating.TRANSPARENT_EXPOSURE,
        "Hypothetical Transparent -> Transparent/TEX Flow -- Sender, recipient, change outputs, and exact ZEC amounts are publicly visible on-chain.",
        visible=[
            "Sender transparent address(es) and spent UTXO graph",
            "Recipient transparent address (or underlying P2PKH hash for ZIP 320 TEX)",
            "Exact ZEC transfer amount, transparent change outputs, and miner fee",
        ],
        hidden=[
            "Off-chain identity or local wallet labels not broadcast to the network",
        ],
        findings=[
            PrivacyFinding(
                severity=FindingSeverity.HIGH_RISK,
                title="Public UTXO Graph Exposure",
                detail=(
                    "Transparent-to-transparent transfers expose inputs, outputs, and exact ZEC values "
                    "on the public ledger with no zero-knowledge shielding."
                ),
            )
        ],
    )

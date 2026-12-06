"""Zcash Privacy Posture & Pool-Transition Risk Analyzer.

Evaluates metadata exposure and linkability risks while strictly distinguishing:
1. Observed payment-request URI surface exposure (links, QR codes, logs) vs. hypothetical on-chain visibility.
2. Address formats (Unified Address, Sapling, Transparent P2PKH/P2SH, ZIP 320 TEX) vs. Zcash value
   pools (Orchard, Sapling, Transparent).
3. Undecoded Unified Address envelopes (`ValidationDepth.OUTER_ENVELOPE_ONLY`) whose internal receiver
   composition is unknown without ZIP 316 F4Jumble/TLV decoding.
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


def analyze_zip321_privacy(parsed: Zip321ParseResult) -> PrivacyAuditReport:
    """Audit request-surface exposure and hypothetical on-chain posture for a ZIP 321 URI.

    Note: A ZIP 321 URI specifies recipient addresses and requested parameters, not an observed
    on-chain transaction. Actual on-chain privacy depends on the sender's funding pool, Unified
    Address receiver composition/selection, and wallet transaction construction.
    """
    if not parsed.is_valid or not parsed.recipients:
        return PrivacyAuditReport(
            rating=PrivacyRating.INVALID_REQUEST,
            headline="Cannot audit privacy posture: payment request URI failed ZIP 321 validation.",
            on_chain_analysis_is_hypothetical=True,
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

    on_chain_visible: list[str] = []
    on_chain_hidden: list[str] = []

    transparent_recipients = [
        r
        for r in parsed.recipients
        if r.address_validation.is_transparent or r.address_validation.kind == AddressKind.TEX
    ]
    tex_recipients = [
        r for r in parsed.recipients if r.address_validation.kind == AddressKind.TEX
    ]
    undecoded_unified_recipients = [
        r
        for r in parsed.recipients
        if r.address_validation.kind == AddressKind.UNIFIED_REV0
        and r.address_validation.validation_depth == ValidationDepth.OUTER_ENVELOPE_ONLY
    ]
    confirmed_shielded_recipients = [
        r
        for r in parsed.recipients
        if r not in transparent_recipients
        and r not in undecoded_unified_recipients
        and r.address_validation.is_shielded_capable
    ]

    classified_count = (
        len(transparent_recipients)
        + len(undecoded_unified_recipients)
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
        if transparent_recipients:
            on_chain_visible.append(
                f"Confirmed transparent recipient address(es) and exact ZEC amounts for {len(transparent_recipients)} transparent output(s)"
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
        return PrivacyAuditReport(
            rating=PrivacyRating.UNSUPPORTED_FLOW,
            headline="Unsupported Classification — One or more recipient address types cannot be classified.",
            on_chain_analysis_is_hypothetical=True,
            uri_surface_exposed=uri_exposed,
            hypothetical_on_chain_visible=on_chain_visible,
            findings=findings,
        )

    # Case 1: Only confirmed Sapling recipients (no transparent, no undecoded Unified Addresses)
    if not transparent_recipients and not undecoded_unified_recipients and confirmed_shielded_recipients:
        on_chain_visible.extend(
            [
                "If funded from a shielded pool: only transaction structure (proofs, nullifiers, note commitments, and miner fee)",
                "If funded from transparent UTXOs: the sender's transparent address(es) and total ZEC entering the shielded pool",
                "Shielded output note structure is observable on-chain, though wallet change outputs and transaction construction prevent directly inferring the original request's recipient count",
            ]
        )
        on_chain_hidden.extend(
            [
                "Recipient shielded addresses (encrypted inside Sapling note ciphertexts)",
                "Individual recipient ZEC amounts when funded from a shielded balance",
                "Encrypted memo payloads (maximum 512 bytes; readable only by holders of the recipient viewing key)",
            ]
        )

        findings.append(
            PrivacyFinding(
                severity=FindingSeverity.GOOD,
                title="All Recipients Confirmed Shielded-Capable (Sapling)",
                detail=(
                    "Every listed recipient is a confirmed Sapling shielded address. Actual on-chain privacy "
                    "still depends on the sender funding the payment from a shielded pool rather than public UTXOs."
                ),
            )
        )

        if memo_count > 0:
            findings.append(
                PrivacyFinding(
                    severity=FindingSeverity.GOOD,
                    title=f"Shielded Memo Encryption on Broadcast ({memo_count})",
                    detail=(
                        "While Base64URL-encoded in the URI string, memo payloads (maximum 512 bytes) are "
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
                        f"This request specifies {len(parsed.recipients)} recipients. While shielded output note "
                        "counts are visible on-chain if bundled into one transaction, wallet-generated change "
                        "outputs and multi-transaction splitting prevent observers from directly reading the original recipient count."
                    ),
                )
            )

        return PrivacyAuditReport(
            rating=PrivacyRating.SHIELDED_CAPABLE_REQUEST,
            headline=(
                "Shielded-Capable Request — All recipients are confirmed Sapling shielded addresses; "
                "actual on-chain privacy depends on shielded sender funding."
            ),
            on_chain_analysis_is_hypothetical=True,
            uri_surface_exposed=uri_exposed,
            hypothetical_on_chain_visible=on_chain_visible,
            hypothetical_on_chain_hidden=on_chain_hidden,
            findings=findings,
        )

    # Case 2: Contains undecoded Unified Address(es) and no confirmed transparent recipients
    if not transparent_recipients and undecoded_unified_recipients:
        on_chain_visible.extend(
            [
                "If paid to shielded receivers from a shielded pool: proofs, nullifiers, note commitments, and miner fee",
                "If a Unified Address only contains a transparent receiver (or wallet falls back to transparent): public output address and exact ZEC amount",
                "If funded from transparent UTXOs: sender transparent address(es) and exact ZEC value entering the selected receiver",
            ]
        )
        on_chain_hidden.extend(
            [
                "Recipient shielded addresses (when paid to an Orchard or Sapling receiver inside the Unified Address)",
                "Encrypted memo payloads (maximum 512 bytes; supported only when paid to a shielded receiver)",
            ]
        )

        findings.append(
            PrivacyFinding(
                severity=FindingSeverity.WARNING,
                title="Unified Address Receiver Composition Unknown (Outer Envelope Only)",
                detail=(
                    f"{len(undecoded_unified_recipients)} recipient(s) use ZIP 316 Unified Addresses whose outer "
                    "Bech32m checksum passed, but internal receivers were not decoded via F4Jumble/TLV. Because a "
                    "Unified Address can contain Orchard, Sapling, and/or transparent receivers, Z-Lens cannot "
                    "confirm shielded execution without decoding the receiver list."
                ),
            )
        )

        if memo_count > 0:
            findings.append(
                PrivacyFinding(
                    severity=FindingSeverity.INFO,
                    title=f"Memo Attachment Requires Shielded Receiver ({memo_count})",
                    detail=(
                        "Encrypted memo payloads (maximum 512 bytes) can only be delivered if the Unified Address "
                        "includes a shielded receiver (Orchard or Sapling) supported by the sending wallet."
                    ),
                )
            )

        return PrivacyAuditReport(
            rating=PrivacyRating.CONDITIONAL_SHIELDED_FLOW,
            headline=(
                "Conditional Shielded Request — Includes Unified Address(es) with unverified internal "
                "receiver composition; shielded execution is not guaranteed."
            ),
            on_chain_analysis_is_hypothetical=True,
            uri_surface_exposed=uri_exposed,
            hypothetical_on_chain_visible=on_chain_visible,
            hypothetical_on_chain_hidden=on_chain_hidden,
            findings=findings,
        )

    # Case 3: Mixed Shielded/Unified + Confirmed Transparent / TEX recipients
    if (confirmed_shielded_recipients or undecoded_unified_recipients) and transparent_recipients:
        on_chain_visible.extend(
            [
                f"Transparent recipient address(es) (or P2PKH hashes for TEX) and exact ZEC amounts for {len(transparent_recipients)} output(s)",
                "If bundled in a single transaction: shared block/timestamp linking the transparent outputs with the shielded spend",
                "If funded transparently: sender transparent UTXO inputs and exact amounts for every output",
            ]
        )
        on_chain_hidden.extend(
            [
                "Shielded recipient address(es) for outputs paid to shielded receivers",
                "Encrypted memo payloads (maximum 512 bytes) attached to shielded outputs",
            ]
        )

        findings.append(
            PrivacyFinding(
                severity=FindingSeverity.HIGH_RISK,
                title="Cross-Pool Boundary & Correlation Risk",
                detail=(
                    "This request combines transparent-only recipients with Sapling/Unified recipients. "
                    "If executed in one transaction (or sequentially in close succession), the public transparent "
                    "amounts and timestamps create correlation heuristics against the shielded activity."
                ),
            )
        )

        if undecoded_unified_recipients:
            findings.append(
                PrivacyFinding(
                    severity=FindingSeverity.WARNING,
                    title="Unified Address Receiver Composition Unknown",
                    detail=(
                        f"{len(undecoded_unified_recipients)} recipient(s) are Unified Addresses whose internal "
                        "receivers were not decoded via F4Jumble/TLV; receiver composition cannot be confirmed."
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

        return PrivacyAuditReport(
            rating=PrivacyRating.BOUNDARY_CROSSING_FLOW,
            headline=(
                "Mixed-Recipient Request — Combining transparent recipients with Sapling/Unified recipients "
                "introduces boundary-crossing and timing/amount correlation risks."
            ),
            on_chain_analysis_is_hypothetical=True,
            uri_surface_exposed=uri_exposed,
            hypothetical_on_chain_visible=on_chain_visible,
            hypothetical_on_chain_hidden=on_chain_hidden,
            findings=findings,
        )

    # Case 4: 100% Transparent (t1/t3/tm/t2 or ZIP 320 TEX)
    on_chain_visible.extend(
        [
            "Every recipient's transparent P2PKH/P2SH address (TEX addresses decode to a standard transparent P2PKH hash)",
            "Exact ZEC amount transferred to each recipient",
            "If funded from transparent UTXOs: sender transparent address(es), input UTXO graph, and transparent change outputs",
            "If funded from shielded notes: the exact ZEC amount unshielded into transparent outputs",
        ]
    )
    on_chain_hidden.extend(
        [
            "Sender's shielded note history and remaining shielded balance (only if funded via unshielding)",
            "Off-chain wallet metadata (`label` / `message`) not included on-chain",
        ]
    )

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
                    "Wallets must fund TEX outputs exclusively from transparent inputs—if paying from "
                    "shielded funds, a compliant wallet must first unshield to an ephemeral transparent "
                    "address in a separate transaction before paying the TEX address."
                ),
            )
        )

    return PrivacyAuditReport(
        rating=PrivacyRating.TRANSPARENT_EXPOSURE,
        headline=(
            "Transparent Output Exposure — All recipients require cleartext transparent outputs "
            "with publicly visible addresses and exact ZEC amounts."
        ),
        on_chain_analysis_is_hypothetical=True,
        uri_surface_exposed=uri_exposed,
        hypothetical_on_chain_visible=on_chain_visible,
        hypothetical_on_chain_hidden=on_chain_hidden,
        findings=findings,
    )


def analyze_pool_transition(sender: PoolEndpoint, receiver: PoolEndpoint) -> PrivacyAuditReport:
    """Analyze hypothetical on-chain observability for a sender-pool -> receiver-target flow."""
    if sender in (PoolEndpoint.TEX_RECIPIENT, PoolEndpoint.UNIFIED_ADDRESS_TARGET):
        return PrivacyAuditReport(
            rating=PrivacyRating.UNSUPPORTED_FLOW,
            headline=(
                f"Invalid Sender Selection — '{sender.value}' is a recipient address format, "
                "not a sender funding value pool."
            ),
            on_chain_analysis_is_hypothetical=True,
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

    sender_is_shielded = sender in (PoolEndpoint.SHIELDED_ORCHARD, PoolEndpoint.SHIELDED_SAPLING)
    receiver_is_shielded_pool = receiver in (
        PoolEndpoint.SHIELDED_ORCHARD,
        PoolEndpoint.SHIELDED_SAPLING,
    )

    # 1. Unified Address recipient (container rather than single guaranteed pool)
    if receiver == PoolEndpoint.UNIFIED_ADDRESS_TARGET:
        if sender_is_shielded:
            return PrivacyAuditReport(
                rating=PrivacyRating.CONDITIONAL_SHIELDED_FLOW,
                headline=(
                    "Hypothetical Shielded → Unified Address Flow — Privacy depends on the receivers "
                    "inside the Unified Address and wallet pool selection."
                ),
                on_chain_analysis_is_hypothetical=True,
                hypothetical_on_chain_visible=[
                    "Zero-knowledge proof validity, spent nullifier(s), new note commitment(s), and miner fee",
                    "Any value delta crossing a pool turnstile if the wallet selects a different pool than the sender's",
                    "If the Unified Address only contains a transparent receiver (or wallet falls back to transparent): public output address and exact amount",
                ],
                hypothetical_on_chain_hidden=[
                    "Sender and receiver shielded addresses (when paid to an Orchard or Sapling receiver)",
                    "Exact transfer amount within the same shielded pool",
                    "Encrypted memo payload (maximum 512 bytes)",
                ],
                findings=[
                    PrivacyFinding(
                        severity=FindingSeverity.INFO,
                        title="Unified Address Is a Container, Not a Pool (ZIP 316)",
                        detail=(
                            "A Unified Address bundles receivers for one or more pools (such as Orchard, Sapling, "
                            "or Transparent). Modern wallets prefer the highest-privacy receiver supported by both "
                            "sender and Unified Address, but Z-Lens cannot verify internal receivers without F4Jumble decoding."
                        ),
                    )
                ],
            )

        return PrivacyAuditReport(
            rating=PrivacyRating.BOUNDARY_CROSSING_FLOW,
            headline=(
                "Hypothetical Transparent → Unified Address Flow — Public UTXO inputs and entry "
                "amount are visible on-chain."
            ),
            on_chain_analysis_is_hypothetical=True,
            hypothetical_on_chain_visible=[
                "Sender transparent address(es), spent UTXOs, and any transparent change output",
                "Exact ZEC amount entering the selected receiver pool",
            ],
            hypothetical_on_chain_hidden=[
                "Destination shielded receiver address (if the wallet selects an Orchard or Sapling receiver)",
                "Encrypted memo payload (maximum 512 bytes; when sent to a shielded receiver)",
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

    # 2. Shielded Pool -> Shielded Pool (Orchard / Sapling)
    if sender_is_shielded and receiver_is_shielded_pool:
        cross_pool = sender != receiver
        visible = [
            "Zero-knowledge proof validity, spent note nullifier(s), new note commitment(s), and miner fee",
            "Shielded input spend count and shielded output note structure",
        ]
        hidden = [
            "Sender and receiver shielded payment addresses",
            "Exact transfer amount within a single shielded pool",
            "Encrypted memo field (maximum 512 bytes; accessible only via viewing key)",
        ]
        findings = [
            PrivacyFinding(
                severity=FindingSeverity.GOOD,
                title="End-to-End Shielded Note Transfer",
                detail=(
                    "Addresses, note values, and encrypted memos are protected by Zcash zero-knowledge proofs "
                    "and note ciphertext encryption."
                ),
            )
        ]

        if cross_pool:
            visible.append(
                "Net ZEC value crossing the Sapling ↔ Orchard turnstile (visible at the pool boundary)"
            )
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

        return PrivacyAuditReport(
            rating=(
                PrivacyRating.BOUNDARY_CROSSING_FLOW
                if cross_pool
                else PrivacyRating.CONDITIONAL_SHIELDED_FLOW
            ),
            headline=(
                "Hypothetical Shielded → Shielded Flow — Addresses and memos remain encrypted; "
                "transaction structure and fees remain observable."
            ),
            on_chain_analysis_is_hypothetical=True,
            hypothetical_on_chain_visible=visible,
            hypothetical_on_chain_hidden=hidden,
            findings=findings,
        )

    # 3. Transparent Pool -> Shielded Pool (Shielding)
    if sender == PoolEndpoint.TRANSPARENT_POOL and receiver_is_shielded_pool:
        return PrivacyAuditReport(
            rating=PrivacyRating.BOUNDARY_CROSSING_FLOW,
            headline=(
                "Hypothetical Transparent → Shielded Flow (Shielding) — Funding UTXOs and shielded "
                "entry amount are public; destination address is encrypted."
            ),
            on_chain_analysis_is_hypothetical=True,
            hypothetical_on_chain_visible=[
                "Sender transparent address(es), input UTXO history, and transparent change outputs",
                "Exact ZEC amount entering the destination shielded pool",
                "Miner fee and shielded output note structure",
            ],
            hypothetical_on_chain_hidden=[
                "Destination shielded address (Orchard or Sapling)",
                "Encrypted memo payload (maximum 512 bytes)",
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

    # 4. Shielded Pool -> ZIP 320 TEX Recipient (Two-Transaction Flow)
    if sender_is_shielded and receiver == PoolEndpoint.TEX_RECIPIENT:
        return PrivacyAuditReport(
            rating=PrivacyRating.BOUNDARY_CROSSING_FLOW,
            headline=(
                "Hypothetical Shielded → ZIP 320 TEX Flow — Requires two separate transactions "
                "via an ephemeral transparent address."
            ),
            on_chain_analysis_is_hypothetical=True,
            hypothetical_on_chain_visible=[
                "First transaction (Unshielding): exact ZEC amount exiting the shielded pool into an ephemeral transparent address",
                "Second transaction (Transparent Transfer): ephemeral transparent input, destination TEX P2PKH hash, and exact ZEC amount",
                "Timing and exact-amount link between the first transaction and second transaction",
            ],
            hypothetical_on_chain_hidden=[
                "Your underlying shielded address and remaining shielded balance",
                "Prior shielded transaction history",
            ],
            findings=[
                PrivacyFinding(
                    severity=FindingSeverity.WARNING,
                    title="ZIP 320 Two-Transaction Deshielding Requirement",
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

    # 5. Shielded Pool -> Transparent Pool (Deshielding)
    if sender_is_shielded and receiver == PoolEndpoint.TRANSPARENT_POOL:
        return PrivacyAuditReport(
            rating=PrivacyRating.BOUNDARY_CROSSING_FLOW,
            headline=(
                "Hypothetical Shielded → Transparent Flow (Unshielding) — Recipient address and "
                "unshielded ZEC amount are public."
            ),
            on_chain_analysis_is_hypothetical=True,
            hypothetical_on_chain_visible=[
                "Destination transparent address (t1 P2PKH or t3 P2SH)",
                "Exact ZEC amount exiting the shielded pool",
                "Miner fee and shielded spend nullifier(s)",
            ],
            hypothetical_on_chain_hidden=[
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

    # 6. Transparent Pool -> Transparent Pool or ZIP 320 TEX
    return PrivacyAuditReport(
        rating=PrivacyRating.TRANSPARENT_EXPOSURE,
        headline=(
            "Hypothetical Transparent → Transparent/TEX Flow — Sender, recipient, change outputs, "
            "and exact ZEC amounts are publicly visible on-chain."
        ),
        on_chain_analysis_is_hypothetical=True,
        hypothetical_on_chain_visible=[
            "Sender transparent address(es) and spent UTXO graph",
            "Recipient transparent address (or underlying P2PKH hash for ZIP 320 TEX)",
            "Exact ZEC transfer amount, transparent change outputs, and miner fee",
        ],
        hypothetical_on_chain_hidden=[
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
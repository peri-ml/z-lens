"""Z-Lens — Zcash ZIP 321 Payment Request Studio & Privacy Posture Auditor."""

from __future__ import annotations

import io
from decimal import Decimal, InvalidOperation
from typing import List

import qrcode
import streamlit as st

from zlens.addresses import validate_zcash_address
from zlens.addresses import detect_secret_or_mnemonic
from zlens.memo import MAX_MEMO_BYTES, decode_zip321_memo, encode_zip321_memo
from zlens.privacy import (
    FindingSeverity,
    PoolEndpoint,
    PrivacyAuditReport,
    PrivacyRating,
    analyze_pool_transition,
    analyze_zip321_privacy,
)
from zlens.rates import (
    DEFAULT_RATE_QUOTE_DATE,
    DEFAULT_RATE_SOURCE_NOTE,
    DEFAULT_USD_KZT_RATE,
    DEFAULT_ZEC_USD_RATE,
    convert_fiat_or_zec_to_zec,
    estimate_fiat_from_zatoshis,
)
from zlens.zip321 import (
    RecipientBuildSpec,
    Zip321ParseResult,
    build_zip321_uri,
    parse_zip321_uri,
)

st.set_page_config(
    page_title="Z-Lens | Zcash ZIP 321 & Privacy Studio",
    page_icon="🛡️",
    layout="wide",
)

# --- Sample Presets ---
SAMPLE_VALID_MULTI = (
    "zcash:ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez"
    "?amount=1.25"
    "&memo=VGhpcyBpcyBhIHNpbXBsZSBtZW1vLg"
    "&label=Shielded%20Grant"
    "&message=Milestone%201"
    "&address.1=tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU"
    "&amount.1=0.05"
    "&label.1=Audit%20Escrow"
)

SAMPLE_INVALID_TRANSPARENT_MEMO = (
    "zcash:tex1s2rt77ggv6q989lr49rkgzmh5slsksa9khdgte"
    "?amount=2.5"
    "&memo=VGhpcyBpcyBhIHNpbXBsZSBtZW1vLg"
)

DEFAULT_SAPLING_TEST = (
    "ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez"
)


def _set_sample_uri(uri: str) -> None:
    st.session_state["inspect_uri_input"] = uri


def _wallet_compatibility_notes(parsed: Zip321ParseResult) -> List[str]:
    """Return heuristic compatibility notes for common Zcash wallets (non-exhaustive)."""
    if not parsed.is_valid or not parsed.recipients:
        return []

    notes: List[str] = []
    if len(parsed.recipients) > 1:
        notes.append(
            "Multi-recipient URI (address.1+): Supported by ZIP 321-capable wallets such as Zashi, "
            "though some wallets or older builds only process the primary recipient."
        )
    if any(r.address_validation.kind.value == "tex_transparent_source_only" for r in parsed.recipients):
        notes.append(
            "ZIP 320 TEX recipient (tex1...): Requires transparent inputs; wallets funding from shielded "
            "funds must unshield first (two-step flow) and reject memos on TEX outputs."
        )
    if any(r.memo_raw_b64 is not None for r in parsed.recipients):
        notes.append(
            "Memo attached: Only delivered to shielded receivers (Orchard/Sapling); YWallet, Zashi, "
            "and Nighthawk handle shielded memos differently depending on pool selection."
        )
    if any(r.address_validation.kind.value == "unified_rev0" for r in parsed.recipients):
        notes.append(
            "Unified Address (u1/utest1): Modern wallets (Zashi, YWallet, Edge, Nighthawk) negotiate "
            "supported pools; inspect decoded TLV receivers to confirm shielded vs. transparent entries."
        )
    if not notes:
        notes.append(
            "Standard single-recipient request: Broadly compatible across ZIP 321-supporting Zcash wallets."
        )
    return notes


def _render_finding(finding) -> None:
    basis_label = str(getattr(finding, "basis", "app-heuristic"))
    if finding.severity == FindingSeverity.GOOD:
        st.success(f"**{finding.title}** `basis: {basis_label}`: {finding.detail}")
    elif finding.severity == FindingSeverity.INFO:
        st.info(f"**{finding.title}** `basis: {basis_label}`: {finding.detail}")
    elif finding.severity == FindingSeverity.WARNING:
        st.warning(f"**{finding.title}** `basis: {basis_label}`: {finding.detail}")
    else:
        st.error(f"**{finding.title}** `basis: {basis_label}`: {finding.detail}")


def _render_privacy_report(
    report: PrivacyAuditReport,
    parsed_for_wallets: Zip321ParseResult | None = None,
) -> None:
    """Render a structured PrivacyAuditReport with full classification and top-level conclusions."""
    rating_label = report.rating.value.replace("_", " ").title()

    st.markdown(f"**Classification:** `{rating_label}`")
    if report.rating in (
        PrivacyRating.SHIELDED_CAPABLE_REQUEST,
        PrivacyRating.CONDITIONAL_SHIELDED_FLOW,
    ):
        st.success(report.headline)
    elif report.rating == PrivacyRating.BOUNDARY_CROSSING_FLOW:
        st.warning(report.headline)
    else:
        st.error(report.headline)

    # Surface key conclusions and highest-severity findings right away above the fold
    key_findings = [
        f for f in report.findings if f.severity in (FindingSeverity.HIGH_RISK, FindingSeverity.WARNING)
    ] or report.findings

    if key_findings:
        st.markdown("#### Key Conclusions")
        for finding in key_findings:
            _render_finding(finding)

    if parsed_for_wallets is not None:
        wallet_notes = _wallet_compatibility_notes(parsed_for_wallets)
        if wallet_notes:
            with st.expander("Heuristic Wallet Compatibility Notes (Zashi, YWallet, Edge, Nighthawk)", expanded=False):
                for note in wallet_notes:
                    st.markdown(f"- {note}")

    if len(key_findings) < len(report.findings):
        with st.expander(f"All Audit Findings ({len(report.findings)})", expanded=False):
            for finding in report.findings:
                _render_finding(finding)

    if report.uri_surface_exposed:
        with st.expander("Payment Request URI Surface Exposure (Pre-Broadcast / Off-Chain)", expanded=False):
            for item in report.uri_surface_exposed:
                st.markdown(f"- {item}")

    vis_col, hid_col = st.columns(2)
    with vis_col:
        st.markdown("**Hypothetical On-Chain Visible (Public)**")
        if report.hypothetical_on_chain_visible:
            for item in report.hypothetical_on_chain_visible:
                st.markdown(f"- {item}")
        else:
            st.caption("None")

    with hid_col:
        st.markdown("**Hypothetical On-Chain Hidden (Encrypted)**")
        if report.hypothetical_on_chain_hidden:
            for item in report.hypothetical_on_chain_hidden:
                st.markdown(f"- {item}")
        else:
            st.caption("None")


def _generate_qr_png(data: str) -> bytes | None:
    try:
        qr = qrcode.QRCode(
            version=None,
            error_correction=qrcode.constants.ERROR_CORRECT_M,
            box_size=8,
            border=3,
        )
        qr.add_data(data)
        qr.make(fit=True)
        img = qr.make_image(fill_color="black", back_color="white")
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        return buf.getvalue()
    except Exception:
        return None


def _parse_positive_decimal_with_status(raw_val: str, fallback: Decimal) -> tuple[Decimal, bool]:
    try:
        parsed = Decimal(raw_val.strip())
        if parsed.is_finite() and parsed > 0:
            return parsed, True
        return fallback, False
    except (InvalidOperation, AttributeError):
        return fallback, False


# --- Header ---
st.title("🛡️ Z-Lens: Zcash ZIP 321 & Privacy Studio")
st.caption(
    "Spec-compliant ZIP 321 payment request parser, multi-pool address envelope validator "
    "(Transparent, Sapling, Unified Rev 0, ZIP 320 TEX), 512-byte memo codec, and privacy posture auditor."
)

with st.expander("Offline Reference Fiat Rates (USD & KZT)", expanded=False):
    rc1, rc2 = st.columns(2)
    with rc1:
        zec_usd_input = st.text_input("ZEC -> USD Reference Rate", value=str(DEFAULT_ZEC_USD_RATE))
    with rc2:
        usd_kzt_input = st.text_input("USD -> KZT Reference Rate", value=str(DEFAULT_USD_KZT_RATE))
    active_zec_usd, zec_usd_ok = _parse_positive_decimal_with_status(zec_usd_input, DEFAULT_ZEC_USD_RATE)
    active_usd_kzt, usd_kzt_ok = _parse_positive_decimal_with_status(usd_kzt_input, DEFAULT_USD_KZT_RATE)
    if not zec_usd_ok or not usd_kzt_ok:
        st.warning(
            f"Invalid or non-positive rate entered; using fallback rates: "
            f"1 ZEC = ${active_zec_usd} USD | 1 USD = {active_usd_kzt} KZT."
        )
    st.caption(
        f"Offline estimate rates active: 1 ZEC = ${active_zec_usd} USD | 1 USD = {active_usd_kzt} KZT. "
        f"Reference date: {DEFAULT_RATE_QUOTE_DATE}. {DEFAULT_RATE_SOURCE_NOTE}"
    )

tab_inspect, tab_build, tab_tools, tab_pools = st.tabs(
    [
        "1. ZIP 321 URI Inspector & Audit",
        "2. ZIP 321 URI & QR Builder",
        "3. Address & 512B Memo Lab",
        "4. Pool-to-Pool Privacy Simulator",
    ]
)

# ==============================================================================
# TAB 1: ZIP 321 URI INSPECTOR & PRIVACY AUDITOR
# ==============================================================================
with tab_inspect:
    st.subheader("Inspect & Audit a ZIP 321 Payment Request URI")

    if "inspect_uri_input" not in st.session_state:
        st.session_state["inspect_uri_input"] = SAMPLE_VALID_MULTI

    pcol1, pcol2, _ = st.columns([1, 1, 2])
    with pcol1:
        st.button(
            "Load Valid Multi-Recipient Sample",
            use_container_width=True,
            on_click=_set_sample_uri,
            args=(SAMPLE_VALID_MULTI,),
        )
    with pcol2:
        st.button(
            "Load Invalid TEX+Memo Sample",
            use_container_width=True,
            on_click=_set_sample_uri,
            args=(SAMPLE_INVALID_TRANSPARENT_MEMO,),
        )

    uri_input = st.text_area(
        "ZIP 321 URI (`zcash:...`)",
        key="inspect_uri_input",
        height=110,
        placeholder="zcash:zs1...?amount=1.5&memo=...",
    )

    if uri_input:
        secret_err = detect_secret_or_mnemonic(uri_input)
        if secret_err:
            st.error(secret_err)
            st.stop()
        result = parse_zip321_uri(uri_input)
        fiat = estimate_fiat_from_zatoshis(
            result.total_zatoshis,
            zec_usd_rate=active_zec_usd,
            usd_kzt_rate=active_usd_kzt,
        )

        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Spec Status", "VALID" if result.is_valid else "INVALID")
        m2.metric("Network", result.network.value.upper())
        m3.metric("Recipients", str(len(result.recipients)))
        m4.metric("Total ZEC", f"{result.total_zec} ZEC ({result.total_zatoshis:,} zats)")

        st.caption(
            f"Offline Estimate: ~${fiat.usd_amount:,.2f} USD / ~{fiat.kzt_amount:,.2f} KZT "
            f"(at ${fiat.zec_usd_rate}/ZEC and {fiat.usd_kzt_rate} KZT/USD)."
        )

        st.divider()
        st.markdown("### Privacy Posture Audit & Key Conclusions")
        audit = analyze_zip321_privacy(result)
        _render_privacy_report(audit, parsed_for_wallets=result)

        if result.errors:
            st.markdown("### Validation Errors")
            for err in result.errors:
                st.code(err, language="text")

        if result.warnings:
            st.markdown("### Protocol Warnings & Verification Scope")
            for warn in result.warnings:
                st.code(warn, language="text")

        if result.recipients:
            st.markdown("### Decoded Recipients")
            for rec in result.recipients:
                idx_label = "Primary (index 0)" if rec.index == 0 else f"Recipient .{rec.index}"
                with st.expander(f"{idx_label} — recipient #{rec.index}", expanded=True):
                    st.code(rec.address, language="text")
                    st.caption(
                        f"Address Type: {rec.address_validation.kind.value} | "
                        f"Checksum: {rec.address_validation.checksum_scheme} | "
                        f"Verification Depth: {rec.address_validation.validation_depth.value}"
                    )
                    if rec.amount_zec is not None:
                        st.caption(f"Amount: {rec.amount_zec} ZEC ({rec.amount_zatoshis:,} zatoshis)")
                    if rec.label is not None:
                        st.caption("Label:")
                        st.code(rec.label, language="text")
                    if rec.message is not None:
                        st.caption("Message:")
                        st.code(rec.message, language="text")
                    if rec.memo_validation is not None:
                        if rec.memo_validation.is_valid:
                            st.caption(
                                f"Memo ({rec.memo_validation.byte_length} / {MAX_MEMO_BYTES} bytes):"
                            )
                            if (
                                rec.memo_validation.is_utf8
                                and rec.memo_validation.decoded_text is not None
                            ):
                                st.code(rec.memo_validation.decoded_text, language="text")
                            else:
                                st.code(
                                    f"Binary Memo (Hex): {rec.memo_validation.hex_preview}",
                                    language="text",
                                )
                        else:
                            st.code(
                                f"Invalid Memo: {'; '.join(rec.memo_validation.errors)}",
                                language="text",
                            )

# ==============================================================================
# TAB 2: ZIP 321 URI & QR BUILDER
# ==============================================================================
with tab_build:
    st.subheader("Build Canonical ZIP 321 Payment Request URI & QR Code")
    num_recipients = st.number_input("Number of Recipients", min_value=1, max_value=5, value=1, step=1)

    specs: List[RecipientBuildSpec] = []
    amount_input_errors: List[str] = []

    for i in range(int(num_recipients)):
        title = "Primary Recipient (Path)" if i == 0 else f"Additional Recipient .{i}"
        with st.container(border=True):
            st.markdown(f"**{title}**")
            c_addr, c_curr, c_amt = st.columns([3, 1, 1.5])
            with c_addr:
                addr_val = st.text_input(
                    f"Zcash Address #{i + 1}",
                    value=DEFAULT_SAPLING_TEST if i == 0 else "",
                    key=f"build_addr_{i}",
                )
                if addr_val:
                    secret_err = detect_secret_or_mnemonic(addr_val)
                    if secret_err:
                        st.error(secret_err)
            with c_curr:
                curr_val = st.selectbox(
                    f"Unit #{i + 1}",
                    ["ZEC", "USD", "KZT"],
                    index=0,
                    key=f"build_curr_{i}",
                )
            with c_amt:
                amt_raw = st.text_input(
                    f"Amount ({curr_val}) #{i + 1}",
                    value="0.5" if i == 0 else "",
                    key=f"build_amt_{i}",
                )

            resolved_zec_str: str | None = None
            if amt_raw.strip() != "":
                conv = convert_fiat_or_zec_to_zec(
                    amt_raw,
                    currency=curr_val,  # type: ignore[arg-type]
                    zec_usd_rate=active_zec_usd,
                    usd_kzt_rate=active_usd_kzt,
                )
                if conv.is_valid and conv.zec_param_str is not None:
                    resolved_zec_str = conv.zec_param_str
                    if curr_val != "ZEC":
                        st.caption(
                            f"Converted {amt_raw.strip()} {curr_val} -> {conv.zec_param_str} ZEC "
                            f"({conv.zatoshis:,} zats; ~${conv.usd_amount} USD / ~{conv.kzt_amount} KZT, offline estimate)"
                        )
                        if conv.zatoshis == 0:
                            st.warning("Fiat amount floors to 0 zatoshis at the current offline rate.")
                else:
                    msg = f"Recipient #{i + 1} amount error: {conv.error or 'Invalid amount.'}"
                    amount_input_errors.append(msg)
                    st.error(msg)

            c_lbl, c_msg = st.columns(2)
            with c_lbl:
                lbl_val = st.text_input(f"Label #{i + 1} (optional)", key=f"build_lbl_{i}")
            with c_msg:
                msg_val = st.text_input(f"Message #{i + 1} (optional)", key=f"build_msg_{i}")

            memo_val = st.text_input(
                f"Shielded Memo #{i + 1} (UTF-8, maximum {MAX_MEMO_BYTES} bytes — forbidden for transparent/TEX)",
                key=f"build_memo_{i}",
            )
            if memo_val:
                secret_err = detect_secret_or_mnemonic(memo_val)
                if secret_err:
                    st.error(secret_err)
                    memo_val = ""
                enc_preview = encode_zip321_memo(memo_val)
                if enc_preview.is_valid:
                    st.caption(
                        f"UTF-8 byte budget: {enc_preview.byte_length} / {MAX_MEMO_BYTES} bytes "
                        f"({enc_preview.remaining_bytes} remaining)"
                    )
                else:
                    st.warning(f"Memo preview issue: {'; '.join(enc_preview.errors)}")

            specs.append(
                RecipientBuildSpec(
                    address=addr_val,
                    amount_zec=resolved_zec_str,
                    memo_text=memo_val if memo_val != "" else None,
                    label=lbl_val if lbl_val != "" else None,
                    message=msg_val if msg_val != "" else None,
                )
            )

    if st.button("Generate & Validate ZIP 321 URI", type="primary"):
        if amount_input_errors:
            st.error("Fix the amount conversion errors above before generating a ZIP 321 URI:")
            for err in amount_input_errors:
                st.code(err, language="text")
        else:
            built_uri, built_val = build_zip321_uri(specs)
            if built_uri is None or not built_val.is_valid:
                st.error("Could not build valid ZIP 321 URI:")
                for err in built_val.errors:
                    st.code(err, language="text")
            else:
                st.success("Valid Canonical ZIP 321 URI Generated!")
                st.code(built_uri, language="text")

                qr_bytes = _generate_qr_png(built_uri)
                qr_col, audit_col = st.columns([1, 2])
                with qr_col:
                    if qr_bytes is not None:
                        st.image(qr_bytes, caption="Scan with ZIP 321-compatible Zcash wallet")
                    else:
                        st.warning("URI is too long for a standard QR code; copy the URI string above.")
                with audit_col:
                    _render_privacy_report(
                        analyze_zip321_privacy(built_val),
                        parsed_for_wallets=built_val,
                    )

# ==============================================================================
# TAB 3: ADDRESS ENVELOPE & 512-BYTE MEMO LAB
# ==============================================================================
with tab_tools:
    col_addr, col_memo = st.columns(2)

    with col_addr:
        st.subheader("Address Envelope Validator")
        test_addr = st.text_input(
            "Enter any Zcash address (t1, t3, tm, t2, zs1, u1, tex1, zu1...)",
            value="tex1s2rt77ggv6q989lr49rkgzmh5slsksa9khdgte",
        )
        if test_addr:
            secret_err = detect_secret_or_mnemonic(test_addr)
            if secret_err:
                st.error(secret_err)
                st.stop()
            ares = validate_zcash_address(test_addr)
            if ares.is_valid:
                st.success(ares.summary)
            else:
                st.error(ares.summary)
                for err in ares.errors:
                    st.code(err, language="text")

            payload_summary = {
                "is_valid": ares.is_valid,
                "kind": ares.kind.value,
                "network": ares.network.value,
                "checksum_scheme": ares.checksum_scheme,
                "checksum_verified": ares.checksum_verified,
                "validation_depth": ares.validation_depth.value,
                "is_transparent": ares.is_transparent,
                "is_shielded_capable": ares.is_shielded_capable,
                "receivers": [
                    {
                        "typecode": r.typecode,
                        "kind_name": r.kind_name,
                        "byte_length": len(r.payload),
                        "is_shielded": r.is_shielded,
                        "is_transparent": r.is_transparent,
                    }
                    for r in ares.receivers
                ],
            }
            st.json(payload_summary)

    with col_memo:
        st.subheader("ZIP 321 512-Byte Memo Codec")
        memo_mode = st.radio(
            "Mode",
            ["Encode UTF-8 Text -> Base64URL", "Decode Base64URL -> UTF-8/Hex"],
            horizontal=True,
        )

        if memo_mode.startswith("Encode"):
            raw_text = st.text_area(
                "Plaintext Memo (test multi-byte Cyrillic or Emoji)",
                value="Сәлем, Zcash! 🛡️ Private payment memo.",
                height=100,
            )
            secret_err = detect_secret_or_mnemonic(raw_text)
            if secret_err:
                st.error(secret_err)
                st.stop()
            enc_res = encode_zip321_memo(raw_text)
            st.progress(min(1.0, max(0.0, enc_res.byte_length / MAX_MEMO_BYTES)))
            st.write(
                f"**Characters:** `{enc_res.char_count}` | "
                f"**UTF-8 Bytes:** `{enc_res.byte_length} / {MAX_MEMO_BYTES}` | "
                f"**Remaining:** `{enc_res.remaining_bytes}` bytes"
            )
            if enc_res.is_valid and enc_res.encoded_base64url is not None:
                st.success("Valid unpadded Base64URL memo:")
                st.code(enc_res.encoded_base64url, language="text")
            else:
                for err in enc_res.errors:
                    st.code(err, language="text")
        else:
            b64_text = st.text_input(
                "Unpadded Base64URL Memo String",
                value="VGhpcyBpcyBhIHNpbXBsZSBtZW1vLg",
            )
            secret_err = detect_secret_or_mnemonic(b64_text)
            if secret_err:
                st.error(secret_err)
                st.stop()
            dec_res = decode_zip321_memo(b64_text)
            if dec_res.is_valid:
                st.success(f"Valid ZIP 321 Memo ({dec_res.byte_length} / {MAX_MEMO_BYTES} bytes)")
                if dec_res.is_utf8 and dec_res.decoded_text is not None:
                    st.code(dec_res.decoded_text, language="text")
                else:
                    st.warning("Non-UTF-8 binary memo payload:")
                    st.code(dec_res.hex_preview or "", language="text")
            else:
                for err in dec_res.errors:
                    st.code(err, language="text")

# ==============================================================================
# TAB 4: POOL-TO-POOL PRIVACY SIMULATOR
# ==============================================================================
with tab_pools:
    st.subheader("Zcash Pool-to-Pool Transaction Privacy Simulator")
    st.write(
        "Compare hypothetical on-chain visibility across Zcash sender funding pools and "
        "recipient address/pool targets."
    )

    sender_labels = {
        "Shielded Orchard Pool": PoolEndpoint.SHIELDED_ORCHARD,
        "Shielded Sapling Pool": PoolEndpoint.SHIELDED_SAPLING,
        "Transparent Pool (t1 / t3 UTXOs)": PoolEndpoint.TRANSPARENT_POOL,
    }

    receiver_labels = {
        "Shielded Orchard Pool": PoolEndpoint.SHIELDED_ORCHARD,
        "Shielded Sapling Pool": PoolEndpoint.SHIELDED_SAPLING,
        "Unified Address Container (u1)": PoolEndpoint.UNIFIED_ADDRESS_TARGET,
        "Transparent Address (t1 / t3)": PoolEndpoint.TRANSPARENT_POOL,
        "ZIP 320 TEX Address (tex1 — Transparent-Source-Only)": PoolEndpoint.TEX_RECIPIENT,
    }

    scol, rcol = st.columns(2)
    with scol:
        sender_choice = st.selectbox("Sender Funding Value Pool", list(sender_labels.keys()), index=0)
    with rcol:
        receiver_choice = st.selectbox("Recipient Target", list(receiver_labels.keys()), index=0)

    flow_report = analyze_pool_transition(
        sender_labels[sender_choice],
        receiver_labels[receiver_choice],
    )
    _render_privacy_report(flow_report)

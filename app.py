"""Z-Lens — Zcash ZIP 321 Payment Request Studio & Privacy Posture Auditor."""

from __future__ import annotations

import io
from typing import List

import qrcode
import streamlit as st

from zlens.addresses import ValidationDepth, validate_zcash_address
from zlens.memo import MAX_MEMO_BYTES, decode_zip321_memo, encode_zip321_memo
from zlens.privacy import (
    FindingSeverity,
    PoolEndpoint,
    PrivacyAuditReport,
    PrivacyRating,
    analyze_pool_transition,
    analyze_zip321_privacy,
)
from zlens.zip321 import RecipientBuildSpec, build_zip321_uri, parse_zip321_uri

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


def _render_privacy_report(report: PrivacyAuditReport) -> None:
    """Render a structured PrivacyAuditReport in Streamlit."""
    col1, col2 = st.columns([1, 3])
    with col1:
        st.metric("Posture Classification", report.rating.value.replace("_", " ").title())
    with col2:
        if report.rating in (
            PrivacyRating.SHIELDED_CAPABLE_REQUEST,
            PrivacyRating.CONDITIONAL_SHIELDED_FLOW,
        ):
            st.success(report.headline)
        elif report.rating == PrivacyRating.BOUNDARY_CROSSING_FLOW:
            st.warning(report.headline)
        else:
            st.error(report.headline)

    if report.uri_surface_exposed:
        with st.expander("Payment Request URI Surface Exposure (Pre-Broadcast / Off-Chain)", expanded=True):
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

    st.markdown("**Audit Findings**")
    for finding in report.findings:
        if finding.severity == FindingSeverity.GOOD:
            st.success(f"**{finding.title}:** {finding.detail}")
        elif finding.severity == FindingSeverity.INFO:
            st.info(f"**{finding.title}:** {finding.detail}")
        elif finding.severity == FindingSeverity.WARNING:
            st.warning(f"**{finding.title}:** {finding.detail}")
        else:
            st.error(f"**{finding.title}:** {finding.detail}")


def _generate_qr_png(data: str) -> bytes:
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


# --- Header ---
st.title("🛡️ Z-Lens: Zcash ZIP 321 & Privacy Studio")
st.caption(
    "Spec-compliant ZIP 321 payment request parser, multi-pool address envelope validator "
    "(Transparent, Sapling, Unified Rev 0, ZIP 320 TEX), 512-byte memo codec, and privacy posture auditor."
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
        if st.button("Load Valid Multi-Recipient Sample", use_container_width=True):
            st.session_state["inspect_uri_input"] = SAMPLE_VALID_MULTI
    with pcol2:
        if st.button("Load Invalid TEX+Memo Sample", use_container_width=True):
            st.session_state["inspect_uri_input"] = SAMPLE_INVALID_TRANSPARENT_MEMO

    uri_input = st.text_area(
        "ZIP 321 URI (`zcash:...`)",
        key="inspect_uri_input",
        height=110,
        placeholder="zcash:zs1...?amount=1.5&memo=...",
    )

    if uri_input:
        result = parse_zip321_uri(uri_input)

        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Spec Status", "VALID" if result.is_valid else "INVALID")
        m2.metric("Network", result.network.value.upper())
        m3.metric("Recipients", str(len(result.recipients)))
        m4.metric("Total ZEC", f"{result.total_zec} ZEC ({result.total_zatoshis:,} zats)")

        if result.errors:
            st.markdown("### Validation Errors")
            for err in result.errors:
                st.error(err)

        if result.warnings:
            st.markdown("### Protocol Warnings & Verification Scope")
            for warn in result.warnings:
                st.warning(warn)

        if result.recipients:
            st.markdown("### Decoded Recipients")
            for rec in result.recipients:
                idx_label = "Primary (index 0)" if rec.index == 0 else f"Recipient .{rec.index}"
                with st.expander(f"{idx_label} — {rec.address[:28]}...", expanded=True):
                    st.code(rec.address, language="text")
                    st.write(
                        f"**Address Type:** `{rec.address_validation.kind.value}` | "
                        f"**Checksum:** `{rec.address_validation.checksum_scheme}` | "
                        f"**Verification Depth:** `{rec.address_validation.validation_depth.value}`"
                    )
                    if rec.amount_zec is not None:
                        st.write(f"**Amount:** `{rec.amount_zec} ZEC` (`{rec.amount_zatoshis:,}` zatoshis)")
                    if rec.label is not None:
                        st.write(f"**Label:** {rec.label}")
                    if rec.message is not None:
                        st.write(f"**Message:** {rec.message}")
                    if rec.memo_validation is not None:
                        if rec.memo_validation.is_valid:
                            st.write(
                                f"**Memo ({rec.memo_validation.byte_length} / {MAX_MEMO_BYTES} bytes):**"
                            )
                            if rec.memo_validation.is_utf8 and rec.memo_validation.decoded_text is not None:
                                st.info(rec.memo_validation.decoded_text)
                            else:
                                st.info(f"Binary Memo (Hex): `{rec.memo_validation.hex_preview}`")
                        else:
                            st.error(f"Invalid Memo: {'; '.join(rec.memo_validation.errors)}")

        st.divider()
        st.markdown("### Privacy Posture Audit")
        audit = analyze_zip321_privacy(result)
        _render_privacy_report(audit)

# ==============================================================================
# TAB 2: ZIP 321 URI & QR BUILDER
# ==============================================================================
with tab_build:
    st.subheader("Build Canonical ZIP 321 Payment Request URI & QR Code")
    num_recipients = st.number_input("Number of Recipients", min_value=1, max_value=5, value=1, step=1)

    specs: List[RecipientBuildSpec] = []
    for i in range(int(num_recipients)):
        title = "Primary Recipient (Path)" if i == 0 else f"Additional Recipient .{i}"
        with st.container(border=True):
            st.markdown(f"**{title}**")
            c_addr, c_amt = st.columns([3, 1])
            with c_addr:
                addr_val = st.text_input(
                    f"Zcash Address #{i + 1}",
                    value=(
                        "ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez"
                        if i == 0
                        else ""
                    ),
                    key=f"build_addr_{i}",
                )
            with c_amt:
                amt_val = st.text_input(
                    f"Amount (ZEC) #{i + 1}",
                    value="0.5" if i == 0 else "",
                    key=f"build_amt_{i}",
                )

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
                byte_len = len(memo_val.encode("utf-8", errors="replace"))
                st.caption(f"UTF-8 byte budget: {byte_len} / {MAX_MEMO_BYTES} bytes")

            specs.append(
                RecipientBuildSpec(
                    address=addr_val,
                    amount_zec=amt_val if amt_val != "" else None,
                    memo_text=memo_val if memo_val != "" else None,
                    label=lbl_val if lbl_val != "" else None,
                    message=msg_val if msg_val != "" else None,
                )
            )

    if st.button("Generate & Validate ZIP 321 URI", type="primary"):
        built_uri, built_val = build_zip321_uri(specs)
        if built_uri is None or not built_val.is_valid:
            st.error("Could not build valid ZIP 321 URI:")
            for err in built_val.errors:
                st.error(err)
        else:
            st.success("Valid Canonical ZIP 321 URI Generated!")
            st.code(built_uri, language="text")

            qr_col, audit_col = st.columns([1, 2])
            with qr_col:
                st.image(_generate_qr_png(built_uri), caption="Scan with ZIP 321-compatible Zcash wallet")
            with audit_col:
                _render_privacy_report(analyze_zip321_privacy(built_val))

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
            ares = validate_zcash_address(test_addr)
            if ares.is_valid:
                st.success(ares.summary)
            else:
                st.error(ares.summary)
                for err in ares.errors:
                    st.error(err)

            st.json(
                {
                    "is_valid": ares.is_valid,
                    "kind": ares.kind.value,
                    "network": ares.network.value,
                    "checksum_scheme": ares.checksum_scheme,
                    "checksum_verified": ares.checksum_verified,
                    "validation_depth": ares.validation_depth.value,
                    "is_transparent": ares.is_transparent,
                    "is_shielded_capable": ares.is_shielded_capable,
                }
            )
            if ares.validation_depth == ValidationDepth.OUTER_ENVELOPE_ONLY:
                st.info(
                    "Note: Outer Bech32/Bech32m envelope and payload length are verified. "
                    "Internal curve points and F4Jumble TLV receivers are not inspected in MVP."
                )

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
            enc_res = encode_zip321_memo(raw_text)
            st.progress(min(1.0, enc_res.byte_length / MAX_MEMO_BYTES))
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
                    st.error(err)
        else:
            b64_text = st.text_input(
                "Unpadded Base64URL Memo String",
                value="VGhpcyBpcyBhIHNpbXBsZSBtZW1vLg",
            )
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
                    st.error(err)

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
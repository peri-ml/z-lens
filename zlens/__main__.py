"""CLI entrypoint for Z-Lens (`python -m zlens ...`)."""

from __future__ import annotations

import argparse
import json
import sys
from decimal import Decimal
from typing import Literal, Sequence

from zlens.addresses import detect_secret_or_mnemonic, validate_zcash_address
from zlens.compat import get_wallet_compatibility_notes
from zlens.diff import (
    DiffInputError,
    compare_invoice_to_uri,
    format_diff_text,
    invalid_diff_report,
)
from zlens.memo import decode_zip321_memo, encode_zip321_memo
from zlens.privacy import analyze_zip321_privacy
from zlens.rates import (
    DEFAULT_RATE_QUOTE_DATE,
    DEFAULT_USD_KZT_RATE,
    DEFAULT_ZEC_USD_RATE,
    convert_fiat_or_zec_to_zec,
    estimate_fiat_from_zatoshis,
    parse_positive_rate,
)
from zlens.zip321 import RecipientBuildSpec, build_zip321_uri, parse_zip321_uri


def _parse_decimal_rate(raw: str, name: str) -> Decimal:
    return parse_positive_rate(raw, name)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m zlens",
        description="Z-Lens Zcash ZIP 321, address envelope, and memo inspection CLI.",
    )
    sub = parser.add_subparsers(dest="command")

    p_inspect = sub.add_parser("inspect", help="Parse and privacy-audit a ZIP 321 URI")
    p_inspect.add_argument("uri", nargs="?", help="ZIP 321 URI (or pass --stdin)")
    p_inspect.add_argument("--stdin", action="store_true", help="Read URI from stdin instead of argv")

    p_diff = sub.add_parser(
        "diff",
        help="Compare an expected invoice JSON spec with an actual ZIP 321 URI",
    )
    p_diff.add_argument(
        "--expected",
        help="Invoice JSON object or path to a JSON file",
    )
    p_diff.add_argument("--actual", help="Untrusted ZIP 321 URI to verify")
    p_diff.add_argument(
        "--format",
        default="text",
        help="Output format: text (default) or json",
    )

    p_addr = sub.add_parser("addr", help="Validate a Zcash address envelope")
    p_addr.add_argument("address", nargs="?", help="Zcash address to inspect (or pass --stdin)")
    p_addr.add_argument("--stdin", action="store_true", help="Read address from stdin instead of argv")

    p_memo = sub.add_parser("memo", help="Encode or decode a ZIP 321 memo")
    p_memo.add_argument("mode", choices=["encode", "decode"], help="Encode UTF-8 text or decode Base64URL")
    p_memo.add_argument("value", nargs="?", help="Plaintext string (for encode) or unpadded Base64URL (for decode)")
    p_memo.add_argument("--stdin", action="store_true", help="Read value from stdin instead of argv")

    p_build = sub.add_parser("build", help="Build and validate a ZIP 321 payment URI")
    p_build.add_argument("address", nargs="?", help="Recipient Zcash address (or pass --stdin)")
    p_build.add_argument("--stdin", action="store_true", help="Read address from stdin instead of argv")
    p_build.add_argument(
        "--amount",
        help=(
            "Amount in ZEC, USD, or KZT. Z-Lens rejects zero by application "
            "policy; ZIP 321's amount grammar does not prohibit zero."
        ),
    )
    p_build.add_argument(
        "--currency",
        choices=["ZEC", "USD", "KZT"],
        default="ZEC",
        help="Currency for --amount (default: ZEC)",
    )
    p_build.add_argument("--zec-usd", default=str(DEFAULT_ZEC_USD_RATE), help="Offline ZEC/USD rate")
    p_build.add_argument("--usd-kzt", default=str(DEFAULT_USD_KZT_RATE), help="Offline USD/KZT rate")
    p_build.add_argument("--memo", help="UTF-8 memo text (for shielded receivers)")
    p_build.add_argument("--label", help="ZIP 321 label parameter")
    p_build.add_argument("--message", help="ZIP 321 message parameter")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)

    # Backwards-compatible shorthand: `python -m zlens "zcash:..."`
    if raw_args and raw_args[0].startswith("zcash:"):
        raw_args = ["inspect", raw_args[0], *raw_args[1:]]

    parser = _build_parser()
    args = parser.parse_args(raw_args)

    if args.command == "diff":
        if args.format not in ("text", "json"):
            report = invalid_diff_report("--format must be either 'text' or 'json'.")
        elif args.expected is None or args.actual is None:
            report = invalid_diff_report("--expected and --actual are required.")
        else:
            try:
                report = compare_invoice_to_uri(args.expected, args.actual)
            except DiffInputError as exc:
                report = invalid_diff_report(str(exc))

        if args.format == "json":
            print(json.dumps(report, indent=2))
        else:
            print(format_diff_text(report))
        if not report["is_valid"]:
            return 1
        return 0 if report["is_match"] else 2

    if args.command in (None, "inspect"):
        uri = sys.stdin.read().strip() if getattr(args, "stdin", False) else getattr(args, "uri", None)
        if not uri:
            print('Usage: python -m zlens inspect "zcash:<address>?..." (or --stdin)', file=sys.stderr)
            return 2

        secret_err = detect_secret_or_mnemonic(uri)
        if secret_err:
            print(json.dumps({"is_valid": False, "errors": [secret_err]}, indent=2))
            return 1
        parsed = parse_zip321_uri(uri)
        audit = analyze_zip321_privacy(parsed)
        output = {
            "is_valid": parsed.is_valid,
            "network": parsed.network.value,
            "total_zec": str(parsed.total_zec),
            "total_zatoshis": parsed.total_zatoshis,
            "recipient_count": len(parsed.recipients),
            "recipients": [
                {
                    "index": r.index,
                    "address": r.address,
                    "kind": r.address_validation.kind.value,
                    "validation_depth": r.address_validation.validation_depth.value,
                    "receivers": [
                        {
                            "typecode": rx.typecode,
                            "kind": rx.kind_name,
                            "byte_len": len(rx.payload),
                            "is_shielded": rx.is_shielded,
                            "is_transparent": rx.is_transparent,
                        }
                        for rx in (r.address_validation.receivers or [])
                    ],
                }
                for r in parsed.recipients
            ],
            "errors": parsed.errors,
            "warnings": parsed.warnings,
            "wallet_compatibility": get_wallet_compatibility_notes(parsed),
            "privacy_audit": {
                "rating": audit.rating.value,
                "headline": audit.headline,
                "on_chain_analysis_is_hypothetical": audit.on_chain_analysis_is_hypothetical,
                "uri_surface_exposed": audit.uri_surface_exposed,
                "findings": [
                    {
                        "severity": finding.severity.value,
                        "title": finding.title,
                        "detail": finding.detail,
                        "basis": finding.basis,
                    }
                    for finding in audit.findings
                ],
            },
        }
        print(json.dumps(output, indent=2))
        return 0 if parsed.is_valid else 1

    if args.command == "addr":
        addr_val = sys.stdin.read().strip() if getattr(args, "stdin", False) else args.address
        if not addr_val:
            print('Usage: python -m zlens addr <address> (or --stdin)', file=sys.stderr)
            return 2
        secret_err = detect_secret_or_mnemonic(addr_val)
        if secret_err:
            print(json.dumps({"is_valid": False, "errors": [secret_err]}, indent=2))
            return 1
        res = validate_zcash_address(addr_val)
        print(
            json.dumps(
                {
                    "is_valid": res.is_valid,
                    "kind": res.kind.value,
                    "network": res.network.value,
                    "checksum_scheme": res.checksum_scheme,
                    "checksum_verified": res.checksum_verified,
                    "validation_depth": res.validation_depth.value,
                    "is_transparent": res.is_transparent,
                    "has_transparent_receiver": res.has_transparent_receiver,
                    "is_transparent_only": res.is_transparent_only,
                    "is_shielded_capable": res.is_shielded_capable,
                    "receivers": [
                        {
                            "typecode": rx.typecode,
                            "kind": rx.kind_name,
                            "byte_len": len(rx.payload),
                            "is_shielded": rx.is_shielded,
                            "is_transparent": rx.is_transparent,
                        }
                        for rx in (res.receivers or [])
                    ],
                    "summary": res.summary,
                    "errors": res.errors,
                },
                indent=2,
            )
        )
        return 0 if res.is_valid else 1

    if args.command == "memo":
        memo_val = sys.stdin.read() if getattr(args, "stdin", False) else args.value
        if memo_val is None:
            print('Usage: python -m zlens memo <encode|decode> <value> (or --stdin)', file=sys.stderr)
            return 2
        secret_err = detect_secret_or_mnemonic(memo_val)
        if secret_err:
            print(json.dumps({"is_valid": False, "errors": [secret_err]}, indent=2))
            return 1
        if args.mode == "encode":
            enc = encode_zip321_memo(
                memo_val.rstrip("\r\n") if getattr(args, "stdin", False) else memo_val
            )
            print(
                json.dumps(
                    {
                        "is_valid": enc.is_valid,
                        "char_count": enc.char_count,
                        "byte_length": enc.byte_length,
                        "remaining_bytes": enc.remaining_bytes,
                        "encoded_base64url": enc.encoded_base64url,
                        "errors": enc.errors,
                    },
                    indent=2,
                )
            )
            return 0 if enc.is_valid else 1

        dec = decode_zip321_memo(memo_val.strip() if getattr(args, "stdin", False) else memo_val)
        print(
            json.dumps(
                {
                    "is_valid": dec.is_valid,
                    "byte_length": dec.byte_length,
                    "remaining_bytes": dec.remaining_bytes,
                    "is_utf8": dec.is_utf8,
                    "decoded_text": dec.decoded_text,
                    "hex_preview": dec.hex_preview,
                    "errors": dec.errors,
                },
                indent=2,
            )
        )
        return 0 if dec.is_valid else 1

    if args.command == "build":
        build_addr = sys.stdin.read().strip() if getattr(args, "stdin", False) else args.address
        if not build_addr:
            print('Usage: python -m zlens build <address> [options] (or --stdin)', file=sys.stderr)
            return 2
        secret_err = detect_secret_or_mnemonic(build_addr)
        if secret_err:
            print(json.dumps({"is_valid": False, "errors": [secret_err]}, indent=2))
            return 1
        for field_value in (args.memo, args.label, args.message):
            if not field_value:
                continue
            secret_err = detect_secret_or_mnemonic(field_value)
            if secret_err:
                print(json.dumps({"is_valid": False, "errors": [secret_err]}, indent=2))
                return 1
        try:
            zec_usd = _parse_decimal_rate(args.zec_usd, "ZEC/USD")
            usd_kzt = _parse_decimal_rate(args.usd_kzt, "USD/KZT")
        except ValueError as exc:
            print(json.dumps({"is_valid": False, "errors": [str(exc)]}, indent=2))
            return 1

        amount_param: str | None = None
        conversion_payload: dict | None = None
        if args.amount is not None:
            currency: Literal["ZEC", "USD", "KZT"] = args.currency
            conv = convert_fiat_or_zec_to_zec(
                args.amount,
                currency=currency,
                zec_usd_rate=zec_usd,
                usd_kzt_rate=usd_kzt,
            )
            if not conv.is_valid or conv.zec_param_str is None:
                print(
                    json.dumps(
                        {
                            "is_valid": False,
                            "errors": [conv.error or "Amount conversion failed."],
                        },
                        indent=2,
                    )
                )
                return 1
            amount_param = conv.zec_param_str
            conversion_payload = {
                "source_currency": conv.source_currency,
                "input_amount": args.amount,
                "zec_amount": str(conv.zec_amount),
                "zec_param": conv.zec_param_str,
                "zatoshis": conv.zatoshis,
                "usd_estimate": str(conv.usd_amount),
                "kzt_estimate": str(conv.kzt_amount),
            }

        uri, parsed = build_zip321_uri(
            [
                RecipientBuildSpec(
                    address=build_addr,
                    amount_zec=amount_param,
                    memo_text=args.memo,
                    label=args.label,
                    message=args.message,
                )
            ]
        )
        fiat_est = estimate_fiat_from_zatoshis(
            parsed.total_zatoshis, zec_usd_rate=zec_usd, usd_kzt_rate=usd_kzt
        )
        output = {
            "is_valid": parsed.is_valid and uri is not None,
            "uri": uri,
            "network": parsed.network.value,
            "total_zec": str(parsed.total_zec),
            "total_zatoshis": parsed.total_zatoshis,
            "fiat_estimate": {
                "usd": str(fiat_est.usd_amount),
                "kzt": str(fiat_est.kzt_amount),
                "zec_usd_rate": str(zec_usd),
                "usd_kzt_rate": str(usd_kzt),
                "is_offline_estimate": fiat_est.is_offline_estimate,
                "quote_date": DEFAULT_RATE_QUOTE_DATE,
            },
            "conversion": conversion_payload,
            "errors": parsed.errors,
            "warnings": parsed.warnings,
            "wallet_compatibility": get_wallet_compatibility_notes(parsed),
        }
        print(json.dumps(output, indent=2))
        return 0 if output["is_valid"] else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())

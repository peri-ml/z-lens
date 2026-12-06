"""CLI entrypoint for Z-Lens (`python -m zlens "<zcash_uri>"`)."""

from __future__ import annotations

import json
import sys

from zlens.privacy import analyze_zip321_privacy
from zlens.zip321 import parse_zip321_uri


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if not args:
        print('Usage: python -m zlens "zcash:<address>?amount=1.0&memo=..."', file=sys.stderr)
        return 2

    parsed = parse_zip321_uri(args[0])
    audit = analyze_zip321_privacy(parsed)

    output = {
        "is_valid": parsed.is_valid,
        "network": parsed.network.value,
        "total_zec": str(parsed.total_zec),
        "total_zatoshis": parsed.total_zatoshis,
        "recipient_count": len(parsed.recipients),
        "errors": parsed.errors,
        "warnings": parsed.warnings,
        "privacy_audit": {
            "rating": audit.rating.value,
            "headline": audit.headline,
            "on_chain_analysis_is_hypothetical": audit.on_chain_analysis_is_hypothetical,
            "uri_surface_exposed": audit.uri_surface_exposed,
        },
    }
    print(json.dumps(output, indent=2))
    return 0 if parsed.is_valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
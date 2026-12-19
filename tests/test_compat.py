from zlens.compat import get_wallet_compatibility_notes
from zlens.zip321 import parse_zip321_uri


SAPLING_TEST = "ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez"
TRANSPARENT_TEST = "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU"


def test_wallet_compatibility_notes_are_labeled_unverified_heuristics():
    parsed = parse_zip321_uri(
        f"zcash:{SAPLING_TEST}?amount=1"
        f"&address.1={TRANSPARENT_TEST}&amount.1=0.5"
    )

    notes = get_wallet_compatibility_notes(parsed)

    assert notes
    assert all(
        note.startswith("Heuristic (unverified on testnet): ")
        for note in notes
    )

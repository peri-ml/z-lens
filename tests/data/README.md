# Vendored Zcash test vectors

These JSON fixtures are copied verbatim from
[`zcash/zcash-test-vectors`](https://github.com/zcash/zcash-test-vectors) at
commit `6a879331667069e13b206aef42d8713fc9011ecf`. The upstream repository is
dual-licensed under Apache-2.0 or MIT; see its
[`COPYING.md`](https://github.com/zcash/zcash-test-vectors/blob/6a879331667069e13b206aef42d8713fc9011ecf/COPYING.md).

Fixtures and upstream source paths:

- `f4jumble.json` — `test-vectors/json/f4jumble.json`
- `f4jumble_long.json` — `test-vectors/json/f4jumble_long.json`
- `unified_address.json` — `test-vectors/json/unified_address.json`
- `unified_address_r2.json` — `test-vectors/json/unified_address_r2.json`
- `zip_0320.json` — `test-vectors/json/zip_0320.json`

The long F4Jumble fixture contains only each input length and the BLAKE2b
digest of its jumbled output, so the inverse decoder cannot consume those
vectors directly. The Revision 2 Unified Address vectors use the `zu`/`tu`
prefixes and expiry metadata; this application currently validates Revision 0
addresses and tests Revision 2 vectors as explicitly unsupported. The
upstream ZIP 320 directory provides valid vectors but no invalid-vector JSON;
negative cases in `test_official_vectors.py` are labeled as mutations, not
official fixtures.

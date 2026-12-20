# Z-Lens Testnet Wallet Observations

End-to-end verification of Z-Lens payment URI generation and shielded execution on the Zcash Testnet using **Zingo PC v3.1.1** connected to `https://testnet.zec.rocks:443`.

## Test Parameters

- **Network**: Zcash Testnet (`Ironwood` pool activity observed)
- **Server**: `https://testnet.zec.rocks:443`
- **Amount**: `0.1 TAZ`
- **Memo**: `zlens-testnet-check-01`
- **Transaction ID (TXID)**: `dcad5f18...1164862b`

## Verification Flow

### 1. Send & Broadcast

1. **Send View (`assets/pc-wallet-send.png`)**: Parsed Z-Lens payment URI and populated recipient, amount (`0.1 TAZ`), and memo fields.
2. **Confirmation Modal (`assets/pc-wallet-confirm.png`)**: Reviewed transaction details prior to signing and broadcast.
3. **Sent Confirmation (`assets/pc-wallet-sent.png`)**: Confirmed broadcast and transaction recording (`dcad5f18...1164862b`).

### 2. Receipt & Memo Preservation

1. **Dashboard (`assets/pc-wallet-received-dashboard.png`)**: Wallet synced (`100%`) showing `0.1 TAZ` balance and confirmed incoming transaction.
2. **History (`assets/pc-wallet-received-history.png`)**: Confirmed incoming entry in transaction history.
3. **Messages (`assets/pc-wallet-received-memo.png`)**: Verified memo integrity (`zlens-testnet-check-01`).

## Operational Notes

- Mobile sync encountered Nym Mixnet connectivity issues during testing; restoring/re-importing on Zingo PC against `testnet.zec.rocks:443` with an appropriate birthday height provided clean end-to-end verification.
- Keep `docs/assets/` free of unredacted seed phrases or personal identifiers before publishing.

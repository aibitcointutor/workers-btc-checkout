# `workers-btc-checkout`

**Zero-dependency non-custodial watch-only Bitcoin BIP-84 (`zpub`/`xpub` → `bc1q` Bech32) + BIP-21 Unified QR + LUD-16 Lightning Address (`LNURL-pay`) + `mempool.space` settlement verification toolkit for Cloudflare Workers, Deno, Bun, and Node 22+.**

Built and used in production by **[AI Bitcoin Tutor](https://aibitcointutor.com/open-source)** — accept `0%`-fee non-custodial Bitcoin and Lightning payments directly into your hardware wallet without custodial KYC processors or maintaining a `$40/mo` Docker VPS.

---

## Why Zero Dependencies Matter for Bitcoin Software

Supply-chain compromises in nested `npm` trees (`event-stream`, malicious transitive patches) are one of the sharpest attack vectors against JavaScript Bitcoin integrations.

`workers-btc-checkout` has **`0` runtime `npm` dependencies**:
- **Auditable Pure-TypeScript BIP-32/BIP-84 `CKDpub`:** Uses native WebCrypto `HMAC-SHA512` + `BigInt` `secp256k1` point addition + `SHA-256` + `RIPEMD-160` + `Bech32`—verified against the official **BIP-0084 specification test vectors**.
- **Hard Private-Key Rejection Invariant:** Your Worker holds *only* a watch-only `zpub`/`xpub`. Passing an `xprv` or `zprv` throws a `SECURITY VIOLATION` immediately.
- **BIP-21 Unified QR + LUD-16 Lightning Address:** Combines on-chain `bc1q...` SegWit and instant `BOLT-11` Lightning invoices into a single QR URI.
- **Esplora / `mempool.space` Settlement Verification:** Verifies confirmed and mempool (`0-conf`) UTXO settlement against `mempool.space` or your own self-hosted Esplora endpoint.

---

## Quickstart

```ts
import {
  buildBip21UnifiedUri,
  deriveWatchOnlyBech32Address,
  requestLud16LightningInvoice,
  verifyAddressPaymentOnMempool,
} from 'workers-btc-checkout';

// 1. Derive unique per-invoice Native SegWit address m/84'/0'/0'/0/{invoiceIndex}
const address = await deriveWatchOnlyBech32Address({
  extendedPubKey: env.BTC_WATCH_ONLY_ZPUB,
  index: 42,
});

// 2. Request instant Lightning BOLT-11 invoice via LUD-16 Lightning Address
const ln = await requestLud16LightningInvoice({
  lightningAddress: 'payments@yourdomain.com',
  amountSats: 215_000,
  comment: 'Order #42',
});

// 3. Build single unified BIP-21 QR URI (works in Phoenix, Zeus, Strike, Sparrow, BlueWallet, etc.)
const qrUri = buildBip21UnifiedUri({
  address,
  amountSats: 215_000,
  label: 'Order #42',
  lightningInvoice: ln.bolt11,
});

// 4. Verify on-chain settlement
const settlement = await verifyAddressPaymentOnMempool({
  address,
  expectedSats: 215_000,
});
```

---

## Running the Test Suite

```bash
npm test
```

## License

MIT © [AI Bitcoin Tutor](https://aibitcointutor.com)

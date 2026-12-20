/**
 * workers-btc-checkout
 * Zero-dependency non-custodial watch-only Bitcoin BIP-84 (`zpub`/`xpub` -> `bc1q` Bech32)
 * + BIP-21 Unified QR + LUD-16 Lightning Address (`LNURL-pay`) + `mempool.space` settlement
 * verification toolkit for Cloudflare Workers, Deno, Bun, and Node 22+.
 *
 * Zero npm dependencies = zero supply-chain risk for financial software.
 *
 * Built by AI Bitcoin Tutor (https://aibitcointutor.com) · MIT License
 */

import {
  decodeBase58Check,
  decompressSecp256k1PublicKey,
  deriveBip32PublicChild,
  encodeBech32SegwitV0,
  ripemd160,
  sha256,
} from './cryptoBip84.ts';

export { ripemd160, sha256 } from './cryptoBip84.ts';

const PUBLIC_EXTENDED_VERSIONS: Record<number, { keyType: 'xpub' | 'zpub' | 'ypub' | 'tpub' | 'vpub'; hrp: 'bc' | 'tb' }> = {
  0x0488b21e: { keyType: 'xpub', hrp: 'bc' },
  0x04b24746: { keyType: 'zpub', hrp: 'bc' },
  0x049d7cb2: { keyType: 'ypub', hrp: 'bc' },
  0x043587cf: { keyType: 'tpub', hrp: 'tb' },
  0x045f1cf6: { keyType: 'vpub', hrp: 'tb' },
};

export interface ParsedWatchOnlyExtendedPubKey {
  keyType: 'xpub' | 'zpub' | 'ypub' | 'tpub' | 'vpub';
  hrp: 'bc' | 'tb';
  depth: number;
  chainCode: Uint8Array;
  publicKey: Uint8Array;
}

/**
 * Parses a watch-only extended public key (`zpub`, `xpub`, `ypub`, `vpub`, `tpub`) into its
 * 33-byte compressed secp256k1 public key and 32-byte BIP-32 chain code.
 *
 * Hard security invariant: immediately throws if any private extended key (`xprv`/`zprv`/etc.) is supplied.
 */
export function parseWatchOnlyExtendedPubKey(rawExtendedKey: string): ParsedWatchOnlyExtendedPubKey {
  const cleaned = rawExtendedKey.trim();
  if (!cleaned) {
    throw new Error('Extended public key cannot be empty.');
  }
  if (/^(xprv|yprv|zprv|tprv|uprv|vprv)/i.test(cleaned)) {
    throw new Error(
      'SECURITY VIOLATION: Private extended keys (xprv/zprv) are strictly rejected. Supply ONLY a watch-only public xpub/zpub.',
    );
  }

  const payload = decodeBase58Check(cleaned);
  if (payload.length !== 78) {
    throw new Error(`Invalid BIP-32 extended key payload length (${payload.length} bytes, expected 78).`);
  }

  const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  const version = view.getUint32(0, false);
  const meta = PUBLIC_EXTENDED_VERSIONS[version];
  if (!meta) {
    throw new Error('Unsupported or private BIP-32 version prefix. Expected watch-only xpub, zpub, vpub, or tpub.');
  }

  const keyMaterial = payload.subarray(45, 78);
  if (keyMaterial[0] === 0x00) {
    throw new Error('SECURITY VIOLATION: Private key material (0x00 prefix) rejected.');
  }
  // Validate point lies on secp256k1 curve
  decompressSecp256k1PublicKey(keyMaterial);

  return {
    keyType: meta.keyType,
    hrp: meta.hrp,
    depth: payload[4],
    chainCode: payload.subarray(13, 45),
    publicKey: keyMaterial,
  };
}

export function pubkeyToSegwitV0Address(compressedPubKey33: Uint8Array, hrp: 'bc' | 'tb' = 'bc'): string {
  decompressSecp256k1PublicKey(compressedPubKey33);
  const hash160 = ripemd160(sha256(compressedPubKey33));
  return encodeBech32SegwitV0(hrp, hash160);
}

/**
 * Deterministically derives a unique BIP-84 Native SegWit P2WPKH address (`bc1q...` or `tb1q...`)
 * at relative path `0/{index}` (external receive chain) or `1/{index}` (change chain) from an
 * account-level watch-only `zpub`/`xpub`/`vpub`.
 */
export async function deriveWatchOnlyBech32Address(params: {
  extendedPubKey: string;
  index: number;
  chain?: 0 | 1;
}): Promise<string> {
  const parsed = parseWatchOnlyExtendedPubKey(params.extendedPubKey);
  const chainBranch = await deriveBip32PublicChild(parsed.publicKey, parsed.chainCode, params.chain ?? 0);
  const leaf = await deriveBip32PublicChild(chainBranch.publicKey, chainBranch.chainCode, params.index);
  return pubkeyToSegwitV0Address(leaf.publicKey, parsed.hrp);
}

export function formatSatsAsBtc(amountSats: number): string {
  return (Math.max(0, Math.round(amountSats)) / 100_000_000).toFixed(8);
}

/**
 * Builds a standards-compliant BIP-21 Unified QR URI (`bitcoin:bc1q...?amount=...&lightning=lnbc...`)
 * so Lightning-capable mobile wallets pay instantly while on-chain hardware wallets use SegWit seamlessly.
 */
export function buildBip21UnifiedUri(params: {
  address: string;
  amountSats: number;
  label?: string;
  message?: string;
  lightningInvoice?: string | null;
}): string {
  const query = new URLSearchParams();
  query.set('amount', formatSatsAsBtc(params.amountSats));
  if (params.label) query.set('label', params.label);
  if (params.message) query.set('message', params.message);
  if (params.lightningInvoice) {
    query.set('lightning', params.lightningInvoice.trim().toUpperCase());
  }
  return `bitcoin:${params.address}?${query.toString()}`;
}

export interface Lud16InvoiceResult {
  bolt11: string;
  verifyUrl: string | null;
}

/**
 * Resolves a LUD-16 Lightning Address (`user@domain.com` -> `https://domain.com/.well-known/lnurlp/user`)
 * and requests a fresh BOLT-11 invoice for `amountSats` (0% middleman fees, non-custodial to your node/wallet).
 */
export async function requestLud16LightningInvoice(params: {
  lightningAddress: string;
  amountSats: number;
  comment?: string;
  fetchImpl?: typeof fetch;
}): Promise<Lud16InvoiceResult> {
  const fetchFn = params.fetchImpl ?? fetch;
  const parts = params.lightningAddress.trim().toLowerCase().split('@');
  if (parts.length !== 2 || !parts[0] || !parts[1] || !/^[a-z0-9._-]+$/.test(parts[0])) {
    throw new Error('Invalid LUD-16 Lightning Address format (expected user@domain).');
  }
  const [user, domain] = parts;
  const amountMsats = Math.round(params.amountSats) * 1000;
  if (amountMsats < 1000) {
    throw new Error('Amount must be at least 1 satoshi.');
  }

  const metaRes = await fetchFn(`https://${domain}/.well-known/lnurlp/${encodeURIComponent(user)}`, {
    headers: { Accept: 'application/json' },
  });
  if (!metaRes.ok) {
    throw new Error(`LNURL-pay discovery failed (${metaRes.status}).`);
  }
  const meta = (await metaRes.json()) as {
    callback?: string;
    minSendable?: number;
    maxSendable?: number;
    commentAllowed?: number;
  };
  if (!meta.callback || !meta.callback.startsWith('https://')) {
    throw new Error('LNURL-pay endpoint returned an invalid HTTPS callback.');
  }
  if (typeof meta.minSendable === 'number' && amountMsats < meta.minSendable) {
    throw new Error(`Amount below minimum sendable (${Math.ceil(meta.minSendable / 1000)} sats).`);
  }
  if (typeof meta.maxSendable === 'number' && amountMsats > meta.maxSendable) {
    throw new Error(`Amount exceeds maximum sendable (${Math.floor(meta.maxSendable / 1000)} sats).`);
  }

  const cbUrl = new URL(meta.callback);
  cbUrl.searchParams.set('amount', String(amountMsats));
  if (params.comment && (meta.commentAllowed ?? 0) > 0) {
    cbUrl.searchParams.set('comment', params.comment.slice(0, meta.commentAllowed));
  }

  const invRes = await fetchFn(cbUrl.toString(), { headers: { Accept: 'application/json' } });
  if (!invRes.ok) {
    throw new Error(`LNURL-pay invoice request failed (${invRes.status}).`);
  }
  const inv = (await invRes.json()) as { pr?: string; verify?: string; reason?: string };
  if (!inv.pr || !/^ln(bc|tb)/i.test(inv.pr)) {
    throw new Error(inv.reason || 'LNURL-pay callback did not return a valid BOLT-11 invoice.');
  }

  return {
    bolt11: inv.pr,
    verifyUrl: typeof inv.verify === 'string' && inv.verify.startsWith('https://') ? inv.verify : null,
  };
}

export interface MempoolSettlementStatus {
  paid: boolean;
  confirmedSats: number;
  unconfirmedSats: number;
  totalReceivedSats: number;
  confirmedTxid: string | null;
  latestTxid: string | null;
}

/**
 * Verifies on-chain payment settlement for a derived unique invoice address via `mempool.space`
 * (or any Esplora-compatible endpoint such as a self-hosted mempool/electrs instance).
 */
export async function verifyAddressPaymentOnMempool(params: {
  address: string;
  expectedSats: number;
  allowZeroConf?: boolean;
  esploraBaseUrl?: string;
  fetchImpl?: typeof fetch;
}): Promise<MempoolSettlementStatus> {
  const fetchFn = params.fetchImpl ?? fetch;
  const base = (params.esploraBaseUrl || 'https://mempool.space/api').replace(/\/+$/, '');
  const res = await fetchFn(`${base}/address/${encodeURIComponent(params.address)}/txs`, {
    headers: { Accept: 'application/json' },
  });
  if (!res.ok) {
    throw new Error(`Esplora address query failed (${res.status}).`);
  }

  const txs = (await res.json()) as Array<{
    txid?: string;
    status?: { confirmed?: boolean };
    vout?: Array<{ scriptpubkey_address?: string; value?: number }>;
  }>;

  let confirmedSats = 0;
  let unconfirmedSats = 0;
  let confirmedTxid: string | null = null;
  let latestTxid: string | null = null;

  for (const tx of txs) {
    let matchedSats = 0;
    for (const out of tx.vout || []) {
      if (out.scriptpubkey_address === params.address && typeof out.value === 'number') {
        matchedSats += out.value;
      }
    }
    if (matchedSats > 0) {
      if (!latestTxid && tx.txid) latestTxid = tx.txid;
      if (tx.status?.confirmed) {
        confirmedSats += matchedSats;
        if (!confirmedTxid && tx.txid) confirmedTxid = tx.txid;
      } else {
        unconfirmedSats += matchedSats;
      }
    }
  }

  const totalReceivedSats = confirmedSats + unconfirmedSats;
  const paid = params.allowZeroConf
    ? totalReceivedSats >= params.expectedSats
    : confirmedSats >= params.expectedSats;

  return {
    paid,
    confirmedSats,
    unconfirmedSats,
    totalReceivedSats,
    confirmedTxid,
    latestTxid,
  };
}

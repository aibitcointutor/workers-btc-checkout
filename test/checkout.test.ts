import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  buildBip21UnifiedUri,
  deriveWatchOnlyBech32Address,
  parseWatchOnlyExtendedPubKey,
  requestLud16LightningInvoice,
  ripemd160,
  verifyAddressPaymentOnMempool,
} from '../src/index.ts';

describe('workers-btc-checkout (zero-dependency BIP-84 & Lightning)', () => {
  it('matches official BIP-84 specification zpub -> bc1q address test vectors and ISO RIPEMD-160 vector', async () => {
    // ISO/IEC 10118-3 RIPEMD-160("abc") standard test vector
    const rmdHex = Array.from(ripemd160(new TextEncoder().encode('abc')))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    assert.equal(rmdHex, '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc');

    // Official BIP-0084 Account 0 extended public key test vector:
    // Mnemonic: abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about
    // Path m/84'/0'/0'
    const bip84TestZpub =
      'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs';

    const addr0 = await deriveWatchOnlyBech32Address({
      extendedPubKey: bip84TestZpub,
      chain: 0,
      index: 0,
    });
    const addr1 = await deriveWatchOnlyBech32Address({
      extendedPubKey: bip84TestZpub,
      chain: 0,
      index: 1,
    });
    const change0 = await deriveWatchOnlyBech32Address({
      extendedPubKey: bip84TestZpub,
      chain: 1,
      index: 0,
    });

    assert.equal(addr0, 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu');
    assert.equal(addr1, 'bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g');
    assert.equal(change0, 'bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el');
  });

  it('strictly rejects private extended keys (xprv/zprv) to prevent server key exposure', () => {
    const bip84TestZprv =
      'zprvAdG4iTXWBoARxkkzNpNh8r6Qag3irQB8PzEMkAFeTRXxHpbF9z4QgEvBRmfvqWvGp42t42nvgGpNgYSJA9iefm1yYNZKEm7z6qUWCroSQnE';
    assert.throws(() => parseWatchOnlyExtendedPubKey(bip84TestZprv), /SECURITY VIOLATION/);
  });

  it('builds BIP-21 unified URIs, fetches LUD-16 LNURL-pay invoices, and verifies Esplora/mempool settlement', async () => {
    const uri = buildBip21UnifiedUri({
      address: 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu',
      amountSats: 215_000,
      label: 'AI Bitcoin Tutor Annual',
      lightningInvoice: 'lnbc2150u1ptestinvoice',
    });
    assert.ok(uri.startsWith('bitcoin:bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu?'));
    assert.ok(uri.includes('amount=0.00215000'));
    assert.ok(uri.includes('lightning=LNBC2150U1PTESTINVOICE'));

    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.includes('/.well-known/lnurlp/sats')) {
        return new Response(
          JSON.stringify({
            callback: 'https://pay.example.com/lnurl/cb',
            minSendable: 1000,
            maxSendable: 100_000_000_000,
            commentAllowed: 64,
          }),
          { status: 200 },
        );
      }
      if (url.startsWith('https://pay.example.com/lnurl/cb')) {
        return new Response(
          JSON.stringify({
            pr: 'lnbc210000n1pverifiedbolt11',
            verify: 'https://pay.example.com/lnurl/verify/123',
          }),
          { status: 200 },
        );
      }
      if (url.includes('/address/bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu/txs')) {
        return new Response(
          JSON.stringify([
            {
              txid: 'tx_confirmed_abc123',
              status: { confirmed: true },
              vout: [
                {
                  scriptpubkey_address: 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu',
                  value: 215_000,
                },
              ],
            },
          ]),
          { status: 200 },
        );
      }
      return new Response('Not found', { status: 404 });
    };

    const ln = await requestLud16LightningInvoice({
      lightningAddress: 'sats@pay.example.com',
      amountSats: 21_000,
      comment: 'Invoice #42',
      fetchImpl: mockFetch,
    });
    assert.equal(ln.bolt11, 'lnbc210000n1pverifiedbolt11');

    const status = await verifyAddressPaymentOnMempool({
      address: 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu',
      expectedSats: 215_000,
      fetchImpl: mockFetch,
    });
    assert.equal(status.paid, true);
    assert.equal(status.confirmedSats, 215_000);
    assert.equal(status.confirmedTxid, 'tx_confirmed_abc123');
  });
});

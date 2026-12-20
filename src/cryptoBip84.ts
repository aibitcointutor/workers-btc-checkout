/**
 * Zero-dependency cryptographic primitives for non-custodial watch-only BIP-32 / BIP-84
 * public key derivation on Cloudflare Workers, Browsers, Deno, Bun, and Node 22+.
 *
 * Zero npm dependencies = zero supply-chain attack surface.
 */

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr32(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

function rotl32(x: number, n: number): number {
  return ((x << n) | (x >>> (32 - n))) >>> 0;
}

export function sha256(data: Uint8Array): Uint8Array {
  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const bitLen = data.length * 8;
  const padLen = ((data.length + 9 + 63) >> 6) << 6;
  const padded = new Uint8Array(padLen);
  padded.set(data);
  padded[data.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(padLen - 4, bitLen >>> 0, false);

  const w = new Uint32Array(64);
  for (let offset = 0; offset < padLen; offset += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(offset + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  ov.setUint32(0, h0, false); ov.setUint32(4, h1, false); ov.setUint32(8, h2, false); ov.setUint32(12, h3, false);
  ov.setUint32(16, h4, false); ov.setUint32(20, h5, false); ov.setUint32(24, h6, false); ov.setUint32(28, h7, false);
  return out;
}

const R_L = [
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
  7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
  3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
  1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
  4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
];
const R_R = [
  5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
  6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
  15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
  8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
  12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
];
const S_L = [
  11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
  7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
  11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
  11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
  9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
];
const S_R = [
  8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
  9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
  9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
  15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
  8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
];

function rmdF(j: number, x: number, y: number, z: number): number {
  if (j < 16) return (x ^ y ^ z) >>> 0;
  if (j < 32) return ((x & y) | (~x & z)) >>> 0;
  if (j < 48) return ((x | ~y) ^ z) >>> 0;
  if (j < 64) return ((x & z) | (y & ~z)) >>> 0;
  return (x ^ (y | ~z)) >>> 0;
}

const K_L = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];
const K_R = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000];

export function ripemd160(data: Uint8Array): Uint8Array {
  let h0 = 0x67452301;
  let h1 = 0xefcdab89;
  let h2 = 0x98badcfe;
  let h3 = 0x10325476;
  let h4 = 0xc3d2e1f0;

  const bitLen = data.length * 8;
  const padLen = ((data.length + 9 + 63) >> 6) << 6;
  const padded = new Uint8Array(padLen);
  padded.set(data);
  padded[data.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padLen - 8, bitLen >>> 0, true);
  view.setUint32(padLen - 4, Math.floor(bitLen / 0x100000000), true);

  const X = new Uint32Array(16);
  for (let offset = 0; offset < padLen; offset += 64) {
    for (let i = 0; i < 16; i++) X[i] = view.getUint32(offset + i * 4, true);

    let al = h0, bl = h1, cl = h2, dl = h3, el = h4;
    let ar = h0, br = h1, cr = h2, dr = h3, er = h4;

    for (let j = 0; j < 80; j++) {
      const round = j >> 4;
      const tl = (rotl32((al + rmdF(j, bl, cl, dl) + X[R_L[j]] + K_L[round]) >>> 0, S_L[j]) + el) >>> 0;
      al = el; el = dl; dl = rotl32(cl, 10); cl = bl; bl = tl;

      const tr = (rotl32((ar + rmdF(79 - j, br, cr, dr) + X[R_R[j]] + K_R[round]) >>> 0, S_R[j]) + er) >>> 0;
      ar = er; er = dr; dr = rotl32(cr, 10); cr = br; br = tr;
    }

    const t = (h1 + cl + dr) >>> 0;
    h1 = (h2 + dl + er) >>> 0;
    h2 = (h3 + el + ar) >>> 0;
    h3 = (h4 + al + br) >>> 0;
    h4 = (h0 + bl + cr) >>> 0;
    h0 = t;
  }

  const out = new Uint8Array(20);
  const ov = new DataView(out.buffer);
  ov.setUint32(0, h0, true); ov.setUint32(4, h1, true); ov.setUint32(8, h2, true);
  ov.setUint32(12, h3, true); ov.setUint32(16, h4, true);
  return out;
}

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_MAP = (() => {
  const m = new Map<string, number>();
  for (let i = 0; i < BASE58_ALPHABET.length; i++) m.set(BASE58_ALPHABET[i], i);
  return m;
})();

export function decodeBase58Check(input: string): Uint8Array {
  let num = 0n;
  for (let i = 0; i < input.length; i++) {
    const val = BASE58_MAP.get(input[i]);
    if (val === undefined) throw new Error(`Invalid Base58 character "${input[i]}"`);
    num = num * 58n + BigInt(val);
  }
  const hex = num === 0n ? '' : num.toString(16);
  const paddedHex = hex.length % 2 === 1 ? `0${hex}` : hex;
  const rawBytes = new Uint8Array(paddedHex.length / 2);
  for (let i = 0; i < rawBytes.length; i++) {
    rawBytes[i] = parseInt(paddedHex.slice(i * 2, i * 2 + 2), 16);
  }
  let leadingZeros = 0;
  while (leadingZeros < input.length && input[leadingZeros] === '1') leadingZeros++;

  const full = new Uint8Array(leadingZeros + rawBytes.length);
  full.set(rawBytes, leadingZeros);
  if (full.length < 5) throw new Error('Base58Check payload too short.');

  const payload = full.subarray(0, full.length - 4);
  const checksum = full.subarray(full.length - 4);
  const hash = sha256(sha256(payload));
  if (hash[0] !== checksum[0] || hash[1] !== checksum[1] || hash[2] !== checksum[2] || hash[3] !== checksum[3]) {
    throw new Error('Base58Check checksum mismatch.');
  }
  return payload;
}

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function bech32Polymod(values: readonly number[]): number {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((top >>> i) & 1) chk ^= BECH32_GEN[i];
    }
  }
  return chk >>> 0;
}

function bech32HrpExpand(hrp: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >>> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

export function convertBitsTo5BitWords(bytes: Uint8Array): number[] {
  let acc = 0;
  let bits = 0;
  const out: number[] = [];
  for (const value of bytes) {
    acc = (acc << 8) | value;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out.push((acc >>> bits) & 31);
    }
  }
  if (bits > 0) {
    out.push((acc << (5 - bits)) & 31);
  }
  return out;
}

export function encodeBech32SegwitV0(hrp: 'bc' | 'tb', hash160: Uint8Array): string {
  const words = [0, ...convertBitsTo5BitWords(hash160)];
  const values = [...bech32HrpExpand(hrp), ...words, 0, 0, 0, 0, 0, 0];
  const mod = bech32Polymod(values) ^ 1;
  const checksum: number[] = [];
  for (let p = 0; p < 6; p++) {
    checksum.push((mod >>> (5 * (5 - p))) & 31);
  }
  return `${hrp}1${[...words, ...checksum].map((d) => BECH32_CHARSET[d]).join('')}`;
}

// --- Pure BigInt secp256k1 Point Math for BIP-32 Non-Hardened Public Child Derivation (`CKDpub`) ---

const SECP_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP_GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const SECP_GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

interface AffinePoint {
  x: bigint;
  y: bigint;
}

function mod(a: bigint, m = SECP_P): bigint {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modPow(base: bigint, exp: bigint, m = SECP_P): bigint {
  let result = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return result;
}

function modInverse(a: bigint, m = SECP_P): bigint {
  let [oldR, r] = [mod(a, m), m];
  let [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  if (oldR !== 1n) throw new Error('Element is not invertible.');
  return mod(oldS, m);
}

function pointAdd(p1: AffinePoint | null, p2: AffinePoint | null): AffinePoint | null {
  if (!p1) return p2;
  if (!p2) return p1;
  if (p1.x === p2.x) {
    if (mod(p1.y + p2.y) === 0n) return null;
    const lam = mod(3n * p1.x * p1.x * modInverse(2n * p1.y));
    const x3 = mod(lam * lam - 2n * p1.x);
    const y3 = mod(lam * (p1.x - x3) - p1.y);
    return { x: x3, y: y3 };
  }
  const lam = mod((p2.y - p1.y) * modInverse(p2.x - p1.x));
  const x3 = mod(lam * lam - p1.x - p2.x);
  const y3 = mod(lam * (p1.x - x3) - p1.y);
  return { x: x3, y: y3 };
}

function pointMultiplyGenerator(scalar: bigint): AffinePoint {
  let k = scalar;
  if (k <= 0n || k >= SECP_N) throw new Error('Invalid secp256k1 scalar.');
  let result: AffinePoint | null = null;
  let addend: AffinePoint | null = { x: SECP_GX, y: SECP_GY };
  while (k > 0n) {
    if (k & 1n) result = pointAdd(result, addend);
    addend = pointAdd(addend, addend);
    k >>= 1n;
  }
  if (!result) throw new Error('Point at infinity.');
  return result;
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, '0');
  return BigInt(`0x${hex}`);
}

function bigIntTo32Bytes(n: bigint): Uint8Array {
  const hex = n.toString(16).padStart(64, '0');
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function decompressSecp256k1PublicKey(pub33: Uint8Array): AffinePoint {
  if (pub33.length !== 33 || (pub33[0] !== 0x02 && pub33[0] !== 0x03)) {
    throw new Error('Expected 33-byte compressed secp256k1 public key.');
  }
  const x = bytesToBigInt(pub33.subarray(1));
  if (x <= 0n || x >= SECP_P) throw new Error('Public key x-coordinate out of range.');
  const ySq = mod(x * x * x + 7n);
  let y = modPow(ySq, (SECP_P + 1n) / 4n);
  if (mod(y * y) !== ySq) throw new Error('Point is not on secp256k1 curve.');
  const isOdd = (y & 1n) === 1n;
  const wantOdd = pub33[0] === 0x03;
  if (isOdd !== wantOdd) y = SECP_P - y;
  return { x, y };
}

export function compressSecp256k1PublicKey(pt: AffinePoint): Uint8Array {
  const out = new Uint8Array(33);
  out[0] = (pt.y & 1n) === 1n ? 0x03 : 0x02;
  out.set(bigIntTo32Bytes(pt.x), 1);
  return out;
}

export async function deriveBip32PublicChild(
  parentPubKey33: Uint8Array,
  parentChainCode32: Uint8Array,
  index: number,
): Promise<{ publicKey: Uint8Array; chainCode: Uint8Array }> {
  if (!Number.isInteger(index) || index < 0 || index >= 0x80000000) {
    throw new Error('Watch-only public keys can only derive non-hardened child indices (0..2147483647).');
  }
  const msg = new Uint8Array(37);
  msg.set(parentPubKey33, 0);
  new DataView(msg.buffer).setUint32(33, index, false);

  const keyCopy = parentChainCode32.slice().buffer as ArrayBuffer;
  const hmacKey = await crypto.subtle.importKey(
    'raw',
    keyCopy,
    { name: 'HMAC', hash: 'SHA-512' },
    false,
    ['sign'],
  );
  const I = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, msg.buffer as ArrayBuffer));
  const IL = bytesToBigInt(I.subarray(0, 32));
  const IR = I.subarray(32, 64);

  if (IL === 0n || IL >= SECP_N) {
    throw new Error('Derived BIP-32 IL scalar out of secp256k1 curve range.');
  }

  const parentPt = decompressSecp256k1PublicKey(parentPubKey33);
  const childPt = pointAdd(pointMultiplyGenerator(IL), parentPt);
  if (!childPt) {
    throw new Error('Derived BIP-32 child point is at infinity.');
  }

  return {
    publicKey: compressSecp256k1PublicKey(childPt),
    chainCode: IR,
  };
}

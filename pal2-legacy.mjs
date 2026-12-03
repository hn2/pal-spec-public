// Independent checks for the PAL/2.0 legacy vectors (spec/v2/PAL-2.0-LEGACY.md). Node built-ins only.
// Written from the reference behaviour of @hn2/protocol 9.x so that a second implementation can be compared with the vectors;
// production code uses hn2/pal-core.
import { createHash, createHmac, timingSafeEqual, createPrivateKey, createPublicKey, hkdfSync, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { ed25519PublicKey, edPublicToX25519, edSeedToX25519, sealOpen, seal, x25519 } from './sealedbox.mjs';

const ED_PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED_SPKI = Buffer.from('302a300506032b6570032100', 'hex');
const sha384 = (b) => createHash('sha384').update(b).digest();

// ---- Envelope (spec section 2) ----

function sortKeys(value) {
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(sortKeys);
  const sorted = {};
  for (const key of Object.keys(value).sort()) sorted[key] = sortKeys(value[key]);
  return sorted;
}

export const canonicalize = (obj) => JSON.stringify(sortKeys(obj));

export function envelopeSigningHash(envelope) {
  const { sig: _sig, ...rest } = envelope;
  return sha384(Buffer.from(canonicalize(rest)));
}

export function signEnvelope(envelope, edSeed) {
  const { sig: _sig, ...rest } = envelope;
  const key = createPrivateKey({ key: Buffer.concat([ED_PKCS8, edSeed]), format: 'der', type: 'pkcs8' });
  return { ...rest, sig: cryptoSign(null, envelopeSigningHash(rest), key).toString('hex') };
}

export function verifyEnvelopeSignature(envelope) {
  try {
    if (typeof envelope.from !== 'string' || envelope.from.length !== 64 || typeof envelope.sig !== 'string') return false;
    const key = createPublicKey({ key: Buffer.concat([ED_SPKI, Buffer.from(envelope.from, 'hex')]), format: 'der', type: 'spki' });
    return cryptoVerify(null, envelopeSigningHash(envelope), key, Buffer.from(envelope.sig, 'hex'));
  } catch {
    return false;
  }
}

// Returns the payload object, or null when the box does not open for this Ed25519 seed or the plaintext is not JSON.
export function openEnvelopePayload(envelope, edSeed) {
  if (!envelope.payload?._enc) return envelope.payload;
  const plain = sealOpen(Buffer.from(envelope.payload._cipher, 'hex'), edSeedToX25519(edSeed));
  if (!plain) return null;
  try {
    const parsed = JSON.parse(plain.toString());
    if (parsed && typeof parsed === 'object' && '_pad' in parsed) {
      const { _pad, ...rest } = parsed;
      return rest;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function sealForEdPublicKey(plain, recipientEdPk, ephemeralSk) {
  return seal(plain, edPublicToX25519(recipientEdPk), ephemeralSk);
}

export { ed25519PublicKey, edSeedToX25519, x25519 };

// ---- Double Ratchet (spec section 3) ----

export function kdfRk(rootKey, dhOutput) {
  const out = Buffer.from(hkdfSync('sha384', dhOutput, rootKey, Buffer.from('pal-ratchet-root'), 64));
  return [out.subarray(0, 32), out.subarray(32, 64)];
}

export function kdfCk(chainKey) {
  const newChainKey = createHmac('sha384', chainKey).update(Buffer.from([0x02])).digest().subarray(0, 32);
  const messageKey = createHmac('sha384', chainKey).update(Buffer.from([0x01])).digest().subarray(0, 32);
  return [newChainKey, messageKey];
}

// XSalsa20-Poly1305 (NaCl crypto_secretbox_easy), written for the vectors: node:crypto has neither Salsa20 nor Poly1305.
const rotl = (v, n) => ((v << n) | (v >>> (32 - n))) >>> 0;
const SIGMA = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

function salsaRounds(x) {
  for (let i = 0; i < 10; i++) {
    x[4] ^= rotl((x[0] + x[12]) >>> 0, 7); x[8] ^= rotl((x[4] + x[0]) >>> 0, 9); x[12] ^= rotl((x[8] + x[4]) >>> 0, 13); x[0] ^= rotl((x[12] + x[8]) >>> 0, 18);
    x[9] ^= rotl((x[5] + x[1]) >>> 0, 7); x[13] ^= rotl((x[9] + x[5]) >>> 0, 9); x[1] ^= rotl((x[13] + x[9]) >>> 0, 13); x[5] ^= rotl((x[1] + x[13]) >>> 0, 18);
    x[14] ^= rotl((x[10] + x[6]) >>> 0, 7); x[2] ^= rotl((x[14] + x[10]) >>> 0, 9); x[6] ^= rotl((x[2] + x[14]) >>> 0, 13); x[10] ^= rotl((x[6] + x[2]) >>> 0, 18);
    x[3] ^= rotl((x[15] + x[11]) >>> 0, 7); x[7] ^= rotl((x[3] + x[15]) >>> 0, 9); x[11] ^= rotl((x[7] + x[3]) >>> 0, 13); x[15] ^= rotl((x[11] + x[7]) >>> 0, 18);
    x[1] ^= rotl((x[0] + x[3]) >>> 0, 7); x[2] ^= rotl((x[1] + x[0]) >>> 0, 9); x[3] ^= rotl((x[2] + x[1]) >>> 0, 13); x[0] ^= rotl((x[3] + x[2]) >>> 0, 18);
    x[6] ^= rotl((x[5] + x[4]) >>> 0, 7); x[7] ^= rotl((x[6] + x[5]) >>> 0, 9); x[4] ^= rotl((x[7] + x[6]) >>> 0, 13); x[5] ^= rotl((x[4] + x[7]) >>> 0, 18);
    x[11] ^= rotl((x[10] + x[9]) >>> 0, 7); x[8] ^= rotl((x[11] + x[10]) >>> 0, 9); x[9] ^= rotl((x[8] + x[11]) >>> 0, 13); x[10] ^= rotl((x[9] + x[8]) >>> 0, 18);
    x[12] ^= rotl((x[15] + x[14]) >>> 0, 7); x[13] ^= rotl((x[12] + x[15]) >>> 0, 9); x[14] ^= rotl((x[13] + x[12]) >>> 0, 13); x[15] ^= rotl((x[14] + x[13]) >>> 0, 18);
  }
}

const words = (buf) => Array.from({ length: buf.length / 4 }, (_, i) => buf.readUInt32LE(i * 4));

function hsalsa20(key, input16) {
  const k = words(key);
  const n = words(input16);
  const x = [SIGMA[0], k[0], k[1], k[2], k[3], SIGMA[1], n[0], n[1], n[2], n[3], SIGMA[2], k[4], k[5], k[6], k[7], SIGMA[3]];
  salsaRounds(x);
  const out = Buffer.alloc(32);
  [0, 5, 10, 15, 6, 7, 8, 9].forEach((w, i) => out.writeUInt32LE(x[w] >>> 0, i * 4));
  return out;
}

function xsalsa20Stream(key, nonce24, length) {
  const sub = words(hsalsa20(key, nonce24.subarray(0, 16)));
  const n = words(nonce24.subarray(16, 24));
  const out = Buffer.alloc(Math.ceil(length / 64) * 64);
  for (let block = 0; block * 64 < length; block++) {
    const init = [SIGMA[0], sub[0], sub[1], sub[2], sub[3], SIGMA[1], n[0], n[1], block >>> 0, Math.floor(block / 2 ** 32), SIGMA[2], sub[4], sub[5], sub[6], sub[7], SIGMA[3]];
    const x = init.slice();
    salsaRounds(x);
    for (let i = 0; i < 16; i++) out.writeUInt32LE((x[i] + init[i]) >>> 0, block * 64 + i * 4);
  }
  return out.subarray(0, length);
}

const leBig = (b) => BigInt('0x' + (Buffer.from(b).reverse().toString('hex') || '0'));

function poly1305(key32, message) {
  const p = (1n << 130n) - 5n;
  const r = leBig(key32.subarray(0, 16)) & 0x0ffffffc0ffffffc0ffffffc0fffffffn;
  const s = leBig(key32.subarray(16, 32));
  let acc = 0n;
  for (let i = 0; i < message.length; i += 16) {
    const block = message.subarray(i, i + 16);
    acc = ((acc + leBig(block) + (1n << BigInt(8 * block.length))) * r) % p;
  }
  return Buffer.from(((acc + s) & ((1n << 128n) - 1n)).toString(16).padStart(32, '0'), 'hex').reverse();
}

export function secretboxSeal(plain, nonce24, key32) {
  const stream = xsalsa20Stream(key32, nonce24, 32 + plain.length);
  const cipher = Buffer.from(plain.map((b, i) => b ^ stream[32 + i]));
  return Buffer.concat([poly1305(stream.subarray(0, 32), cipher), cipher]);
}

// Returns the plaintext, or null when the box does not authenticate.
export function secretboxOpen(box, nonce24, key32) {
  if (box.length < 16) return null;
  const cipher = box.subarray(16);
  const stream = xsalsa20Stream(key32, nonce24, 32 + cipher.length);
  const tag = poly1305(stream.subarray(0, 32), cipher);
  if (!timingSafeEqual(tag, box.subarray(0, 16))) return null;
  return Buffer.from(cipher.map((b, i) => b ^ stream[32 + i]));
}

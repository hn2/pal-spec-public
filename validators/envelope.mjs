// Validator of the sync envelope v2 vectors (spec 16, Draft 0.7.6). Independent of pal-core: node:crypto through cnsa2.mjs only.
import { readFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as c2 from '../cnsa2.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const vectorFile = (name) => JSON.parse(readFileSync(join(root, 'test-vectors', 'v3', name), 'utf8'));
const unhex = (h) => Buffer.from(h, 'hex');
const hex = (b) => Buffer.from(b).toString('hex');
const failer = (label) => (m) => { throw new Error(`${label}: ${m}`); };

const B64URL = /^[A-Za-z0-9_-]+$/;
const b64Length = (bytes) => Math.ceil((bytes * 4) / 3);

// Canonical bytes of one unpadded base64url string, or null: a second spelling of the same bytes is not canonical.
const fromB64url = (s, bytes) => {
  if (typeof s !== 'string' || s.length !== b64Length(bytes) || !B64URL.test(s)) return null;
  const buf = Buffer.from(s, 'base64url');
  return buf.length === bytes && buf.toString('base64url') === s ? buf : null;
};

const sortKeys = (v) => (v === null || typeof v !== 'object' ? v : Array.isArray(v) ? v.map(sortKeys) : Object.fromEntries(Object.keys(v).sort().map((k) => [k, sortKeys(v[k])])));
export const canonicalJson = (o) => JSON.stringify(sortKeys(o));
export const signingHash = (envelope) => { const { sig: _s, ...rest } = envelope; return c2.sha384(Buffer.from(canonicalJson(rest), 'utf8')); };

// Wire form -> in-memory form (16.2). A from or sig that is present and not the canonical compact form is E_INVALID, and so is
// a sealed _cipher without _b64 true or that is not canonical unpadded base64url.
export function decodeWire(wire) {
  const out = { ...wire };
  for (const [name, bytes] of [['from', c2.SIZES.dsaPublicKey], ['sig', c2.SIZES.dsaSignature]]) {
    if (wire[name] === undefined || wire[name] === null) continue;
    const buf = fromB64url(wire[name], bytes);
    if (!buf) return { error: 'E_INVALID' };
    out[name] = hex(buf);
  }
  const p = wire.payload;
  if (p && typeof p === 'object' && p._cipher !== undefined) {
    if (p._b64 !== true) return { error: 'E_INVALID' };
    const { _b64, ...rest } = p;
    const cipher = typeof rest._cipher === 'string' && B64URL.test(rest._cipher) ? Buffer.from(rest._cipher, 'base64url') : null;
    if (!cipher || cipher.toString('base64url') !== rest._cipher) return { error: 'E_INVALID' };
    out.payload = { ...rest, _cipher: hex(cipher) };
  }
  return { envelope: out };
}

export function encodeWire(envelope) {
  const out = { ...envelope, from: unhex(envelope.from).toString('base64url'), sig: unhex(envelope.sig).toString('base64url') };
  if (typeof envelope.payload?._cipher === 'string') out.payload = { ...envelope.payload, _cipher: unhex(envelope.payload._cipher).toString('base64url'), _b64: true };
  return out;
}

export const signatureOk = (envelope, context) => (
  typeof envelope.from === 'string' && envelope.from.length === c2.SIZES.dsaPublicKey * 2 && typeof envelope.sig === 'string'
  && c2.dsaVerify(unhex(envelope.sig), signingHash(envelope), unhex(envelope.from), context)
);

export function receive(wire, context) {
  const d = decodeWire(wire);
  if (d.error) return d.error;
  if (d.envelope.v !== 2) return 'E_VERSION_MISMATCH';
  return signatureOk(d.envelope, context) ? 'ok' : 'E_UNAUTHORIZED';
}

export function runEnvelopeValidation(v = vectorFile('pal3-v0.7-envelope-vectors.json')) {
  const fail = failer('sync envelope vectors (16)');
  if (v.context !== 'pal2-envelope-v2') fail('context');
  if (v.sizes.fromCompactChars !== b64Length(c2.SIZES.dsaPublicKey) || v.sizes.sigCompactChars !== b64Length(c2.SIZES.dsaSignature)
    || v.sizes.fromHexChars !== 2 * c2.SIZES.dsaPublicKey || v.sizes.sigHexChars !== 2 * c2.SIZES.dsaSignature) fail('sizes');
  const kd = v.kemDerivation;
  const kemSeed = c2.hkdf384(unhex(kd.dsaSeedHex), Buffer.alloc(0), kd.label, c2.SIZES.kemSeed);
  if (kd.label !== 'pal2-envelope-kem-v2' || hex(kemSeed) !== kd.kemSeedHex) fail('kem seed');
  if (hex(c2.kemPublicKey(kemSeed)) !== kd.kemPublicKeyHex) fail('kem public key');
  if (hex(c2.dsaPublicKey(unhex(kd.dsaSeedHex))) !== v.recipientDsaPublicKeyHex) fail('recipient key');
  for (const needed of ['plain', 'sealed']) if (!v.positive.some((p) => p.name === needed)) fail(`${needed} is required`);
  for (const p of v.positive) {
    const e = p.inMemory;
    if (e.v !== 2 || e.from !== v.senderDsaPublicKeyHex) fail(`${p.name}: sender`);
    if (e.from.length !== v.sizes.fromHexChars || e.sig.length !== v.sizes.sigHexChars || e.from !== e.from.toLowerCase()) fail(`${p.name}: hex form`);
    const { sig: _s, ...unsigned } = e;
    if (canonicalJson(unsigned) !== p.canonicalUnsigned) fail(`${p.name}: canonical bytes`);
    if (hex(signingHash(e)) !== p.signingHashHex) fail(`${p.name}: signing hash`);
    if (!signatureOk(e, v.context)) fail(`${p.name}: signature`);
    if (signatureOk(e, 'pal3-signal-v2')) fail(`${p.name}: signature verifies under another context`);
    if (!isDeepStrictEqual(encodeWire(e), p.wire)) fail(`${p.name}: wire form`);
    const d = decodeWire(p.wire);
    if (d.error || !isDeepStrictEqual(d.envelope, e)) fail(`${p.name}: decoded wire form`);
    if (p.wire.from.length !== v.sizes.fromCompactChars || p.wire.sig.length !== v.sizes.sigCompactChars) fail(`${p.name}: compact lengths`);
    if (Buffer.byteLength(JSON.stringify(p.wire)) !== p.wireJsonBytes || Buffer.byteLength(JSON.stringify(e)) !== p.inMemoryJsonBytes) fail(`${p.name}: JSON sizes`);
    if (p.wireJsonBytes >= p.inMemoryJsonBytes) fail(`${p.name}: the wire form is not smaller`);
    if (e.payload._enc) {
      if (p.wire.payload._b64 !== true || '_b64' in e.payload) fail(`${p.name}: _b64 flag`);
      const plain = c2.sealOpen(kemSeed, unhex(e.payload._cipher), Buffer.alloc(0));
      if (hex(plain) !== p.sealedPlaintextHex) fail(`${p.name}: sealed plaintext`);
      const { _pad, ...rest } = JSON.parse(plain.toString('utf8'));
      if (typeof _pad !== 'string' || _pad.length < 32 || _pad.length > 512 || !isDeepStrictEqual(rest, p.opens)) fail(`${p.name}: payload`);
    }
    if (receive(p.wire, v.context) !== 'ok') fail(`${p.name}: receive`);
  }
  for (const needed of ['hexWireForm', 'hexFromOnly', 'hexSigOnly', 'fromTruncated', 'sigPadded', 'sigStandardBase64Alphabet', 'sigNonCanonicalTrailingBits', 'versionOne', 'payloadChangedAfterSigning', 'relayFlagAddedAfterSigning', 'signatureBitFlipped', 'cipherNotCanonical', 'cipherHexWithB64Flag', 'cipherHexWithoutB64Flag']) {
    if (!v.rejected.some((r) => r.name === needed)) fail(`${needed} is required`);
  }
  for (const r of v.rejected) {
    const got = receive(r.wire, v.context);
    if (got !== r.expectedError) fail(`${r.name}: expected ${r.expectedError}, got ${got}`);
  }
  return { ok: true, version: v.specVersion, positive: v.positive.length, negative: v.rejected.length };
}

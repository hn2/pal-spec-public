// Generates test-vectors/v3/pal3-v0.7-envelope-vectors.json (spec 16, sync envelope v2) with @hn2/protocol 11.3.0.
// Run: node bin/generate-v0.7-envelope-vectors.mjs --pal-core <path> [--out <file>]
// <path> holds packages/protocol/lib and node_modules: a hn2/pal-core checkout, or the published package unpacked as
//   <path>/packages/protocol/lib (copy of node_modules/@hn2/protocol/lib) with its dependencies in <path>/node_modules.
// Envelopes are built here from the construction of spec 16 with deterministic signatures and encapsulations; the reference
// implementation (toWire, fromWire, verify, verifySignatures, decrypt of envelope.js) must give the same decision.
import { writeFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadCnsa2, palCoreArg } from './cnsa2-reference.mjs';

const { palCore, out: outArg } = palCoreArg('node bin/generate-v0.7-envelope-vectors.mjs --pal-core <path> [--out <file>]');
const out = outArg || resolve(dirname(fileURLToPath(import.meta.url)), '../test-vectors/v3/pal3-v0.7-envelope-vectors.json');
const { crypto: c, sign, seal, seed, signKeyPair, lib, hex } = await loadCnsa2(palCore);
const env = await lib('envelope.js');
env.configureEnvelope({ clockSkewMs: 1e15 });

const CONTEXT = 'pal2-envelope-v2';
const KEM_LABEL = 'pal2-envelope-kem-v2';
const sender = signKeyPair('envelope-sender');
const senderSeed = seed('dsa-envelope-sender');
const recipient = signKeyPair('envelope-recipient');
const recipientSeed = seed('dsa-envelope-recipient');
const recipientKem = env.envelopeKemKeyPair({ publicKey: recipient.publicKey, privateKey: recipientSeed });
const recipientKemSeed = c.hkdf(recipientSeed, null, KEM_LABEL, 64);

const sortKeys = (v) => (v === null || typeof v !== 'object' ? v : Array.isArray(v) ? v.map(sortKeys) : Object.fromEntries(Object.keys(v).sort().map((k) => [k, sortKeys(v[k])])));
const canonical = (o) => JSON.stringify(sortKeys(o));
const signingHash = (e) => { const { sig: _s, ...rest } = e; return c.hash(canonical(rest)); };
const signed = (e) => { const { sig: _s, ...rest } = e; return { ...rest, sig: hex(sign(signingHash(rest), senderSeed, CONTEXT)) }; };
const clone = (o) => JSON.parse(JSON.stringify(o));

const base = { v: 2, type: 'chat.message', from: hex(sender.publicKey), to: hex(recipient.publicKey), id: '0b6f0a5e-0d1c-4b3e-9a57-5f0c3c9d1e21', ts: '2026-12-06T10:00:00.000Z' };
const plainPayload = { text: 'hello', n: 1, nested: { b: [2, 1], a: true } };
const plain = signed({ ...base, payload: plainPayload });

// Sealed payload: the JSON of payload plus _pad is sealed (sealed box v2, empty AAD) to the recipient's ML-KEM-1024 key.
// The pad length makes the sealed length 1 mod 3, so that the last base64url character of _cipher has unused bits.
const padFor = (n) => 'ab'.repeat(Math.ceil(n / 2)).slice(0, n);
let padLen = 40;
let sealedPlain;
let cipher;
for (;; padLen++) {
  sealedPlain = Buffer.from(JSON.stringify({ ...plainPayload, _pad: padFor(padLen) }));
  cipher = seal(recipientKem.publicKey, sealedPlain, Buffer.alloc(0), 'envelope-sealed', recipientKemSeed);
  if (cipher.length % 3 === 1) break;
}
const sealedEnv = signed({ ...base, id: '0b6f0a5e-0d1c-4b3e-9a57-5f0c3c9d1e22', type: 'share.offer', payload: { _enc: true, _cipher: hex(cipher) } });

const toWire = (e) => {
  const o = clone(e);
  o.from = Buffer.from(e.from, 'hex').toString('base64url');
  o.sig = Buffer.from(e.sig, 'hex').toString('base64url');
  if (e.payload._cipher) o.payload = { _b64: true, _cipher: Buffer.from(e.payload._cipher, 'hex').toString('base64url'), _enc: true };
  return o;
};

const positive = [];
for (const [name, e] of [['plain', plain], ['sealed', sealedEnv]]) {
  const wire = toWire(e);
  if (!isDeepStrictEqual(env.toWire(e), wire)) throw new Error(`${name}: toWire differs from the reference`);
  if (!isDeepStrictEqual(env.fromWire(clone(wire)), e)) throw new Error(`${name}: fromWire differs from the reference`);
  if (!env.verifySignatures(e) || !env.verifySignatures(wire)) throw new Error(`${name}: the reference does not verify the signature`);
  const entry = { name, inMemory: e, canonicalUnsigned: canonical((({ sig: _s, ...r }) => r)(e)), signingHashHex: hex(signingHash(e)), wire, wireJsonBytes: Buffer.byteLength(JSON.stringify(wire)), inMemoryJsonBytes: Buffer.byteLength(JSON.stringify(e)) };
  if (name === 'sealed') {
    env.clearSeenIds();
    const opened = env.decrypt(e, { publicKey: recipient.publicKey, privateKey: recipientSeed });
    if (!isDeepStrictEqual(opened, plainPayload)) throw new Error('reference decrypt differs');
    entry.sealedPlaintextHex = hex(sealedPlain);
    entry.opens = plainPayload;
  }
  positive.push(entry);
}

// receive = fromWire (strict, E_INVALID) then verify (first error code, E_VERSION_MISMATCH before anything else).
const reference = (wire) => {
  env.clearSeenIds();
  let e;
  try { e = env.fromWire(clone(wire)); } catch (err) { return err.code || String(err.message).split(':')[0]; }
  const r = env.verify(e);
  return r.valid ? 'ok' : r.errors[0].split(':')[0];
};
const rejected = [];
const add = (name, description, wire, expectedError) => {
  const got = reference(wire);
  if (got !== expectedError) throw new Error(`${name}: expected ${expectedError}, reference gave ${got}`);
  rejected.push({ name, description, wire, expectedError });
};
const w = toWire(plain);
const ws = toWire(sealedEnv);
const swap = (s, i, ch) => `${s.slice(0, i)}${ch}${s.slice(i + 1)}`;

add('hexWireForm', 'The 0.x hex wire form: from and sig in hex', { ...w, from: plain.from, sig: plain.sig }, 'E_INVALID');
add('hexFromOnly', 'from in hex, sig compact', { ...w, from: plain.from }, 'E_INVALID');
add('hexSigOnly', 'sig in hex, from compact', { ...w, sig: plain.sig }, 'E_INVALID');
add('fromTruncated', 'from one character short', { ...w, from: w.from.slice(0, -1) }, 'E_INVALID');
add('sigPadded', 'sig with the base64 padding character', { ...w, sig: `${w.sig}=` }, 'E_INVALID');
{
  const i = w.sig.search(/[-_]/);
  if (i < 0) throw new Error('no - or _ in sig');
  add('sigStandardBase64Alphabet', 'sig spelled with the + / alphabet', { ...w, sig: swap(w.sig, i, w.sig[i] === '-' ? '+' : '/') }, 'E_INVALID');
}
add('sigNonCanonicalTrailingBits', 'sig whose last character sets bits beyond the 4,627 bytes (a second spelling of the same bytes)', { ...w, sig: swap(w.sig, w.sig.length - 1, 'B') }, 'E_INVALID');
if (Buffer.from(w.sig, 'base64url').toString('base64url') !== w.sig) throw new Error('sig not canonical in the positive case');
add('fromNotAString', 'from is a number', { ...w, from: 7 }, 'E_INVALID');
add('versionOne', 'v is 1 (a pre-CNSA 2.0 envelope): rejected before anything else is read', { ...w, v: 1 }, 'E_VERSION_MISMATCH');
add('payloadChangedAfterSigning', 'A signed field changed in transit', { ...w, payload: { ...w.payload, n: 2 } }, 'E_UNAUTHORIZED');
add('typeChangedAfterSigning', 'type changed in transit', { ...w, type: 'chat.ack' }, 'E_UNAUTHORIZED');
add('relayFlagAddedAfterSigning', '_relay added in transit (it is signed)', { ...w, _relay: true }, 'E_UNAUTHORIZED');
{
  const sig = Buffer.from(plain.sig, 'hex'); sig[100] ^= 1;
  add('signatureBitFlipped', 'One bit of sig flipped', { ...w, sig: sig.toString('base64url') }, 'E_UNAUTHORIZED');
}
add('signedByAnotherKey', 'from replaced by another identity key', { ...w, from: recipient.publicKey.toString('base64url') }, 'E_UNAUTHORIZED');
add('cipherNotCanonical', 'sealed _cipher with b64 flag whose last character sets unused bits: not canonical base64url', { ...ws, payload: { ...ws.payload, _cipher: swap(ws.payload._cipher, ws.payload._cipher.length - 1, 'B') } }, 'E_INVALID');
add('cipherHexWithB64Flag', 'sealed _cipher in hex while _b64 is true: not canonical base64url', { ...ws, payload: { ...ws.payload, _cipher: sealedEnv.payload._cipher } }, 'E_INVALID');
{ const { _b64, ...noFlag } = ws.payload; add('cipherHexWithoutB64Flag', 'sealed _cipher in hex without _b64 (the earlier wire form)', { ...ws, payload: { ...noFlag, _cipher: sealedEnv.payload._cipher } }, 'E_INVALID'); }

const kemDerivation = { label: KEM_LABEL, dsaSeedHex: hex(recipientSeed), kemSeedHex: hex(recipientKemSeed), kemPublicKeyHex: hex(recipientKem.publicKey) };
if (hex(env.envelopeKemKeyPair({ publicKey: recipient.publicKey, privateKey: recipientSeed }).publicKey) !== kemDerivation.kemPublicKeyHex) throw new Error('kem derivation');

const doc = {
  specVersion: '0.7.6',
  section: '16',
  note: 'Sync envelope v2. inMemory is the signed form (from and sig in lowercase hex, a sealed _cipher in hex); wire is the compact form (from, sig and a sealed _cipher as unpadded base64url, payload._b64 = true). canonicalUnsigned is the envelope without sig, keys sorted at every depth, no whitespace; signingHashHex is its SHA-384; sig is the ML-DSA-87 signature (context pal2-envelope-v2, deterministic mode) of those 48 bytes. sealed: sealedPlaintextHex is the JSON of the payload plus _pad that is sealed with sealed box v2 (empty AAD) to the recipient ML-KEM-1024 key, which kemDerivation derives from the recipient ML-DSA-87 seed. rejected[]: receive = strict wire decode, then the version check and the signature check; expectedError is the first error code.',
  context: CONTEXT,
  senderDsaPublicKeyHex: hex(sender.publicKey),
  recipientDsaPublicKeyHex: hex(recipient.publicKey),
  kemDerivation,
  sizes: { fromHexChars: 5184, sigHexChars: 9254, fromCompactChars: 3456, sigCompactChars: 6170 },
  positive,
  rejected,
};
writeFileSync(out, `${JSON.stringify(doc, null, 2)}\n`);
console.log(`wrote ${out}: ${positive.length} positive, ${rejected.length} rejected`);

// Generates test-vectors/v2/pal2-envelope-vectors.json and test-vectors/v2/pal2-ratchet-vectors.json (spec/v2/PAL-2.0-LEGACY.md)
// with the reference implementation (@hn2/protocol envelope.js and ratchet.js).
// Run: node bin/generate-v2-legacy-vectors.mjs --pal-core <path to the hn2/pal-core checkout with dependencies> [--out-dir <dir>]
// The reference has no injection points for ephemeral keys, nonces, padding, message ids or timestamps, so the process-level sources
// (crypto.randomBytes, randomInt, randomUUID, sodium.randombytes_buf, sodium.crypto_box_keypair, Date) are replaced by a seeded stream
// while the reference runs. pal-core itself is not modified. Two runs against the same pal-core commit are byte-identical.
import crypto, { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { canonicalize, envelopeSigningHash, kdfCk, kdfRk, openEnvelopePayload, signEnvelope, verifyEnvelopeSignature, ed25519PublicKey, edSeedToX25519, x25519 } from '../pal2-legacy.mjs';
import { sealOpen } from '../sealedbox.mjs';

const args = process.argv.slice(2);
const opt = (name) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : null; };
const palCore = opt('--pal-core');
if (!palCore) { console.error('usage: node bin/generate-v2-legacy-vectors.mjs --pal-core <path> [--out-dir <dir>]'); process.exit(2); }
const here = dirname(fileURLToPath(import.meta.url));
const outDir = resolve(opt('--out-dir') || resolve(here, '../test-vectors/v2'));

const protocolDir = resolve(palCore, 'packages/protocol');
const sodium = createRequire(resolve(protocolDir, 'package.json'))('sodium-native');
const lib = (file) => import(pathToFileURL(resolve(protocolDir, 'lib', file)).href);

const git = (...a) => execFileSync('git', ['-C', palCore, ...a], { encoding: 'utf8' }).trim();
const palCoreCommit = git('rev-parse', 'HEAD');
if (git('status', '--porcelain', '--', 'packages/protocol/lib')) throw new Error('the pal-core checkout has local changes under packages/protocol/lib');
const palCoreVersion = JSON.parse(readFileSync(resolve(protocolDir, 'package.json'), 'utf8')).version;

const envelopeLib = await lib('envelope.js');
const { Ratchet } = await lib('ratchet.js');

const hex = (b) => Buffer.from(b).toString('hex');
const sha256 = (b) => createHash('sha256').update(b).digest();

// ---- seeded replacement for the random sources the reference uses ----
let counter = 0;
let streamSeed = '';
const stream = (n) => {
  const parts = [];
  let have = 0;
  while (have < n) { const block = sha256(`pal2-legacy-vectors|${streamSeed}|${counter++}`); parts.push(block); have += block.length; }
  return Buffer.concat(parts).subarray(0, n);
};
const FIXED_TIME = Date.parse('2026-01-01T00:00:00.000Z');
const RealDate = Date;
class FixedDate extends RealDate {
  constructor(...a) { if (a.length) super(...a); else super(FIXED_TIME); }
  static now() { return FIXED_TIME; }
}
let lastSealEphemeral = null;

function withSeededRandomness(seed, fn) {
  const saved = {
    randomBytes: crypto.randomBytes, randomInt: crypto.randomInt, randomUUID: crypto.randomUUID,
    randombytes_buf: sodium.randombytes_buf, crypto_box_keypair: sodium.crypto_box_keypair,
  };
  counter = 0;
  streamSeed = seed;
  crypto.randomBytes = (n) => stream(n);
  crypto.randomInt = (a, b) => { const [min, max] = b === undefined ? [0, a] : [a, b]; return min + (stream(4).readUInt32BE(0) % (max - min)); };
  crypto.randomUUID = () => {
    const b = stream(16);
    b[6] = (b[6] & 0x0f) | 0x40; b[8] = (b[8] & 0x3f) | 0x80;
    const h = hex(b);
    return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
  };
  sodium.randombytes_buf = (buf) => { stream(buf.length).copy(buf); lastSealEphemeral = Buffer.from(buf); };
  sodium.crypto_box_keypair = (pk, sk) => { stream(32).copy(sk); sodium.crypto_scalarmult_base(pk, sk); };
  globalThis.Date = FixedDate;
  try { return fn(); } finally {
    Object.assign(crypto, { randomBytes: saved.randomBytes, randomInt: saved.randomInt, randomUUID: saved.randomUUID });
    sodium.randombytes_buf = saved.randombytes_buf;
    sodium.crypto_box_keypair = saved.crypto_box_keypair;
    globalThis.Date = RealDate;
  }
}

// ---- envelope vectors ----
const identity = (byte) => {
  const seed = Buffer.alloc(32, byte);
  const publicKey = Buffer.alloc(sodium.crypto_sign_PUBLICKEYBYTES);
  const privateKey = Buffer.alloc(sodium.crypto_sign_SECRETKEYBYTES);
  sodium.crypto_sign_seed_keypair(publicKey, privateKey, seed);
  if (!publicKey.equals(ed25519PublicKey(seed))) throw new Error('Ed25519 public key differs from node:crypto');
  return { seed, publicKey, privateKey };
};
const alice = identity(0x11);
const bob = identity(0x22);
const carol = identity(0x33);
const keyPair = (id) => ({ publicKey: id.publicKey, privateKey: id.privateKey });

envelopeLib.configureEnvelope({ clockSkewMs: Number.MAX_SAFE_INTEGER });
const referenceVerify = (envelope, localPublicKey) => {
  envelopeLib.clearSeenIds();
  const r = envelopeLib.verify(JSON.parse(JSON.stringify(envelope)), { localPublicKey: localPublicKey ? hex(localPublicKey) : undefined });
  return r.valid ? { valid: true, errors: [] } : { valid: false, errors: r.errors };
};
const referenceDecrypt = (envelope, id) => {
  try { return { ok: true, payload: envelopeLib.decrypt(JSON.parse(JSON.stringify(envelope)), keyPair(id)) }; } catch (e) { return { ok: false, error: e.message }; }
};

const positives = [];
const negatives = [];

function signedCase({ id, description, type, from, to, payload, options = {} }) {
  const envelope = withSeededRandomness(id, () => envelopeLib.create(type, keyPair(from), to ? to.publicKey : null, payload, options));
  const { sig: _sig, ...unsigned } = envelope;
  if (signEnvelope(unsigned, from.seed).sig !== envelope.sig) throw new Error(`${id}: independent signature differs from the reference`);
  if (!verifyEnvelopeSignature(envelope)) throw new Error(`${id}: independent verifier rejects the reference envelope`);
  const verified = referenceVerify(envelope, to?.publicKey);
  if (!verified.valid) throw new Error(`${id}: reference rejects its own envelope: ${verified.errors}`);
  return {
    id, description, operation: 'create-sign-verify',
    inputs: {
      type, fromSeedHex: hex(from.seed), fromPublicKeyHex: hex(from.publicKey), toHex: to ? hex(to.publicKey) : null,
      payload, options, id: envelope.id, ts: envelope.ts,
    },
    envelope,
    canonicalSigningInput: canonicalize(unsigned),
    signingHashHex: hex(envelopeSigningHash(envelope)),
    signatureHex: envelope.sig,
    verify: { localPublicKeyHex: to ? hex(to.publicKey) : null, expected: verified },
  };
}

positives.push(signedCase({
  id: 'env-pos-signed-chat', description: 'Signed plaintext envelope addressed to one peer, no options',
  type: 'chat.message', from: alice, to: bob, payload: { conversationId: 'c-0001', text: 'hello', replyTo: null },
}));
positives.push(signedCase({
  id: 'env-pos-signed-broadcast-options', description: 'Signed broadcast (to null) with capabilities, protocolVersion, notify, priority, _ack and _seq, _ttl and _relay: every optional field is inside the signed hash',
  type: 'heartbeat', from: alice, to: null, payload: { uptime: 42 },
  options: { protocolVersion: '2.0', capabilities: ['chat', 'ratchet', 'onion'], notify: ['delivered', 'failed', 'bogus'], priority: 'high', ack: true, seq: 7, ttl: 3, relay: true },
}));
positives.push(signedCase({
  id: 'env-pos-signed-canonicalization', description: 'Nested keys out of order, an array of objects, a non-ASCII string and an escaped quote: JSON.stringify of the recursively key-sorted object',
  type: 'share.offer', from: bob, to: alice, payload: { z: 1, a: { y: [3, { b: 2, a: 1 }], 'é': 'ü "q"' }, m: null, n: [] },
}));

function encryptedCase({ id, description, from, to, payload }) {
  const envelope = withSeededRandomness(id, () => envelopeLib.createEncrypted('chat.message', keyPair(from), to.publicKey, payload, {}));
  const ephemeralSecretHex = hex(lastSealEphemeral);
  const sealed = Buffer.from(envelope.payload._cipher, 'hex');
  const plain = sealOpen(sealed, edSeedToX25519(to.seed));
  if (!plain) throw new Error(`${id}: independent sealed box does not open the reference ciphertext`);
  const referenceOpen = referenceDecrypt(envelope, to);
  if (!referenceOpen.ok) throw new Error(`${id}: reference cannot decrypt its own envelope`);
  const decrypted = openEnvelopePayload(envelope, to.seed);
  if (JSON.stringify(decrypted) !== JSON.stringify(referenceOpen.payload) || JSON.stringify(decrypted) !== JSON.stringify(payload)) throw new Error(`${id}: decrypted payload differs`);
  if (!verifyEnvelopeSignature(envelope)) throw new Error(`${id}: independent verifier rejects the reference envelope`);
  const verified = referenceVerify(envelope, to.publicKey);
  if (!verified.valid) throw new Error(`${id}: reference rejects its own envelope`);
  const { sig: _sig, ...unsigned } = envelope;
  return {
    id, description, operation: 'create-encrypt-sign-verify-decrypt',
    inputs: {
      type: 'chat.message', fromSeedHex: hex(from.seed), fromPublicKeyHex: hex(from.publicKey), toHex: hex(to.publicKey),
      toSeedHex: hex(to.seed), payload, sealEphemeralSecretHex: ephemeralSecretHex, id: envelope.id, ts: envelope.ts,
    },
    sealedPlaintextHex: hex(plain),
    envelope,
    canonicalSigningInput: canonicalize(unsigned),
    signingHashHex: hex(envelopeSigningHash(envelope)),
    signatureHex: envelope.sig,
    verify: { localPublicKeyHex: hex(to.publicKey), expected: verified },
    decrypt: { recipientSeedHex: hex(to.seed), expected: { ok: true, payload: decrypted } },
  };
}

positives.push(encryptedCase({
  id: 'env-pos-encrypted-chat', description: 'createEncrypted: padded JSON sealed to the recipient (pal-sealed-box-v1), then signed; decrypt strips _pad',
  from: alice, to: bob, payload: { conversationId: 'c-0002', text: 'sealed hello', replyTo: null },
}));

const byId = (id) => positives.find((p) => p.id === id);
const flipHex = (s, index) => `${s.slice(0, index)}${s[index] === '0' ? '1' : '0'}${s.slice(index + 1)}`;
const clone = (o) => JSON.parse(JSON.stringify(o));

function verifyNegative({ id, description, base, mutation, verifyAs }) {
  const envelope = clone(byId(base).envelope);
  mutation.apply(envelope);
  const result = referenceVerify(envelope, verifyAs.publicKey);
  if (result.valid) throw new Error(`${id}: the reference accepted the mutated envelope`);
  if (verifyEnvelopeSignature(envelope) !== !result.errors.some((e) => e.includes('invalid signature'))) throw new Error(`${id}: independent verifier disagrees`);
  return { id, description, operation: 'verify', base, mutation: mutation.record, envelope, verify: { localPublicKeyHex: hex(verifyAs.publicKey), expected: result } };
}

function decryptNegative({ id, description, base, mutation, as }) {
  const envelope = clone(byId(base).envelope);
  mutation.apply(envelope);
  const result = referenceDecrypt(envelope, as);
  if (result.ok) throw new Error(`${id}: the reference decrypted the mutated envelope`);
  if (openEnvelopePayload(envelope, as.seed) !== null) throw new Error(`${id}: independent sealed box opened the mutated envelope`);
  return { id, description, operation: 'decrypt', base, mutation: mutation.record, envelope, decrypt: { recipientSeedHex: hex(as.seed), expected: { ok: false, error: result.error } } };
}

negatives.push(verifyNegative({
  id: 'env-neg-bad-signature', description: 'One hex character of sig changed', base: 'env-pos-signed-chat', verifyAs: bob,
  mutation: { record: { path: 'sig', op: 'flipHexChar', index: 0 }, apply: (e) => { e.sig = flipHex(e.sig, 0); } },
}));
negatives.push(verifyNegative({
  id: 'env-neg-modified-field', description: 'A signed payload field changed after signing', base: 'env-pos-signed-chat', verifyAs: bob,
  mutation: { record: { path: 'payload.text', op: 'set', value: 'hello!' }, apply: (e) => { e.payload.text = 'hello!'; } },
}));
negatives.push(verifyNegative({
  id: 'env-neg-modified-relay-flag', description: '_relay removed from a signed envelope (it is inside the signed hash)', base: 'env-pos-signed-broadcast-options', verifyAs: bob,
  mutation: { record: { path: '_relay', op: 'delete' }, apply: (e) => { delete e._relay; } },
}));
negatives.push(verifyNegative({
  id: 'env-neg-not-addressed-to-this-node', description: 'A correctly signed envelope delivered to a node whose public key is not in to', base: 'env-pos-signed-chat', verifyAs: carol,
  mutation: { record: { op: 'none' }, apply: () => {} },
}));
negatives.push(decryptNegative({
  id: 'env-neg-wrong-recipient-key', description: 'Decrypt with another identity key', base: 'env-pos-encrypted-chat', as: carol,
  mutation: { record: { op: 'none' }, apply: () => {} },
}));
negatives.push(decryptNegative({
  id: 'env-neg-truncated-ciphertext', description: 'The last byte of _cipher removed (the Poly1305 tag is cut)', base: 'env-pos-encrypted-chat', as: bob,
  mutation: { record: { path: 'payload._cipher', op: 'dropLastBytes', count: 1 }, apply: (e) => { e.payload._cipher = e.payload._cipher.slice(0, -2); } },
}));
negatives.push(decryptNegative({
  id: 'env-neg-modified-ciphertext', description: 'One hex character inside the ciphertext body changed', base: 'env-pos-encrypted-chat', as: bob,
  mutation: { record: { path: 'payload._cipher', op: 'flipHexChar', index: 80 }, apply: (e) => { e.payload._cipher = flipHex(e.payload._cipher, 80); } },
}));

const envelopeDoc = {
  specVersion: 'PAL/2.0 legacy',
  section: 'spec/v2/PAL-2.0-LEGACY.md section 2 (envelope)',
  palCoreCommit,
  palCoreModule: `@hn2/protocol ${palCoreVersion}`,
  generator: 'bin/generate-v2-legacy-vectors.mjs',
  description: 'PAL/2.0 envelope: create, Ed25519 signature over SHA-384 of the canonical JSON, verify, and createEncrypted (pal-sealed-box-v1 over padded JSON). Keys, the seal ephemeral secret, padding, id and ts are fixed test values; a validator recomputes the canonical text, the hash, the signature, the sealed box and the decrypted payload with node:crypto only. A negative case names its base case and a mutation, and the validator rebuilds the mutated envelope from them.',
  notes: [
    'The reference has no injection points for the envelope id, the timestamp, the padding or the seal ephemeral key. The generator replaces the process-level random sources and Date with a seeded stream while the reference runs; pal-core is not modified.',
    'Vectored: signing and verification of the signature, the recipient check, the sealed box and the _pad rule. Not vectored: the clock-skew window, the replay cache, capability gating and the optional sigPq (ML-DSA-65) signature; they depend on time or on node state, or need the PAL/3 signing review.',
    'verify() in the reference also records the envelope id in the replay cache; the generator clears it before every case.',
  ],
  positive: positives,
  negative: negatives,
};

// ---- ratchet vectors ----
const rootKey0 = Buffer.alloc(32, 0x5a);
const responderInitial = (() => {
  const secretKey = Buffer.alloc(32, 0x77);
  const publicKey = Buffer.alloc(32);
  sodium.crypto_scalarmult_base(publicKey, secretKey);
  return { publicKey, secretKey };
})();

const PLAINTEXTS = {
  m0: { text: 'alice first', replyTo: null, timestamp: '2026-01-01T00:00:01.000Z' },
  m1: { text: 'alice second', replyTo: null, timestamp: '2026-01-01T00:00:02.000Z' },
  m2: { text: 'alice third', replyTo: null, timestamp: '2026-01-01T00:00:03.000Z' },
  r0: { text: 'bob first', replyTo: 'm0', timestamp: '2026-01-01T00:00:04.000Z' },
  r1: { text: 'bob second', replyTo: 'm0', timestamp: '2026-01-01T00:00:05.000Z' },
  m3: { text: 'alice after bob', replyTo: 'r1', timestamp: '2026-01-01T00:00:06.000Z' },
  r2: { text: 'bob after alice', replyTo: 'm3', timestamp: '2026-01-01T00:00:07.000Z' },
};

// Events: send (sender, id) and deliver (receiver, message). The order includes two out-of-order deliveries and four DH ratchet steps.
const EVENTS = [
  { op: 'send', from: 'A', id: 'm0' }, { op: 'send', from: 'A', id: 'm1' }, { op: 'send', from: 'A', id: 'm2' },
  { op: 'deliver', to: 'B', id: 'd1', message: 'm0' },
  { op: 'deliver', to: 'B', id: 'd2', message: 'm2' },
  { op: 'deliver', to: 'B', id: 'd3', message: 'm1' },
  { op: 'send', from: 'B', id: 'r0' }, { op: 'send', from: 'B', id: 'r1' },
  { op: 'deliver', to: 'A', id: 'd4', message: 'r1' },
  { op: 'deliver', to: 'A', id: 'd5', message: 'r0' },
  { op: 'send', from: 'A', id: 'm3' },
  { op: 'deliver', to: 'B', id: 'd6', message: 'm3' },
  { op: 'send', from: 'B', id: 'r2' },
  { op: 'deliver', to: 'A', id: 'd7', message: 'r2' },
];

// Runs the first `count` events (all when omitted) against two reference ratchets and records what the reference exposes.
function runConversation(count = EVENTS.length) {
  return withSeededRandomness('ratchet', () => {
    const A = new Ratchet('conv-0001');
    const B = new Ratchet('conv-0001');
    B.initAsResponder(rootKey0, { publicKey: Buffer.from(responderInitial.publicKey), secretKey: Buffer.from(responderInitial.secretKey) });
    A.initAsInitiator(rootKey0, hex(responderInitial.publicKey));
    const side = { A, B };
    const trace = { messages: {}, deliveries: [], chains: [], A, B };
    const chainOf = new Map();
    const noteChain = (owner, r) => {
      const epk = hex(r._dhSend.publicKey);
      if (chainOf.has(epk)) return chainOf.get(epk);
      const chain = { index: trace.chains.length, owner, localSecretHex: hex(r._dhSend.secretKey), localPublicHex: epk, chainKeyHex: hex(r._sendChain), rootKeyAfterHex: hex(r._rootKey), remotePublicHex: hex(r._dhRecvPK) };
      trace.chains.push(chain);
      chainOf.set(epk, chain);
      return chain;
    };
    for (const ev of EVENTS.slice(0, count)) {
      if (ev.op === 'send') {
        const r = side[ev.from];
        const chain = noteChain(ev.from, r);
        const chainKeyIn = hex(r._sendChain);
        const payload = r.encrypt(PLAINTEXTS[ev.id]);
        trace.messages[ev.id] = { id: ev.id, sender: ev.from, chain, chainKeyInHex: chainKeyIn, chainKeyOutHex: hex(r._sendChain), payload };
      } else {
        const r = side[ev.to];
        const msg = trace.messages[ev.message];
        const wire = clone(msg.payload);
        let outcome;
        try { outcome = { plaintext: r.decrypt(wire) }; } catch (e) { outcome = { error: e.message }; }
        trace.deliveries.push({ id: ev.id, receiver: ev.to, message: ev.message, wire, expected: outcome, skippedKeysAfter: [...r._skipped.keys()].sort() });
      }
    }
    return trace;
  });
}

const full = runConversation();
// The reference ratchet exposes only its current send chain; the first send of every chain was recorded above. Check the root chain
// with an independent derivation: each chain is KDF_RK(previous root, X25519(new send secret, peer's current public key)).
const rootChain = [];
{
  let root = rootKey0;
  for (const chain of full.chains) {
    const dhOutput = x25519(Buffer.from(chain.localSecretHex, 'hex'), Buffer.from(chain.remotePublicHex, 'hex'));
    const [rootOut, chainKey] = kdfRk(root, dhOutput);
    if (hex(rootOut) !== chain.rootKeyAfterHex || hex(chainKey) !== chain.chainKeyHex) throw new Error(`chain ${chain.index}: independent KDF_RK differs from the reference`);
    rootChain.push({
      id: `chain-${chain.index}`, owner: chain.owner,
      localSecretKeyHex: chain.localSecretHex, localPublicKeyHex: chain.localPublicHex, remotePublicKeyHex: chain.remotePublicHex,
      dhOutputHex: hex(dhOutput), rootKeyInHex: hex(root), rootKeyOutHex: hex(rootOut), chainKeyHex: hex(chainKey),
    });
    root = rootOut;
  }
}

const messages = Object.values(full.messages).map((m) => {
  const [next, messageKey] = kdfCk(Buffer.from(m.chainKeyInHex, 'hex'));
  if (hex(next) !== m.chainKeyOutHex) throw new Error(`${m.id}: independent KDF_CK differs from the reference`);
  return {
    id: m.id, sender: m.sender, chain: `chain-${m.chain.index}`, plaintext: PLAINTEXTS[m.id],
    chainKeyInHex: m.chainKeyInHex, chainKeyOutHex: m.chainKeyOutHex, messageKeyHex: hex(messageKey),
    payload: m.payload,
  };
});
const deliveries = full.deliveries.map(({ id, receiver, message, expected, skippedKeysAfter }) => {
  if (expected.error || JSON.stringify(expected.plaintext) !== JSON.stringify(PLAINTEXTS[message])) throw new Error(`delivery ${id}: the reference did not return the plaintext of ${message}`);
  return { id, receiver, message, expected: { plaintext: expected.plaintext }, skippedKeysAfter };
});

// Negative cases: rerun the conversation to just before the attempt, then deliver an altered wire message to the same reference state.
function ratchetNegative({ id, description, upToDelivery, receiver, message, alter, alterRecord }) {
  const count = EVENTS.findIndex((e) => e.id === upToDelivery) + 1;
  const base = runConversation(count);
  const r = base[receiver];
  const wire = alter(clone(base.messages[message].payload));
  let error = null;
  try { r.decrypt(wire); } catch (e) { error = e.message; }
  if (!error) throw new Error(`${id}: the reference accepted the altered message`);
  return { id, description, afterDeliveries: EVENTS.slice(0, count).filter((e) => e.op === 'deliver').map((e) => e.id), receiver, message, alteration: alterRecord, wire, expected: { error } };
}

const rejected = [
  ratchetNegative({
    id: 'ratchet-neg-replayed-message', description: 'm0 delivered to Bob a second time after m0, m2 and m1 were consumed', upToDelivery: 'd3', receiver: 'B', message: 'm0',
    alter: (w) => w, alterRecord: { op: 'none' },
  }),
  ratchetNegative({
    id: 'ratchet-neg-modified-header', description: 'messageIndex of m2 raised from 2 to 3 after m0 was delivered: the header is not authenticated by the secretbox, the derived message key is the one of index 3 and the box does not open', upToDelivery: 'd1', receiver: 'B', message: 'm2',
    alter: (w) => { w.messageIndex = 3; return w; }, alterRecord: { path: 'messageIndex', op: 'set', value: 3 },
  }),
  ratchetNegative({
    id: 'ratchet-neg-modified-ciphertext', description: 'One hex character of the ciphertext of m0 changed', upToDelivery: 'm2', receiver: 'B', message: 'm0',
    alter: (w) => { w.ciphertext = flipHex(w.ciphertext, 40); return w; }, alterRecord: { path: 'ciphertext', op: 'flipHexChar', index: 40 },
  }),
];

const ratchetDoc = {
  specVersion: 'PAL/2.0 legacy',
  section: 'spec/v2/PAL-2.0-LEGACY.md section 3 (ratchet)',
  palCoreCommit,
  palCoreModule: `@hn2/protocol ${palCoreVersion}`,
  generator: 'bin/generate-v2-legacy-vectors.mjs',
  description: 'PAL/2.0 double ratchet payloads: one fixed conversation of seven messages between A (initiator) and B (responder) with two out-of-order deliveries and four DH ratchet steps. rootChain lists every KDF_RK call (HKDF-SHA-384, salt = root key, info pal-ratchet-root, 64 bytes split 32/32); messages lists every chain key in and out (KDF_CK = HMAC-SHA-384 of 0x01 for the message key and 0x02 for the next chain key, first 32 bytes), the nonce and the XSalsa20-Poly1305 ciphertext. deliveries is the receiver order; skippedKeysAfter is the reference skipped-key set after each delivery.',
  notes: [
    'The reference has no injection points for the initiator ephemeral key, the keys generated at a DH ratchet step or the message nonce. The generator replaces crypto.randomBytes and sodium.crypto_box_keypair with a seeded stream while the reference runs; pal-core is not modified. The responder initial key and the root key are inputs of initAsResponder and initAsInitiator.',
    'The payload is the ratchet.message payload without conversationId; the ratchet.message envelope around it is vectored by the envelope file.',
    'The header (ephemeralPK, messageIndex, previousChainLength) is not an input of the secretbox, so a modified header is detected only because the derived key no longer opens the box, or by the Ed25519 signature of the envelope.',
    'A decrypt that fails after the chain was advanced does not roll the receiver state back (the keys of the skipped indexes stay in the skipped-key set). The rejected cases record the error only.',
    'Not vectored: ratchet.init and ratchet.reset, pre-key bundles, state persistence, maxSkip eviction and skipped-key expiry.',
  ],
  initial: {
    rootKeyHex: hex(rootKey0),
    responderEphemeralSecretKeyHex: hex(responderInitial.secretKey),
    responderEphemeralPublicKeyHex: hex(responderInitial.publicKey),
    maxSkip: 1000,
  },
  rootChain,
  messages,
  deliveries,
  rejected,
};

mkdirSync(outDir, { recursive: true });
const write = (name, doc) => writeFileSync(resolve(outDir, name), `${JSON.stringify(doc, null, 2)}\n`);
write('pal2-envelope-vectors.json', envelopeDoc);
write('pal2-ratchet-vectors.json', ratchetDoc);
console.log(`wrote ${outDir} (pal-core ${palCoreCommit})`);
process.exit(0);

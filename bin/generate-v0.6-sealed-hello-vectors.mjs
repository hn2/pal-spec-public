// Generates test-vectors/v3/pal3-v0.6-sealed-hello-vectors.json (spec section 5.1, SEALED_HELLO = sealed box v2 of 15.4) with @hn2/protocol/crypto.
// Run: node bin/generate-v0.6-sealed-hello-vectors.mjs --pal-core <path to the hn2/pal-core checkout> [--out <file>]
// Keys, seeds and messages are fixed (the ML-KEM-1024 encapsulation is deterministic), so two runs give byte-identical output.
import { resolve } from 'node:path';
import { loadCnsa2, palCoreArg } from './cnsa2-reference.mjs';
import { ascii, hex, tlv, tlvMap, unhex, vectorDir, writeVector } from './handshake-common.mjs';

const { palCore, out } = palCoreArg('node bin/generate-v0.6-sealed-hello-vectors.mjs --pal-core <path> [--out <file>]');
const x = await loadCnsa2(palCore);
const c = x.crypto;
const AAD = ascii('pal3-sealed-hello-v2');
const CT = 1568;

const recipient = (label) => {
  const kem = x.kemKeyPair(`hello-${label}`);
  return { seed: kem.secretKey, ek: kem.publicKey };
};
const recipientOf = (r) => ({ mlkemSeedHex: hex(r.seed), mlkemEncapsulationKeyHex: hex(r.ek) });

// 20-byte handshake record header: type, flags 0, epoch 0, stream 0, sequence 0, payload length.
const record = (type, payload) => {
  const h = Buffer.alloc(20);
  h.writeUInt8(type, 0);
  h.writeUInt32BE(payload.length, 16);
  return Buffer.concat([h, payload]);
};

function sealTo({ label, r, plaintext, aad = AAD }) {
  const { ciphertext, sharedSecret } = x.encapsulate(r.ek, `hello-${label}`, r.seed);
  const key = c.hkdf(sharedSecret, c.hash(ciphertext, r.ek), 'pal3-cnsa2-seal-v1', 32);
  const aead = c.aeadEncrypt(key, Buffer.alloc(12), plaintext, aad);
  const sealedBox = Buffer.concat([ciphertext, aead]);
  if (!c.open(r.seed, sealedBox, aad).equals(plaintext)) throw new Error('the sealed box does not open with @hn2/protocol/crypto');
  return { ciphertext, sharedSecret, key, aead, sealedBox };
}

function seal({ description, label, r, plaintext, prekeyId = null }) {
  const s = sealTo({ label, r, plaintext });
  const entries = [[0x0002, s.ciphertext], [0x0003, s.aead]];
  if (prekeyId) entries.push([0x0004, prekeyId]);
  const payload = tlv(entries);
  return {
    description,
    recipient: recipientOf(r),
    prekeyIdHex: prekeyId ? hex(prekeyId) : null,
    mlkemCiphertextHex: hex(s.ciphertext),
    mlkemSharedSecretHex: hex(s.sharedSecret),
    sealKeyHex: hex(s.key),
    aadHex: hex(AAD),
    plaintextHex: hex(plaintext),
    ciphertextHex: hex(s.aead),
    sealedBoxHex: hex(s.sealedBox),
    payloadHex: hex(payload),
    recordHex: hex(record(0x04, payload)),
  };
}

// The decision of a responder, from 5.1: header, tags, sizes, prekey, then the sealed box.
function decide({ recordHex, openedWith, heldPrekeyIdHex }) {
  const rec = unhex(recordHex);
  let fields;
  try {
    if (rec.length < 20 || rec[0] !== 0x04 || rec.readUInt32BE(16) !== rec.length - 20) return 'E_PAL3_HANDSHAKE_INVALID';
    fields = tlvMap(rec.subarray(20));
  } catch {
    return 'E_PAL3_HANDSHAKE_INVALID';
  }
  const ct = fields.get(0x0002);
  const body = fields.get(0x0003);
  const prekeyId = fields.get(0x0004);
  if (fields.has(0x0001) || ct?.length !== CT || !body || body.length < 16) return 'E_PAL3_HANDSHAKE_INVALID';
  if (prekeyId && (prekeyId.length !== 8 || hex(prekeyId) !== heldPrekeyIdHex)) return 'E_PAL3_HANDSHAKE_INVALID';
  try {
    c.open(unhex(openedWith.mlkemSeedHex), Buffer.concat([ct, body]), AAD);
    return 'accepted';
  } catch {
    return 'E_PAL3_HANDSHAKE_AUTH_FAILED';
  }
}

const pattern = (n, mul) => Buffer.from(Array.from({ length: n }, (_, i) => (i * mul + 5) % 251));
const staticKeys = recipient('static');
const prekeyKeys = recipient('prekey');
const prekeyId = unhex('0102030405060708');

// A real HELLO record (type 0x01) of an initiator, 1,7 KB with its ML-KEM-1024 encapsulation key.
const initiator = x.kemKeyPair('hello-initiator');
const helloRecord = record(0x01, tlv([
  [0x0001, unhex('0003')], [0x0002, unhex('0004')], [0x0003, x.seed('hello-nonce-i')], [0x0004, Buffer.alloc(0)], [0x0007, initiator.publicKey], [0x0008, ascii('c2-key-update,core.v1,stream.v1')],
]));

const positive = [
  seal({ description: 'A HELLO record sealed to the static signaling key', label: 'case-0', r: staticKeys, plaintext: helloRecord }),
  seal({ description: 'Sealed to a signaling prekey, named by tag 0x0004', label: 'case-1', r: prekeyKeys, plaintext: pattern(1100, 13), prekeyId }),
  seal({ description: 'Empty plaintext: the ciphertext is the 16-byte tag', label: 'case-2', r: staticKeys, plaintext: Buffer.alloc(0) }),
];
for (const p of positive) {
  const r = p.prekeyIdHex ? prekeyKeys : staticKeys;
  if (decide({ recordHex: p.recordHex, openedWith: recipientOf(r), heldPrekeyIdHex: p.prekeyIdHex }) !== 'accepted') throw new Error(`the model does not open: ${p.description}`);
}

const base = positive[0];
const mutate = (recordHex, offset) => { const b = unhex(recordHex); b[offset] ^= 0x01; return hex(b); };
const rebuild = (mutateFields, type = 0x04) => {
  const f = new Map(tlvMap(unhex(base.payloadHex)));
  mutateFields(f);
  return hex(record(type, tlv([...f.entries()].sort((a, b) => a[0] - b[0]))));
};
const tamper = (description, recordHex, expectedError, r = staticKeys, heldPrekeyId = null) => {
  const entry = { description, recordHex, openedWith: recipientOf(r), heldPrekeyIdHex: heldPrekeyId ? hex(heldPrekeyId) : null, expectedError };
  const got = decide(entry);
  if (got !== expectedError) throw new Error(`the model answered ${got}, not ${expectedError}: ${description}`);
  return entry;
};
// Offsets: 20-byte record header, tag 0x0002 header (6) + 1,568 bytes, tag 0x0003 header (6) + body.
const ctOffset = 20 + 6;
const aeadOffset = 20 + 6 + CT + 6;
const wrongAad = sealTo({ label: 'case-0', r: staticKeys, plaintext: unhex(base.plaintextHex), aad: ascii('pal3-sealed-hello-v1') });

writeVector(out || resolve(vectorDir, 'pal3-v0.6-sealed-hello-vectors.json'), {
  specVersion: '0.7.0',
  section: '5.1, SEALED_HELLO',
  description: 'SEALED_HELLO payload = TLV 0x0002 mlkem_ct (1568 B), 0x0003 ciphertext, optional 0x0004 prekey_id (8 B); tag 0x0001 is not used and is rejected. The payload is the sealed box v2 of 15.4 of the HELLO record to the recipient key ek: (ct, ss) = ML-KEM-1024.Encaps(ek); key = HKDF-SHA-384(ikm = ss, salt = SHA-384(ct || ek), info = "pal3-cnsa2-seal-v1", 32); sealed box = ct || AES-256-GCM(key, nonce = 0^12, plaintext, aad = ascii("pal3-sealed-hello-v2")), tag appended. Tag 0x0002 is the first 1568 bytes and tag 0x0003 the rest. The ML-KEM-1024 key pair is the one generated from mlkemSeedHex. recordHex is the 20-byte handshake record header (type 0x04, flags 0, epoch 0, stream 0, sequence 0, payload length) followed by the payload. A recipient that cannot open the record answers E_PAL3_HANDSHAKE_AUTH_FAILED and one that cannot parse it or does not hold the named prekey E_PAL3_HANDSHAKE_INVALID.',
  sealedHello: positive,
  sealedHelloRejected: [
    tamper('One bit of the AEAD ciphertext is flipped', mutate(base.recordHex, aeadOffset + 3), 'E_PAL3_HANDSHAKE_AUTH_FAILED'),
    tamper('One bit of the tag is flipped', mutate(base.recordHex, base.recordHex.length / 2 - 1), 'E_PAL3_HANDSHAKE_AUTH_FAILED'),
    tamper('One bit of the ML-KEM-1024 ciphertext is flipped (implicit rejection gives another key)', mutate(base.recordHex, ctOffset + 100), 'E_PAL3_HANDSHAKE_AUTH_FAILED'),
    tamper('Opened with the keys of another recipient', base.recordHex, 'E_PAL3_HANDSHAKE_AUTH_FAILED', prekeyKeys),
    tamper('Sealed with the Draft 0.6.x label "pal3-sealed-hello-v1" as aad: the aad of this draft does not open it', hex(record(0x04, tlv([[0x0002, wrongAad.ciphertext], [0x0003, wrongAad.aead]]))), 'E_PAL3_HANDSHAKE_AUTH_FAILED'),
    tamper('The record names a prekey the responder does not hold', positive[1].recordHex, 'E_PAL3_HANDSHAKE_INVALID', prekeyKeys, unhex('ffffffffffffffff')),
    tamper('Tag 0x0001 (the classical key share of Draft 0.6.x) is present and MUST be rejected', rebuild((f) => f.set(0x0001, Buffer.alloc(32, 0x11))), 'E_PAL3_HANDSHAKE_INVALID'),
    tamper('Tag 0x0002 is 1,088 bytes (an ML-KEM-768 ciphertext) instead of 1,568', rebuild((f) => f.set(0x0002, f.get(0x0002).subarray(0, 1088))), 'E_PAL3_HANDSHAKE_INVALID'),
    tamper('Tag 0x0003 is shorter than the 16-byte tag', rebuild((f) => f.set(0x0003, Buffer.alloc(15, 0x22))), 'E_PAL3_HANDSHAKE_INVALID'),
    tamper('Tag 0x0003 is missing', rebuild((f) => f.delete(0x0003)), 'E_PAL3_HANDSHAKE_INVALID'),
    tamper('prekey_id (tag 0x0004) is 7 bytes instead of 8', rebuild((f) => f.set(0x0004, Buffer.alloc(7, 0x33))), 'E_PAL3_HANDSHAKE_INVALID'),
    tamper('The record type is 0x01 (HELLO), not 0x04 (SEALED_HELLO)', rebuild(() => {}, 0x01), 'E_PAL3_HANDSHAKE_INVALID'),
  ],
});

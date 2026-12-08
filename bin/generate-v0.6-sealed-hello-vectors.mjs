// Generates test-vectors/v3/pal3-v0.6-sealed-hello-vectors.json (spec section 5.1, SEALED_HELLO = sealed box v2 of 15.4 of
// HELLO || hello_mac, Draft 0.7.8) with @hn2/protocol/crypto.
// Run: node bin/generate-v0.6-sealed-hello-vectors.mjs --pal-core <path to the hn2/pal-core checkout> [--out <file>]
// Keys, seeds and messages are fixed (the ML-KEM-1024 encapsulation is deterministic), so two runs give byte-identical output.
import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { loadCnsa2, palCoreArg } from './cnsa2-reference.mjs';
import { ascii, hex, HELLO_SIZE, paddedHello, tlv, tlvMap, unhex, vectorDir, writeVector } from './handshake-common.mjs';

const { palCore, out } = palCoreArg('node bin/generate-v0.6-sealed-hello-vectors.mjs --pal-core <path> [--out <file>]');
const x = await loadCnsa2(palCore);
const c = x.crypto;
const AAD = ascii('pal3-sealed-hello-v3');
const CT = 1568;
const MAC = 48;
const TS = 8;
const NOW_MS = 1796000000000;
const WINDOW_MS = 5 * 60 * 1000;
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const fixed = (label) => createHash('sha384').update(`pal3-vector-sealed-hello-${label}`).digest();
// The responder's identity digest (an opaque 48-byte value here) and the pair keys of its contacts (section 4).
const recipientDigest = fixed('recipient-digest');
const pairKey = fixed('pair-key').subarray(0, 32);
const firstContactKey = fixed('first-contact-pair-key').subarray(0, 32);
const strangerKey = fixed('stranger-pair-key').subarray(0, 32);
const contactKeys = [pairKey, firstContactKey];
const macKey = (helloKey) => c.hkdfExpand(helloKey, 'pal3-sealed-hello-mac-v1', 32);
const helloMac = (helloKey, mlkemCt, digest, ts, helloRecord) => c.hmac(macKey(helloKey), Buffer.concat([AAD, mlkemCt, digest, u64(ts), helloRecord]));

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

// Encapsulate, compute hello_mac over the ML-KEM ciphertext (when a hello_key is given), then seal helloRecord || hello_mac.
function sealTo({ label, r, helloRecord, helloKey = null, digest = recipientDigest, ts = NOW_MS - 1500, plaintext = null, aad = AAD }) {
  const { ciphertext, sharedSecret } = x.encapsulate(r.ek, `hello-${label}`, r.seed);
  const mac = helloKey ? helloMac(helloKey, ciphertext, digest, ts, helloRecord) : Buffer.alloc(0);
  if (!plaintext) plaintext = Buffer.concat([helloRecord, u64(ts), mac]);
  const key = c.hkdf(sharedSecret, c.hash(ciphertext, r.ek), 'pal3-cnsa2-seal-v1', 32);
  const aead = c.aeadEncrypt(key, Buffer.alloc(12), plaintext, aad);
  const sealedBox = Buffer.concat([ciphertext, aead]);
  if (!c.open(r.seed, sealedBox, aad).equals(plaintext)) throw new Error('the sealed box does not open with @hn2/protocol/crypto');
  return { ciphertext, sharedSecret, key, aead, sealedBox, mac, plaintext, ts };
}

function seal({ description, label, r, helloRecord, helloKey, prekeyId = null }) {
  const s = sealTo({ label, r, helloRecord, helloKey });
  const entries = [[0x0002, s.ciphertext], [0x0003, s.aead]];
  if (prekeyId) entries.push([0x0004, prekeyId]);
  const payload = tlv(entries);
  return {
    description,
    recipient: recipientOf(r),
    recipientDigestHex: hex(recipientDigest),
    helloKeyHex: hex(helloKey),
    helloMacKeyHex: hex(macKey(helloKey)),
    contactKeysHex: contactKeys.map(hex),
    prekeyIdHex: prekeyId ? hex(prekeyId) : null,
    mlkemCiphertextHex: hex(s.ciphertext),
    mlkemSharedSecretHex: hex(s.sharedSecret),
    sealKeyHex: hex(s.key),
    aadHex: hex(AAD),
    helloRecordHex: hex(helloRecord),
    timestampMs: s.ts,
    receiverNowMs: NOW_MS,
    helloMacHex: hex(s.mac),
    plaintextHex: hex(s.plaintext),
    ciphertextHex: hex(s.aead),
    sealedBoxHex: hex(s.sealedBox),
    payloadHex: hex(payload),
    recordHex: hex(record(0x04, payload)),
  };
}

// The inner HELLO record of 5.1 (Draft 0.7.8): type 0x01, exactly 2,048 bytes of TLV, no tag 0x0008 or extension tag, zero padding last.
function helloShapeOk(rec) {
  if (rec.length !== 20 + HELLO_SIZE || rec[0] !== 0x01 || rec.readUInt32BE(16) !== HELLO_SIZE) return false;
  let fields;
  try { fields = tlvMap(rec.subarray(20)); } catch { return false; }
  const tags = [...fields.keys()];
  if (tags.some((t) => t === 0x0006 || t === 0x0008 || t >= 0x8000) || tags.at(-1) !== 0x000f) return false;
  return fields.get(0x000f).every((b) => b === 0);
}

// The decision of a responder, from 5.1: header, tags, sizes, prekey, the sealed box, hello_mac under its contacts' pair keys,
// then the shape of the inner HELLO.
function decide({ recordHex, openedWith, heldPrekeyIdHex, recipientDigestHex, contactKeysHex, receiverNowMs }) {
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
  let plaintext;
  try {
    plaintext = c.open(unhex(openedWith.mlkemSeedHex), Buffer.concat([ct, body]), AAD);
  } catch {
    return 'E_PAL3_HANDSHAKE_AUTH_FAILED';
  }
  if (plaintext.length < 20 + TS + MAC) return 'E_PAL3_HANDSHAKE_AUTH_FAILED';
  const helloRecord = plaintext.subarray(0, plaintext.length - TS - MAC);
  const ts = Number(plaintext.readBigUInt64BE(plaintext.length - TS - MAC));
  const mac = plaintext.subarray(plaintext.length - MAC);
  const digest = unhex(recipientDigestHex);
  const ok = contactKeysHex.map((k) => helloMac(unhex(k), ct, digest, ts, helloRecord).equals(mac)).includes(true);
  if (!ok) return 'E_PAL3_HANDSHAKE_AUTH_FAILED';
  if (Math.abs(ts - receiverNowMs) > WINDOW_MS) return 'E_PAL3_HANDSHAKE_AUTH_FAILED';
  return helloShapeOk(helloRecord) ? 'accepted' : 'E_PAL3_HANDSHAKE_INVALID';
}

const staticKeys = recipient('static');
const prekeyKeys = recipient('prekey');
const prekeyId = unhex('0102030405060708');

// A real HELLO record (type 0x01) of an initiator: its ML-KEM-1024 encapsulation key, no capabilities, padded to 2,048 bytes.
const initiator = x.kemKeyPair('hello-initiator');
const helloEntries = [[0x0001, unhex('0003')], [0x0002, unhex('0004')], [0x0003, x.seed('hello-nonce-i')], [0x0004, Buffer.alloc(0)], [0x0007, initiator.publicKey]];
const helloRecord = record(0x01, paddedHello(helloEntries));

const positive = [
  seal({ description: 'A HELLO record sealed to the static signaling key, hello_mac under the pair_beacon_key of a contact', label: 'case-0', r: staticKeys, helloRecord, helloKey: pairKey }),
  seal({ description: 'Sealed to a signaling prekey, named by tag 0x0004', label: 'case-1', r: prekeyKeys, helloRecord, helloKey: pairKey, prekeyId }),
  seal({ description: 'hello_mac under the first-contact pair_key of another contact (the responder tries every contact key)', label: 'case-2', r: staticKeys, helloRecord, helloKey: firstContactKey }),
];
const responderView = { recipientDigestHex: hex(recipientDigest), contactKeysHex: contactKeys.map(hex), receiverNowMs: NOW_MS };
for (const p of positive) {
  const r = p.prekeyIdHex ? prekeyKeys : staticKeys;
  if (decide({ recordHex: p.recordHex, openedWith: recipientOf(r), heldPrekeyIdHex: p.prekeyIdHex, ...responderView }) !== 'accepted') throw new Error(`the model does not open: ${p.description}`);
}

const base = positive[0];
const mutate = (recordHex, offset) => { const b = unhex(recordHex); b[offset] ^= 0x01; return hex(b); };
const rebuild = (mutateFields, type = 0x04) => {
  const f = new Map(tlvMap(unhex(base.payloadHex)));
  mutateFields(f);
  return hex(record(type, tlv([...f.entries()].sort((a, b) => a[0] - b[0]))));
};
const tamper = (description, recordHex, expectedError, r = staticKeys, heldPrekeyId = null) => {
  const entry = { description, recordHex, openedWith: recipientOf(r), heldPrekeyIdHex: heldPrekeyId ? hex(heldPrekeyId) : null, ...responderView, expectedError };
  const got = decide(entry);
  if (got !== expectedError) throw new Error(`the model answered ${got}, not ${expectedError}: ${description}`);
  return entry;
};
// Offsets: 20-byte record header, tag 0x0002 header (6) + 1,568 bytes, tag 0x0003 header (6) + body.
const ctOffset = 20 + 6;
const aeadOffset = 20 + 6 + CT + 6;
const sealedRecord = (s) => hex(record(0x04, tlv([[0x0002, s.ciphertext], [0x0003, s.aead]])));
const wrongAad = sealTo({ label: 'case-0', r: staticKeys, helloRecord, helloKey: pairKey, aad: ascii('pal3-sealed-hello-v2') });
const stranger = sealTo({ label: 'case-3', r: staticKeys, helloRecord, helloKey: strangerKey });
const noMac = sealTo({ label: 'case-4', r: staticKeys, helloRecord });
const otherRecipient = sealTo({ label: 'case-5', r: staticKeys, helloRecord, helloKey: pairKey, digest: fixed('other-recipient-digest') });
const withCaps = record(0x01, paddedHello([...helloEntries, [0x0008, ascii('c2-key-update,core.v1,stream.v1')]]));
const capsInHello = sealTo({ label: 'case-6', r: staticKeys, helloRecord: withCaps, helloKey: pairKey });
const unpadded = record(0x01, tlv(helloEntries));
const unpaddedHello = sealTo({ label: 'case-7', r: staticKeys, helloRecord: unpadded, helloKey: pairKey });
const shortPlain = sealTo({ label: 'case-8', r: staticKeys, helloRecord, plaintext: Buffer.alloc(40, 0x44) });
const stale = sealTo({ label: 'case-9', r: staticKeys, helloRecord, helloKey: pairKey, ts: NOW_MS - WINDOW_MS - 1 });

writeVector(out || resolve(vectorDir, 'pal3-v0.6-sealed-hello-vectors.json'), {
  specVersion: '0.7.0',
  section: '5.1, SEALED_HELLO',
  description: 'Draft 0.7.8. SEALED_HELLO payload = TLV 0x0002 mlkem_ct (1568 B), 0x0003 ciphertext, optional 0x0004 prekey_id (8 B); tag 0x0001 is not used and is rejected. (ct, ss) = ML-KEM-1024.Encaps(ek) to the recipient key ek; hello_mac = HMAC-SHA-384(HKDF-Expand(hello_key, "pal3-sealed-hello-mac-v1", 32), ascii("pal3-sealed-hello-v3") || ct || recipient_identity_digest || u64be(timestampMs) || hello_record) (48 B), hello_key = the pair key of the two pals (section 4); plaintext = hello_record || u64be(timestampMs) || hello_mac; the responder drops a record whose timestampMs is more than 5 minutes from receiverNowMs (and, not shown here, one already in its replay cache); key = HKDF-SHA-384(ikm = ss, salt = SHA-384(ct || ek), info = "pal3-cnsa2-seal-v1", 32); sealed box = ct || AES-256-GCM(key, nonce = 0^12, plaintext, aad = ascii("pal3-sealed-hello-v3")), tag appended (15.4). Tag 0x0002 is the first 1568 bytes and tag 0x0003 the rest. The ML-KEM-1024 key pair is the one generated from mlkemSeedHex; recipientDigestHex is the responder identity digest (an opaque 48-byte value here) and contactKeysHex the pair keys of its contacts. hello_record is a HELLO record (type 0x01) whose TLV is exactly 2,048 bytes, without tag 0x0008 or extension tags, with zero padding in tag 0x000F last. recordHex is the 20-byte handshake record header (type 0x04, flags 0, epoch 0, stream 0, sequence 0, payload length) followed by the payload. A recipient that cannot open the record, whose contact keys do not verify hello_mac, or that finds the plaintext too short or the timestamp outside the window, drops it without an answer (E_PAL3_HANDSHAKE_AUTH_FAILED); one that cannot parse it, does not hold the named prekey, or finds a malformed inner HELLO answers E_PAL3_HANDSHAKE_INVALID.',
  sealedHello: positive,
  sealedHelloRejected: [
    tamper('One bit of the AEAD ciphertext is flipped', mutate(base.recordHex, aeadOffset + 3), 'E_PAL3_HANDSHAKE_AUTH_FAILED'),
    tamper('One bit of the tag is flipped', mutate(base.recordHex, base.recordHex.length / 2 - 1), 'E_PAL3_HANDSHAKE_AUTH_FAILED'),
    tamper('One bit of the ML-KEM-1024 ciphertext is flipped (implicit rejection gives another key)', mutate(base.recordHex, ctOffset + 100), 'E_PAL3_HANDSHAKE_AUTH_FAILED'),
    tamper('Opened with the keys of another recipient', base.recordHex, 'E_PAL3_HANDSHAKE_AUTH_FAILED', prekeyKeys),
    tamper('Sealed with the Draft 0.7.7 label "pal3-sealed-hello-v2" as aad: the aad of this draft does not open it', sealedRecord(wrongAad), 'E_PAL3_HANDSHAKE_AUTH_FAILED'),
    tamper('Sealed by a sender that holds the public signaling key but no pair key of a contact: hello_mac does not verify, no ACCEPT', sealedRecord(stranger), 'E_PAL3_HANDSHAKE_AUTH_FAILED'),
    tamper('Draft 0.7.7 form: the HELLO record without hello_mac', sealedRecord(noMac), 'E_PAL3_HANDSHAKE_AUTH_FAILED'),
    tamper('hello_mac computed for another recipient identity digest', sealedRecord(otherRecipient), 'E_PAL3_HANDSHAKE_AUTH_FAILED'),
    tamper('The plaintext is shorter than a record header, timestamp_ms and hello_mac: dropped like a failed MAC', sealedRecord(shortPlain), 'E_PAL3_HANDSHAKE_AUTH_FAILED'),
    tamper('timestamp_ms is 5 minutes and 1 ms before the receiver clock (hello_mac verifies)', sealedRecord(stale), 'E_PAL3_HANDSHAKE_AUTH_FAILED'),
    tamper('The sealed HELLO carries capabilities_I (tag 0x0008), which Draft 0.7.8 moved to FINISH', sealedRecord(capsInHello), 'E_PAL3_HANDSHAKE_INVALID'),
    tamper('The sealed HELLO is not padded to 2,048 bytes', sealedRecord(unpaddedHello), 'E_PAL3_HANDSHAKE_INVALID'),
    tamper('The record names a prekey the responder does not hold', positive[1].recordHex, 'E_PAL3_HANDSHAKE_INVALID', prekeyKeys, unhex('ffffffffffffffff')),
    tamper('Tag 0x0001 (the classical key share of Draft 0.6.x) is present and MUST be rejected', rebuild((f) => f.set(0x0001, Buffer.alloc(32, 0x11))), 'E_PAL3_HANDSHAKE_INVALID'),
    tamper('Tag 0x0002 is 1,088 bytes (an ML-KEM-768 ciphertext) instead of 1,568', rebuild((f) => f.set(0x0002, f.get(0x0002).subarray(0, 1088))), 'E_PAL3_HANDSHAKE_INVALID'),
    tamper('Tag 0x0003 is shorter than the 16-byte tag', rebuild((f) => f.set(0x0003, Buffer.alloc(15, 0x22))), 'E_PAL3_HANDSHAKE_INVALID'),
    tamper('Tag 0x0003 is missing', rebuild((f) => f.delete(0x0003)), 'E_PAL3_HANDSHAKE_INVALID'),
    tamper('prekey_id (tag 0x0004) is 7 bytes instead of 8', rebuild((f) => f.set(0x0004, Buffer.alloc(7, 0x33))), 'E_PAL3_HANDSHAKE_INVALID'),
    tamper('The record type is 0x01 (HELLO), not 0x04 (SEALED_HELLO)', rebuild(() => {}, 0x01), 'E_PAL3_HANDSHAKE_INVALID'),
  ],
});

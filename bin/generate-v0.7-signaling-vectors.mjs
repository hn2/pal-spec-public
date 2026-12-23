// Generates test-vectors/v3/pal3-v0.7-signaling-vectors.json (spec 4, signaling blob v2) with @hn2/protocol/crypto.
// Run: node bin/generate-v0.7-signaling-vectors.mjs --pal-core <path to the hn2/pal-core checkout> [--out <file>]
// Blobs are built here from the construction of spec 4 with deterministic signatures and encapsulations, and the reference
// implementation (openSignalingBlob, SignalingReplayCache of packages/protocol/lib/pal3/rendezvous.js) must give the same decision.
import { writeFileSync } from 'node:fs';
import { deflateRawSync } from 'node:zlib';
import { isDeepStrictEqual } from 'node:util';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadCnsa2, palCoreArg } from './cnsa2-reference.mjs';

const { palCore, out: outArg } = palCoreArg('node bin/generate-v0.7-signaling-vectors.mjs --pal-core <path> [--out <file>]');
const out = outArg || resolve(dirname(fileURLToPath(import.meta.url)), '../test-vectors/v3/pal3-v0.7-signaling-vectors.json');
const { crypto: c, sign, seal, seed, signKeyPair, kemKeyPair, encodeValue, lib, hex } = await loadCnsa2(palCore);
const { openSignalingBlob, SignalingReplayCache } = await lib('pal3/rendezvous.js');
const { Pal3RevocationStore } = await lib('pal3/revocation.js');

const CONTEXT = 'pal3-signal-v2';
const WINDOW_MS = 5 * 60 * 1000;
const tsMs = 1760000000000;
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const aadOf = (sessionId, ts, recipient) => Buffer.concat([Buffer.from(CONTEXT, 'ascii'), sessionId, u64(ts), recipient]);

const sender = signKeyPair('signal-sender');
const senderSeed = seed('dsa-signal-sender');
const otherSender = signKeyPair('signal-other-sender');
// A member device of the sender (11.3 item 8): its own ML-DSA-87 key and a delegated certificate signed by the identity key.
const memberDevice = signKeyPair('signal-member-device');
const memberDeviceSeed = seed('dsa-signal-member-device');
const { encodeTlv, u8Buf, u64Buf } = await lib('pal3/tlv.js');
function deviceCertOf({ identityPk, identitySeed, devicePk, flags = 0, issuedAtMs = tsMs - 3600_000, expiresAtMs = issuedAtMs + 30 * 24 * 3600_000 }) {
  const body = [[0x0001, u8Buf(flags)], [0x0003, Buffer.from(identityPk)], [0x0004, c.hash('pal3-vector-signal-member-device-id').subarray(0, 16)]];
  if (flags === 0) body.push([0x0006, Buffer.from(devicePk)]);
  body.push([0x0007, u64Buf(issuedAtMs)], [0x0008, u64Buf(expiresAtMs)]);
  const sig = Buffer.from(sign(Buffer.concat([Buffer.from('pal3-devcert-v1', 'ascii'), c.hash(encodeTlv(body))]), identitySeed, 'pal3-devcert-v1'));
  return encodeTlv([...body, [0x000a, sig]]);
}
const staticKem = kemKeyPair('signal-static');
const staticKemSeed = Buffer.concat([c.hash('pal3-vector-kem-signal-static'), c.hash('pal3-vector-kem2-signal-static')]).subarray(0, 64);
const prekeyKem = kemKeyPair('signal-prekey');
const prekeyKemSeed = Buffer.concat([c.hash('pal3-vector-kem-signal-prekey'), c.hash('pal3-vector-kem2-signal-prekey')]).subarray(0, 64);
const wrongKemSeed = Buffer.concat([c.hash('pal3-vector-kem-signal-wrong'), c.hash('pal3-vector-kem2-signal-wrong')]).subarray(0, 64);
const wrongKem = kemKeyPair('signal-wrong');
const prekeyId = c.hash('pal3-vector-signal-prekey-id').subarray(0, 8);
const senderDigest = c.identityDigest(sender.publicKey);
// The identity digest of the recipient pal (48 bytes): signed into inner and bound into the AAD (hn2/pal-core#704).
const recipientDigest = c.hash('pal3-vector-signal-recipient-identity');
const otherRecipientDigest = c.hash('pal3-vector-signal-other-recipient-identity');

const payload = { kind: 'ice', candidates: [{ ip: '192.0.2.10', port: 41000 }, { ip: '2001:db8::7', port: 41001 }], note: 'pal3 signaling vector' };
const floatPayload = { ...payload, quality: 0.5, weights: [0.25, -1.5] };

// A PAL/3 compression container (A.3, magic P3Z, deflate): a receiver rejects it instead of inflating it.
const compress = (raw) => {
  const hdr = Buffer.alloc(9);
  Buffer.from([0x50, 0x33, 0x5a, 0x01]).copy(hdr, 0);
  hdr[4] = 0x01;
  hdr.writeUInt32BE(raw.length, 5);
  return Buffer.concat([hdr, deflateRawSync(raw)]);
};

// Builds a signaling blob from the construction of spec 4. Options override single steps to produce a rejected blob.
function build({
  label, sessionByte = 0x11, signalSeq = 0, timestampMs = tsMs, recipientKem = staticKem, recipientKemSeed = staticKemSeed, prekey = null,
  signerSeed = senderSeed, signerPk = sender.publicKey, deviceCert = null, innerRecipient = recipientDigest, aadRecipient = recipientDigest, tamperInnerRecipient = null, innerSessionByte = null, flipSig = false, version = 2, innerSignalSeq = null, innerExtra = null, omitPayload = false, payloadValue = payload,
}) {
  const sessionId = Buffer.alloc(16, sessionByte);
  const innerSession = Buffer.alloc(16, innerSessionByte ?? sessionByte);
  const innerMap = { senderDsaPk: Buffer.from(signerPk), sessionId: innerSession, signalSeq: BigInt(innerSignalSeq ?? signalSeq), timestampMs: BigInt(timestampMs), recipientDigest: innerRecipient, payload: payloadValue, ...(innerExtra || {}) };
  if (omitPayload) delete innerMap.payload;
  const inner = encodeValue(innerMap);
  const sig = Buffer.from(sign(Buffer.concat([Buffer.from(CONTEXT, 'ascii'), c.hash(inner)]), signerSeed, CONTEXT));
  if (flipSig) sig[100] ^= 0x01;
  // tamperInnerRecipient changes the signed recipientDigest after signing: the signature no longer matches.
  const sentInner = tamperInnerRecipient ? encodeValue({ ...innerMap, recipientDigest: tamperInnerRecipient }) : inner;
  const plaintext = encodeValue(deviceCert ? { inner: sentInner, sigMldsa87: sig, deviceCert } : { inner: sentInner, sigMldsa87: sig });
  const sealed = seal(recipientKem.publicKey, plaintext, aadOf(sessionId, timestampMs, aadRecipient), `signal-${label}`, recipientKemSeed);
  const blob = encodeValue({
    v: version, sessionId, timestampMs: BigInt(timestampMs), mlkemCt: sealed.subarray(0, 1568), ciphertext: sealed.subarray(1568),
    ...(prekey ? { prekeyId: Buffer.from(prekey) } : {}),
  });
  return { blob, inner, sessionId, signalSeq, timestampMs };
}

const staticKeys = { kemSecretKey: staticKemSeed };
const PREKEY_EXPIRES = tsMs + 14 * 24 * 3600 * 1000;
const keysWithPrekey = { kemSecretKey: staticKemSeed, prekeys: [{ prekeyId, expiresAtMs: PREKEY_EXPIRES, kemPublicKey: prekeyKem.publicKey, kemSecretKey: prekeyKemSeed }] };

function reference(blob, { nowMs = tsMs + 1000, keys = keysWithPrekey, expectedSender = null, openerDigest = recipientDigest, revocationStatement = null } = {}) {
  try {
    let revocationStore = null;
    if (revocationStatement) {
      revocationStore = new Pal3RevocationStore();
      revocationStore.import(revocationStatement, { expectedIdentity: { dsaPublicKey: sender.publicKey } });
    }
    const r = openSignalingBlob(blob, { recipientSignalingKeys: keys, recipientDigest: openerDigest, expectedSender, nowMs, revocationStore });
    return { accepted: true, r };
  } catch (e) { return { accepted: false, error: String(e.message).split(':')[0] }; }
}

const positive = [];
const addPositive = (name, description, b, usesPrekey, expectedPayload = payload) => {
  const got = reference(b.blob);
  if (!got.accepted) throw new Error(`${name}: reference rejected a positive blob: ${got.error}`);
  if (!got.r.senderDigest.equals(senderDigest) || got.r.payload.note !== expectedPayload.note || !isDeepStrictEqual(got.r.payload, expectedPayload)) throw new Error(`${name}: reference result differs`);
  positive.push({ name, description, blobHex: hex(b.blob), innerHex: hex(b.inner), sessionIdHex: hex(b.sessionId), signalSeq: b.signalSeq, timestampMs: b.timestampMs, usesPrekey, verifyAtUnixMs: tsMs + 1000, payload: expectedPayload });
};
addPositive('staticKey', 'Sealed to the static ML-KEM-1024 signaling key', build({ label: 'static' }), false);
addPositive('signedPrekey', 'Sealed to a signed prekey; the outer map carries prekeyId', build({ label: 'prekey', sessionByte: 0x12, recipientKem: prekeyKem, recipientKemSeed: prekeyKemSeed, prekey: prekeyId }), true);
const memberCert = deviceCertOf({ identityPk: sender.publicKey, identitySeed: senderSeed, devicePk: memberDevice.publicKey });
addPositive('memberDevice', 'Sent by a member device (11.3 item 8): signed with its device key, the plaintext carries its delegated certificate as deviceCert; senderDsaPk is the identity key', build({ label: 'member', sessionByte: 0x28, signerSeed: memberDeviceSeed, deviceCert: memberCert }), false);
addPositive('fractionalFloatPayload', 'The payload carries finite non-integer floats (PAL-CBOR 0x05, A.3): 0.5, 0.25 and -1.5', build({ label: 'float', sessionByte: 0x24, payloadValue: floatPayload }), false, floatPayload);

const rejected = [];
const addRejected = (name, description, b, expectedError, { nowMs = tsMs + 1000, keys = keysWithPrekey, expectedSender = null, blob = b.blob, openerDigest = recipientDigest, revocationStatement = null } = {}) => {
  const got = reference(blob, { nowMs, keys, expectedSender, openerDigest, revocationStatement });
  if (got.accepted || got.error !== expectedError) throw new Error(`${name}: expected ${expectedError}, reference gave ${got.accepted ? 'accept' : got.error}`);
  rejected.push({ name, description, blobHex: hex(blob), verifyAtUnixMs: nowMs, expectedSenderDigestHex: expectedSender ? hex(expectedSender) : null, usesPrekeyList: Boolean(keys.prekeys), prekeyExpiresAtMs: keys.prekeys?.[0]?.expiresAtMs ?? null, recipientKemSeedHex: hex(keys.kemSecretKey), recipientDigestHex: hex(openerDigest), expectedError, ...(revocationStatement ? { revocationStatementHex: hex(revocationStatement) } : {}) });
};
const good = build({ label: 'static' });
// Rewrites an outer field of a good blob (the outer map is not signed; the AAD binds sessionId and timestampMs).
const { decodeValue } = await lib('pal3/tlv.js');
const reencode = (blob, patch) => encodeValue({ ...decodeValue(blob), ...patch });

// Seals an arbitrary plaintext to the static key under the correct outer header (for malformed-plaintext cases).
const sealRaw = (label, plaintext, sessionByte, patch = {}) => {
  const sessionId = Buffer.alloc(16, sessionByte);
  const sealed = seal(staticKem.publicKey, plaintext, aadOf(sessionId, tsMs, recipientDigest), `signal-${label}`, staticKemSeed);
  return encodeValue({ v: 2, sessionId, timestampMs: BigInt(tsMs), mlkemCt: sealed.subarray(0, 1568), ciphertext: sealed.subarray(1568), ...patch });
};
const sigLen = 4627;
// Sealed to a key the recipient does not hold: only the early window check can produce E_PAL3_SIGNAL_EXPIRED.
const sealedToWrongKey = build({ label: 'stale-wrongkey', sessionByte: 0x1a, recipientKem: wrongKem, recipientKemSeed: wrongKemSeed });
addRejected('staleTimestamp', 'The verifier clock is 5 minutes and 1 ms after the outer timestamp; the blob is sealed to a key the recipient does not hold, so only a window check before the AEAD open gives this code', sealedToWrongKey, 'E_PAL3_SIGNAL_EXPIRED', { nowMs: tsMs + WINDOW_MS + 1 });
addRejected('futureTimestamp', 'The verifier clock is 5 minutes and 1 ms before the outer timestamp; sealed to a key the recipient does not hold', sealedToWrongKey, 'E_PAL3_SIGNAL_EXPIRED', { nowMs: tsMs - WINDOW_MS - 1 });
addRejected('extraOuterKey', 'The outer map carries one key beyond v, sessionId, timestampMs, mlkemCt, ciphertext and prekeyId', good, 'E_PAL3_SIGNAL_INVALID', { blob: reencode(good.blob, { x: 1 }) });
addRejected('undecodableOuter', 'Three bytes that are not a PAL-CBOR value', good, 'E_PAL3_SIGNAL_INVALID', { blob: Buffer.from([0xff, 0x00, 0x01]) });
addRejected('plaintextMissingInner', 'Sealed correctly, but the plaintext map has no inner', good, 'E_PAL3_SIGNAL_INVALID', { blob: sealRaw('noinner', encodeValue({ sigMldsa87: Buffer.alloc(sigLen) }), 0x1b) });
addRejected('plaintextWrongTypes', 'Sealed correctly, but signalSeq in the inner map is a text string', good, 'E_PAL3_SIGNAL_INVALID', {
  blob: sealRaw('wrongtypes', encodeValue({ inner: encodeValue({ senderDsaPk: Buffer.from(sender.publicKey), sessionId: Buffer.alloc(16, 0x1c), signalSeq: 'x', timestampMs: BigInt(tsMs), recipientDigest, payload }), sigMldsa87: Buffer.alloc(sigLen) }), 0x1c),
});
{
  const expired = { kemSecretKey: staticKemSeed, prekeys: [{ ...keysWithPrekey.prekeys[0], expiresAtMs: tsMs + 1000 }] };
  addRejected('expiredPrekey', 'The prekey named by the blob expired at the verifier clock (expiresAtMs equal to the clock is expired)', build({ label: 'expiredprekey', sessionByte: 0x1d, recipientKem: prekeyKem, recipientKemSeed: prekeyKemSeed, prekey: prekeyId }), 'E_PAL3_SIGNAL_INVALID', { keys: expired });
}
addRejected('outerSessionIdChanged', 'One byte of the outer sessionId changed: the AAD no longer matches', good, 'E_PAL3_SIGNAL_DECRYPT_FAILED', { blob: reencode(good.blob, { sessionId: Buffer.alloc(16, 0x99) }) });
addRejected('outerTimestampChanged', 'The outer timestamp moved by 1 s, still inside the window: the AAD no longer matches', good, 'E_PAL3_SIGNAL_DECRYPT_FAILED', { blob: reencode(good.blob, { timestampMs: BigInt(tsMs + 1000) }) });
{
  const o = decodeValue(good.blob);
  const ct = Buffer.from(o.ciphertext);
  ct[5] ^= 0x01;
  addRejected('tamperedCiphertext', 'One bit of the AES-256-GCM ciphertext flipped', good, 'E_PAL3_SIGNAL_DECRYPT_FAILED', { blob: reencode(good.blob, { ciphertext: ct }) });
}
addRejected('wrongRecipientKey', 'The recipient holds another signaling key, so the blob does not open', good, 'E_PAL3_SIGNAL_DECRYPT_FAILED', { keys: { kemSecretKey: wrongKemSeed } });
addRejected('wrongRecipientDigest', 'The receiver opens with an identity digest that differs from the one the sender sealed to by one bit: the AAD no longer matches', good, 'E_PAL3_SIGNAL_DECRYPT_FAILED', { openerDigest: Buffer.concat([recipientDigest.subarray(0, 47), Buffer.from([recipientDigest[47] ^ 0x01])]) });
addRejected('resealedToAnotherRecipient', 'A pal that received a blob signed for it re-sealed the same signed body to this receiver (correct AAD for this receiver); the signed recipientDigest names the first pal', build({ label: 'reseal', sessionByte: 0x25, innerRecipient: otherRecipientDigest }), 'E_PAL3_SIGNAL_RECIPIENT_MISMATCH');
addRejected('resealedWithOriginalAad', 'The same re-seal, but the forwarder kept the AAD of the first recipient: the AEAD does not open for this receiver', build({ label: 'reseal-aad', sessionByte: 0x26, innerRecipient: otherRecipientDigest, aadRecipient: otherRecipientDigest }), 'E_PAL3_SIGNAL_DECRYPT_FAILED');
addRejected('innerRecipientDigestTampered', 'The signed recipientDigest was changed after signing (sealed correctly to this receiver): the signature fails', build({ label: 'tamper-rd', sessionByte: 0x27, tamperInnerRecipient: otherRecipientDigest }), 'E_PAL3_SIGNAL_AUTH_FAILED');
addRejected('senderPinMismatch', 'The blob is correctly signed by a sender that is not the pinned identity', build({ label: 'other', sessionByte: 0x13 }), 'E_PAL3_SIGNAL_SENDER_MISMATCH', { expectedSender: c.identityDigest(otherSender.publicKey) });
addRejected('badSignature', 'One bit of the ML-DSA-87 signature flipped (sealed correctly)', build({ label: 'badsig', sessionByte: 0x14, flipSig: true }), 'E_PAL3_SIGNAL_AUTH_FAILED');
addRejected('badSignatureWrongPin', 'A forged signature and a pin that does not match: AUTH_FAILED, never SENDER_MISMATCH, so the pin is not revealed to a sender who cannot sign', build({ label: 'badsigpin', sessionByte: 0x1e, flipSig: true }), 'E_PAL3_SIGNAL_AUTH_FAILED', { expectedSender: c.identityDigest(otherSender.publicKey) });
addRejected('signedByAnotherKey', 'The inner senderDsaPk names a key that did not make the signature', build({ label: 'otherkey', sessionByte: 0x15, signerPk: otherSender.publicKey }), 'E_PAL3_SIGNAL_AUTH_FAILED');
{
  const otherCert = deviceCertOf({ identityPk: otherSender.publicKey, identitySeed: seed('dsa-signal-other-sender'), devicePk: memberDevice.publicKey });
  addRejected('memberDeviceForeignCertificate', 'The device certificate is valid but names another identity than senderDsaPk', build({ label: 'member-foreign', sessionByte: 0x29, signerSeed: memberDeviceSeed, deviceCert: otherCert }), 'E_PAL3_SIGNAL_AUTH_FAILED');
  const selfCert = deviceCertOf({ identityPk: sender.publicKey, identitySeed: senderSeed, flags: 1 });
  addRejected('memberDeviceSelfCertified', 'A self-certified certificate (flags 0x01) as deviceCert, signature by the identity key: only a delegated certificate is accepted there', build({ label: 'member-self', sessionByte: 0x2a, deviceCert: selfCert }), 'E_PAL3_SIGNAL_AUTH_FAILED');
  addRejected('memberDeviceWrongKey', 'A valid delegated certificate, but the identity key made the signature instead of the device key', build({ label: 'member-wrongkey', sessionByte: 0x2b, deviceCert: memberCert }), 'E_PAL3_SIGNAL_AUTH_FAILED');
  const expiredCert = deviceCertOf({ identityPk: sender.publicKey, identitySeed: senderSeed, devicePk: memberDevice.publicKey, issuedAtMs: tsMs - 7200_000, expiresAtMs: tsMs });
  addRejected('memberDeviceExpiredCertificate', 'The delegated certificate expired before the verifier clock', build({ label: 'member-expired', sessionByte: 0x2c, signerSeed: memberDeviceSeed, deviceCert: expiredCert }), 'E_PAL3_SIGNAL_AUTH_FAILED');
  const minted = deviceCertOf({ identityPk: sender.publicKey, identitySeed: memberDeviceSeed, devicePk: otherSender.publicKey });
  // 11.3 items 3 and 6: the identity revokes the member device; a receiver that holds the statement refuses its blobs (4, step 6b).
  const revokedBody = [[0x0002, Buffer.from(sender.publicKey)], [0x0003, u64Buf(1n)], [0x0004, u64Buf(tsMs)], [0x0005, c.hash('pal3-vector-signal-member-device-id').subarray(0, 16)]];
  const revokedSig = Buffer.from(sign(Buffer.concat([Buffer.from('pal3-revocation-v1', 'ascii'), c.hash(encodeTlv(revokedBody))]), senderSeed, 'pal3-revocation-v1'));
  const statement = encodeTlv([...revokedBody, [0x000a, revokedSig]]);
  addRejected('memberDeviceRevoked', 'A valid member-device blob, but the receiver holds a revocation statement of the sender identity (revocationStatementHex) that lists the device', build({ label: 'member-revoked', sessionByte: 0x2e, signerSeed: memberDeviceSeed, deviceCert: memberCert }), 'E_PAL3_DEVICE_REVOKED', { revocationStatement: statement });
  addRejected('memberDeviceMintedCertificate', 'A member device signs a certificate for another key with its own device key under the identity public key: the certificate does not verify', build({ label: 'member-minted', sessionByte: 0x2d, signerSeed: seed('dsa-signal-other-sender'), deviceCert: minted }), 'E_PAL3_SIGNAL_AUTH_FAILED');
}
addRejected('innerOuterSessionMismatch', 'The inner sessionId differs from the outer one; signed and sealed correctly', build({ label: 'mismatch', sessionByte: 0x16, innerSessionByte: 0x17 }), 'E_PAL3_SIGNAL_INVALID');
addRejected('unknownPrekey', 'The blob names a prekeyId the recipient does not hold; sealed to a key the recipient does not hold, so the lookup precedes the AEAD open', build({ label: 'unknownprekey', sessionByte: 0x18, recipientKem: wrongKem, recipientKemSeed: wrongKemSeed, prekey: Buffer.alloc(8, 0xee) }), 'E_PAL3_SIGNAL_INVALID');
addRejected('innerExtraKey', 'The inner map, signed and sealed correctly, carries a seventh key', build({ label: 'innerextra', sessionByte: 0x1f, innerExtra: { extra: 1 } }), 'E_PAL3_SIGNAL_INVALID');
addRejected('innerMissingPayload', 'The inner map, signed and sealed correctly, has no payload', build({ label: 'innernopayload', sessionByte: 0x20, omitPayload: true }), 'E_PAL3_SIGNAL_INVALID');
addRejected('compressedOuter', 'The whole blob is wrapped in the PAL/3 compression container (A.3); a receiver never inflates untrusted input', good, 'E_PAL3_SIGNAL_INVALID', { blob: compress(good.blob) });
addRejected('compressedPlaintext', 'Sealed correctly, but the plaintext is a compression container; it is rejected after the AEAD opens, never inflated', good, 'E_PAL3_SIGNAL_INVALID', { blob: sealRaw('cplain', compress(encodeValue({ inner: good.inner, sigMldsa87: Buffer.alloc(sigLen) })), 0x22) });
addRejected('compressedInner', 'Sealed correctly, but inner is a compression container; it is rejected before the signature check', good, 'E_PAL3_SIGNAL_INVALID', { blob: sealRaw('cinner', encodeValue({ inner: compress(good.inner), sigMldsa87: Buffer.alloc(sigLen) }), 0x23) });
{
  // The outer v as the float 2.0 (0x05 + f64be): A.3 allows only non-integers, so it is malformed, not version 2.
  const marker = Buffer.concat([Buffer.from([0x00, 0x01]), Buffer.from('v'), Buffer.from([0x03]), u64(2)]);
  const at = good.blob.indexOf(marker);
  if (at < 0) throw new Error('outer v marker not found');
  const forged = Buffer.from(good.blob);
  forged[at + 3] = 0x05;
  forged.writeDoubleBE(2, at + 4);
  addRejected('outerVersionFloat', 'The outer v is the float 2.0 instead of the integer 2 (A.3: a float is a finite non-integer)', good, 'E_PAL3_SIGNAL_INVALID', { blob: forged });
}
addRejected('versionOne', 'The outer v is 1', build({ label: 'v1', sessionByte: 0x19, version: 1 }), 'E_PAL3_SIGNAL_INVALID');
addRejected('shortCiphertext', 'The outer ciphertext is shorter than the 16-byte tag', good, 'E_PAL3_SIGNAL_INVALID', { blob: reencode(good.blob, { ciphertext: Buffer.alloc(15) }) });
addRejected('overSizeLimit', 'The blob is 32769 bytes', good, 'E_PAL3_SIGNAL_INVALID', { blob: Buffer.concat([good.blob, Buffer.alloc(32769 - good.blob.length)]) });

// Replay cache scenarios: key (sender identity digest, sessionId, signalSeq); live entries are never evicted; fail closed.
const scenarios = [];
const run = (name, description, params, steps) => {
  const knownSet = new Set((params.knownSendersHex || []));
  const cache = new SignalingReplayCache({ ...params, isKnownSender: params.knownSendersHex ? (d) => knownSet.has(hex(d)) : null });
  const recorded = steps.map((s) => {
    const b = build(s.build);
    let result = 'accept';
    try { openSignalingBlob(b.blob, { recipientSignalingKeys: staticKeys, recipientDigest, replayCache: cache, nowMs: s.nowMs }); } catch (e) { result = String(e.message).split(':')[0]; }
    if (result !== s.expected) throw new Error(`${name}: ${s.label} expected ${s.expected}, reference gave ${result}`);
    return { label: s.label, blobHex: hex(b.blob), nowMs: s.nowMs, expected: s.expected };
  });
  scenarios.push({ name, description, cache: params, steps: recorded });
};
const at = tsMs + 1000;
run('duplicateIsRefused', 'The same blob twice is a replay; the same session with another signalSeq is a new key', { maxEntries: 8, maxPerSender: 4 }, [
  { label: 'first', build: { label: 'replay-a', sessionByte: 0x21, signalSeq: 0 }, nowMs: at, expected: 'accept' },
  { label: 'sameBlobAgain', build: { label: 'replay-a', sessionByte: 0x21, signalSeq: 0 }, nowMs: at + 10, expected: 'E_PAL3_SIGNAL_REPLAY' },
  { label: 'nextSignalSeq', build: { label: 'replay-b', sessionByte: 0x21, signalSeq: 1 }, nowMs: at + 20, expected: 'accept' },
]);
run('perSenderCapFailsClosed', 'With a cap of 2 entries per sender the third live blob of one sender is refused, and the earlier entries are not evicted', { maxEntries: 8, maxPerSender: 2 }, [
  { label: 'one', build: { label: 'cap-a', sessionByte: 0x31, signalSeq: 0 }, nowMs: at, expected: 'accept' },
  { label: 'two', build: { label: 'cap-b', sessionByte: 0x32, signalSeq: 0 }, nowMs: at + 10, expected: 'accept' },
  { label: 'threeRefused', build: { label: 'cap-c', sessionByte: 0x33, signalSeq: 0 }, nowMs: at + 20, expected: 'E_PAL3_SIGNAL_REPLAY_CACHE_FULL' },
  { label: 'oneStillReplay', build: { label: 'cap-a', sessionByte: 0x31, signalSeq: 0 }, nowMs: at + 30, expected: 'E_PAL3_SIGNAL_REPLAY' },
]);
run('totalCapFailsClosed', 'With room for 2 live entries in total a third sender is refused', { maxEntries: 2, maxPerSender: 2 }, [
  { label: 'one', build: { label: 'tot-a', sessionByte: 0x41, signalSeq: 0 }, nowMs: at, expected: 'accept' },
  { label: 'two', build: { label: 'tot-b', sessionByte: 0x42, signalSeq: 0 }, nowMs: at + 10, expected: 'accept' },
  { label: 'threeRefused', build: { label: 'tot-c', sessionByte: 0x43, signalSeq: 0 }, nowMs: at + 20, expected: 'E_PAL3_SIGNAL_REPLAY_CACHE_FULL' },
]);

const W = WINDOW_MS;
run('liveUntilTwiceWindowInclusive', 'A blob accepted at the earliest valid clock (timestamp - 5 min) is still a replay at the latest valid clock (timestamp + 5 min), and is refused as expired after that', { maxEntries: 8, maxPerSender: 4 }, [
  { label: 'earliest', build: { label: 'live-a', sessionByte: 0x51, signalSeq: 0 }, nowMs: tsMs - W, expected: 'accept' },
  { label: 'latestValidIsReplay', build: { label: 'live-a', sessionByte: 0x51, signalSeq: 0 }, nowMs: tsMs + W, expected: 'E_PAL3_SIGNAL_REPLAY' },
  { label: 'afterWindowExpired', build: { label: 'live-a', sessionByte: 0x51, signalSeq: 0 }, nowMs: tsMs + W + 1, expected: 'E_PAL3_SIGNAL_EXPIRED' },
]);
run('expiredEntryFreesSpace', 'With room for 1 live entry, a second blob is refused while the first is live and accepted once the first entry has expired (2 x window after it was recorded)', { maxEntries: 1, maxPerSender: 1 }, [
  { label: 'one', build: { label: 'free-a', sessionByte: 0x61, signalSeq: 0, timestampMs: tsMs }, nowMs: tsMs, expected: 'accept' },
  { label: 'twoRefusedWhileLive', build: { label: 'free-b', sessionByte: 0x62, signalSeq: 0, timestampMs: tsMs + W }, nowMs: tsMs + W, expected: 'E_PAL3_SIGNAL_REPLAY_CACHE_FULL' },
  { label: 'twoAcceptedAfterExpiry', build: { label: 'free-c', sessionByte: 0x63, signalSeq: 0, timestampMs: tsMs + 2 * W + 1 }, nowMs: tsMs + 2 * W + 1, expected: 'accept' },
]);
{
  const knownSendersHex = [hex(senderDigest)];
  run('unknownSenderShareFailsClosed', 'With room for 4 entries and an unknown-sender share of 25% (1 entry), a second blob from an unknown sender is refused while a known contact is still accepted', { maxEntries: 4, maxPerSender: 4, unknownShare: 0.25, knownSendersHex }, [
    { label: 'unknownOne', build: { label: 'unk-a', sessionByte: 0x71, signalSeq: 0, signerSeed: seed('dsa-signal-other-sender'), signerPk: otherSender.publicKey }, nowMs: at, expected: 'accept' },
    { label: 'unknownTwoRefused', build: { label: 'unk-b', sessionByte: 0x72, signalSeq: 1, signerSeed: seed('dsa-signal-other-sender'), signerPk: otherSender.publicKey }, nowMs: at + 10, expected: 'E_PAL3_SIGNAL_REPLAY_CACHE_FULL' },
    { label: 'contactStillAccepted', build: { label: 'unk-c', sessionByte: 0x73, signalSeq: 0 }, nowMs: at + 20, expected: 'accept' },
  ]);
}

const doc = {
  specVersion: '0.7.7',
  section: '4 signaling blobs v2',
  generatedBy: 'bin/generate-v0.7-signaling-vectors.mjs',
  description: 'Signaling blob v2 (spec 4). Outer PAL-CBOR map { v: 2, sessionId (16 B), timestampMs (u64), mlkemCt (1568 B), ciphertext (>= 16 B), prekeyId? (8 B) }, at most 32768 bytes. The recipient opens mlkemCt || ciphertext as a sealed box v2 (15.4) with aad = ascii("pal3-signal-v2") || sessionId || u64be(timestampMs) || recipientDigest, where recipientDigest is the 48-byte identity digest of the receiving pal. The plaintext is the PAL-CBOR map { inner, sigMldsa87 }; inner is the encoded map { senderDsaPk (2592 B), sessionId, signalSeq (u64), timestampMs (u64), recipientDigest (48 B), payload } and sigMldsa87 is ML-DSA-87 over ascii("pal3-signal-v2") || SHA-384(inner) with context pal3-signal-v2. A member device (11.3 item 8) adds a third key, deviceCert, its delegated certificate (A.1), and signs with the device key in it; senderDsaPk stays the identity key. A rejected case with revocationStatementHex is opened by a receiver that holds that statement of the sender identity. A receiver checks in this order: size and outer shape (E_PAL3_SIGNAL_INVALID), the +-5 minute window on the outer timestamp (E_PAL3_SIGNAL_EXPIRED), the lookup of an unexpired prekey (E_PAL3_SIGNAL_INVALID), the AEAD open (E_PAL3_SIGNAL_DECRYPT_FAILED), the exact shape of the plaintext and inner map (E_PAL3_SIGNAL_INVALID), with deviceCert the certificate (it verifies, is unexpired, has flags 0x00 and names senderDsaPk as its identity, else E_PAL3_SIGNAL_AUTH_FAILED), the signature against the device key of the certificate or else senderDsaPk (E_PAL3_SIGNAL_AUTH_FAILED), the identity pin (E_PAL3_SIGNAL_SENDER_MISMATCH, compared only for a validly signed blob), with deviceCert a device listed in a held revocation statement (E_PAL3_DEVICE_REVOKED), inner equals outer sessionId and timestampMs (E_PAL3_SIGNAL_INVALID), the inner recipientDigest equals the own digest of the receiver (E_PAL3_SIGNAL_RECIPIENT_MISMATCH), then the replay cache.',
  windowMs: WINDOW_MS,
  recipientStaticKemSeedHex: hex(staticKemSeed),
  recipientStaticKemPublicKeyHex: hex(staticKem.publicKey),
  prekey: { prekeyIdHex: hex(prekeyId), kemSeedHex: hex(prekeyKemSeed), kemPublicKeyHex: hex(prekeyKem.publicKey), expiresAtMs: PREKEY_EXPIRES },
  senderDsaPublicKeyHex: hex(sender.publicKey),
  senderIdentityDigestHex: hex(senderDigest),
  recipientIdentityDigestHex: hex(recipientDigest),
  positive,
  rejected,
  replay: scenarios,
};
writeFileSync(out, `${JSON.stringify(doc, null, 2)}\n`);
console.log(`wrote ${out}`);

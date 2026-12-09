// Generates test-vectors/v3/pal3-v0.7-sealed-relay-vectors.json for section 14.10 (relay-seal.v1 and relay-multihop.v1), Draft 0.7.0.
// The reservation body is signed by the relay with ML-DSA-87 (context pal3-relay-sealed-v2); relay_token is sealed with AES-256-GCM.
// Run: node bin/generate-v0.6-sealed-relay-vectors.mjs --pal-core <pal-core checkout> [--out <file>]
import { createHmac, createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadCnsa2, palCoreArg } from './cnsa2-reference.mjs';

const { palCore, out: outArg } = palCoreArg('node bin/generate-v0.6-sealed-relay-vectors.mjs --pal-core <checkout> [--out <file>]');
const out = outArg || resolve(dirname(fileURLToPath(import.meta.url)), '../test-vectors/v3/pal3-v0.7-sealed-relay-vectors.json');
const { crypto: c, sign, identity, seed, encodeValue, hex } = await loadCnsa2(palCore);

const SEALED_DOMAIN = 'pal3-relay-sealed-v2';
const BLIND_DOMAIN = 'pal3-relay-blind-v1';
const TOKEN_DOMAIN = 'pal3-relay-token-v1';
const CLOCK_SKEW_MS = 300_000;
const MULTIHOP_FRAME_TYPE = 0x52;
const MULTIHOP_MIN_PAYLOAD = 1;
const MULTIHOP_MAX_PAYLOAD = 1200;
const MULTIHOP_MAX_FRAME = 1227;
const REPLAY_WINDOW = 64;

const sha384 = (b) => createHash('sha384').update(b).digest();
const u64be = (n) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n));
  return b;
};
const encodePalCbor = (v) => Buffer.from(encodeValue(v));

function makeIdentity(label) {
  const id = identity(label);
  return {
    seedHex: hex(seed(`identity-${label}`)),
    dsaSeed: id.signing.secretKey,
    dsaPk: Buffer.from(id.signing.publicKey),
    dsaPkHex: hex(id.signing.publicKey),
    identityDigest: Buffer.from(id.identityDigest),
    identityDigestHex: hex(id.identityDigest),
  };
}

function flipLastByte(h) {
  const b = Buffer.from(h, 'hex');
  b[b.length - 1] ^= 0x01;
  return b.toString('hex');
}

function computeBlindClientId(rClient, clientDigest, sessionId) {
  return createHmac('sha384', rClient)
    .update(Buffer.concat([Buffer.from(BLIND_DOMAIN, 'ascii'), Buffer.from([0x00]), clientDigest, sessionId]))
    .digest();
}

function sealRelayToken({ relayKey, nonce, sessionId, blindClientId, issuedAtMs, expiresAtMs, byteQuota, bandwidthBps }) {
  const aad = Buffer.concat([Buffer.from(TOKEN_DOMAIN, 'ascii'), Buffer.from([0x00]), sessionId, blindClientId]);
  const plain = Buffer.concat([u64be(issuedAtMs), u64be(expiresAtMs), u64be(byteQuota), u64be(bandwidthBps)]);
  const sealed = Buffer.from(c.aeadEncrypt(relayKey, nonce, plain, aad));
  return { aad, plain, token: Buffer.concat([nonce, sealed]) };
}

function buildSealedReservation({
  name, relay, client, sessionId, rClient, relayKey, tokenNonce, issuedAtMs, expiresAtMs, byteQuota, bandwidthBps, nowMs,
  bodyVersion = 2, signContext = SEALED_DOMAIN, signer = relay,
}) {
  const blindClientId = computeBlindClientId(rClient, client.identityDigest, sessionId);
  const body = encodePalCbor({
    v: bodyVersion,
    sessionId,
    relayPk: relay.dsaPk,
    blindClientId,
    issuedAtMs: BigInt(issuedAtMs),
    expiresAtMs: BigInt(expiresAtMs),
    byteQuota: BigInt(byteQuota),
    bandwidthBps: BigInt(bandwidthBps),
  });
  const msg = Buffer.concat([Buffer.from(SEALED_DOMAIN, 'ascii'), sha384(body)]);
  const sigMldsa87 = sign(msg, signer.dsaSeed, signContext);
  const tok = sealRelayToken({ relayKey, nonce: tokenNonce, sessionId, blindClientId, issuedAtMs, expiresAtMs, byteQuota, bandwidthBps });
  return {
    name,
    nowMs,
    sessionIdHex: sessionId.toString('hex'),
    rClientHex: rClient.toString('hex'),
    clientIdentityDigestHex: client.identityDigestHex,
    blindClientIdHex: blindClientId.toString('hex'),
    expectedRelayPinHex: relay.identityDigestHex,
    expectedClientPinHex: client.identityDigestHex,
    relayKeyHex: relayKey.toString('hex'),
    tokenNonceHex: tokenNonce.toString('hex'),
    tokenAadHex: tok.aad.toString('hex'),
    tokenPlainHex: tok.plain.toString('hex'),
    relayTokenHex: tok.token.toString('hex'),
    issuedAtMs,
    expiresAtMs,
    byteQuota,
    bandwidthBps,
    bodyHex: body.toString('hex'),
    signedMessageHex: msg.toString('hex'),
    sigMldsa87Hex: sigMldsa87.toString('hex'),
  };
}

function encodeMultihopFrame({ frameType = MULTIHOP_FRAME_TYPE, sessionId, seq, payload }) {
  const head = Buffer.alloc(1 + 16 + 8 + 2);
  head.writeUInt8(frameType, 0);
  sessionId.copy(head, 1);
  head.writeBigUInt64BE(BigInt(seq), 17);
  head.writeUInt16BE(payload.length, 25);
  return Buffer.concat([head, payload]);
}

const relay = makeIdentity('relay-seal-relay');
const wrongRelay = makeIdentity('relay-seal-wrong-relay');
const client = makeIdentity('relay-seal-client');
const clientTwo = makeIdentity('relay-seal-client-two');

const BASE_TIME = 1794744000000;
const relayKey = Buffer.alloc(32, 0x77);
const base = {
  relay, client, relayKey, issuedAtMs: BASE_TIME, expiresAtMs: BASE_TIME + 900_000, byteQuota: 268_435_456, bandwidthBps: 2_097_152, nowMs: BASE_TIME + 10_000,
};

const sealCase1 = buildSealedReservation({ ...base, name: 'defaultSealedReservation', sessionId: Buffer.alloc(16, 0x10), rClient: Buffer.alloc(32, 0xa1), tokenNonce: Buffer.alloc(12, 0x01) });
const sealCase2 = buildSealedReservation({
  ...base, name: 'customQuotaDifferentClient', client: clientTwo, sessionId: Buffer.alloc(16, 0x20), rClient: Buffer.alloc(32, 0xa2), tokenNonce: Buffer.alloc(12, 0x02),
  issuedAtMs: BASE_TIME + 60_000, expiresAtMs: BASE_TIME + 1_860_000, byteQuota: 67_108_864, bandwidthBps: 524_288, nowMs: BASE_TIME + 120_000,
});
const sealCase3 = buildSealedReservation({
  ...base, name: 'withinClockSkewAllowance', sessionId: Buffer.alloc(16, 0x30), rClient: Buffer.alloc(32, 0xa3), relayKey: Buffer.alloc(32, 0x78), tokenNonce: Buffer.alloc(12, 0x03),
  issuedAtMs: BASE_TIME + CLOCK_SKEW_MS, expiresAtMs: BASE_TIME + CLOCK_SKEW_MS + 900_000, nowMs: BASE_TIME,
});
const badSessionLen = buildSealedReservation({ ...base, name: 'invalidSessionIdLength', sessionId: Buffer.alloc(15, 0x10), rClient: Buffer.alloc(32, 0xb1), tokenNonce: Buffer.alloc(12, 0x11) });
const futureIssued = buildSealedReservation({
  ...base, name: 'issuedTooFarInFuture', sessionId: Buffer.alloc(16, 0x15), rClient: Buffer.alloc(32, 0xb2), tokenNonce: Buffer.alloc(12, 0x12),
  issuedAtMs: BASE_TIME + CLOCK_SKEW_MS + 1, expiresAtMs: BASE_TIME + CLOCK_SKEW_MS + 900_001, nowMs: BASE_TIME,
});
const bodyV1 = buildSealedReservation({ ...base, name: 'bodyVersion1', bodyVersion: 1, sessionId: Buffer.alloc(16, 0x16), rClient: Buffer.alloc(32, 0xb3), tokenNonce: Buffer.alloc(12, 0x13) });
const legacyContext = buildSealedReservation({ ...base, name: 'legacyContext', signContext: 'pal3-relay-sealed-v1', sessionId: Buffer.alloc(16, 0x17), rClient: Buffer.alloc(32, 0xb4), tokenNonce: Buffer.alloc(12, 0x14) });
const otherSigner = buildSealedReservation({ ...base, name: 'signedByAnotherKey', signer: wrongRelay, sessionId: Buffer.alloc(16, 0x18), rClient: Buffer.alloc(32, 0xb5), tokenNonce: Buffer.alloc(12, 0x15) });

const relaySealRejected = [
  { ...badSessionLen, checkSide: 'pal', expectedError: 'E_PAL3_RELAY_INVALID', description: 'sessionId shorter than 16 bytes must be rejected with E_PAL3_RELAY_INVALID.' },
  { ...bodyV1, checkSide: 'pal', expectedError: 'E_PAL3_RELAY_INVALID', description: 'body.v is 1 (Draft 0.6.x body): body.v must be 2.' },
  { ...sealCase1, name: 'relayPinMismatch', checkSide: 'pal', expectedRelayPinHex: wrongRelay.identityDigestHex, expectedError: 'E_PAL3_RELAY_ISSUER_MISMATCH', description: 'Identity digest of relayPk does not match the pinned relay.' },
  { ...sealCase1, name: 'blindClientIdWrongNonce', checkSide: 'pal', rClientHex: flipLastByte(sealCase1.rClientHex), expectedError: 'E_PAL3_RELAY_BLIND_MISMATCH', description: 'Wrong rClient blinding nonce fails constant-time blindClientId verification.' },
  { ...sealCase1, name: 'clientIdentityMismatch', checkSide: 'pal', expectedClientPinHex: clientTwo.identityDigestHex, expectedError: 'E_PAL3_RELAY_BLIND_MISMATCH', description: 'clientIdentityDigest does not match the expected pal identity digest.' },
  { ...futureIssued, checkSide: 'pal', expectedError: 'E_PAL3_RELAY_INVALID', description: 'issuedAtMs more than 300,000 ms in the future must be rejected.' },
  { ...sealCase1, name: 'expiredReservation', checkSide: 'pal', nowMs: sealCase1.expiresAtMs, expectedError: 'E_PAL3_RELAY_EXPIRED', description: 'Reservation at or past expiresAtMs must be rejected.' },
  { ...sealCase1, name: 'tamperedMldsa87Signature', checkSide: 'pal', sigMldsa87Hex: flipLastByte(sealCase1.sigMldsa87Hex), expectedError: 'E_PAL3_RELAY_AUTH_FAILED', description: 'A bit flip in the ML-DSA-87 signature must fail.' },
  { ...legacyContext, checkSide: 'pal', expectedError: 'E_PAL3_RELAY_AUTH_FAILED', description: 'Signature made with the context pal3-relay-sealed-v1 of Draft 0.6.x instead of pal3-relay-sealed-v2.' },
  { ...otherSigner, checkSide: 'pal', expectedError: 'E_PAL3_RELAY_AUTH_FAILED', description: 'relayPk names the pinned relay but another key signed the body.' },
  { ...sealCase1, name: 'relayTokenTampered', checkSide: 'relay', relayTokenHex: flipLastByte(sealCase1.relayTokenHex), expectedError: 'E_PAL3_RELAY_INVALID', description: 'Tampered relayToken AEAD tag must be rejected on relay presentation.' },
  { ...sealCase1, name: 'relayTokenWrongSessionBinding', checkSide: 'relay', presentedSessionIdHex: Buffer.alloc(16, 0x99).toString('hex'), expectedError: 'E_PAL3_RELAY_INVALID', description: 'Presenting relayToken under a different sessionId fails AAD binding.' },
  { ...sealCase1, name: 'relayTokenExpired', checkSide: 'relay', nowMs: sealCase1.expiresAtMs, expectedError: 'E_PAL3_RELAY_EXPIRED', description: 'Presenting a valid relayToken at or after expiresAtMs fails with E_PAL3_RELAY_EXPIRED.' },
];

// Multi-hop carried sessions (relay-multihop.v1)
const sessionId1 = Buffer.alloc(16, 0x10);
const sessionId2 = Buffer.alloc(16, 0x20);
const opaqueSmall = Buffer.from('pal3-c2-opaque-record-payload-01', 'utf8');
const opaqueMax = Buffer.from(Array.from({ length: MULTIHOP_MAX_PAYLOAD }, (_, i) => (i * 19 + 7) & 0xff));

const inboundSmall = encodeMultihopFrame({ sessionId: sessionId1, seq: 7, payload: opaqueSmall });
const outboundSmall = encodeMultihopFrame({ sessionId: sessionId2, seq: 0, payload: opaqueSmall });
const inboundMax = encodeMultihopFrame({ sessionId: sessionId1, seq: 8, payload: opaqueMax });
const outboundMax = encodeMultihopFrame({ sessionId: sessionId2, seq: 1, payload: opaqueMax });

const relayMultihop = {
  capability: 'relay-multihop.v1',
  sessionId1Hex: sessionId1.toString('hex'),
  sessionId2Hex: sessionId2.toString('hex'),
  bridgeFrames: [
    {
      name: 'basicBridgeRewrite',
      optedIn: true,
      privacyMode: 'normal',
      inboundSeq: 7,
      outboundSeq: 0,
      opaqueRecordHex: opaqueSmall.toString('hex'),
      inboundFrameHex: inboundSmall.toString('hex'),
      outboundFrameHex: outboundSmall.toString('hex'),
    },
    {
      name: 'maxPaddedFrame1200',
      optedIn: true,
      privacyMode: 'maximum',
      inboundSeq: 8,
      outboundSeq: 1,
      opaqueRecordHex: opaqueMax.toString('hex'),
      inboundFrameHex: inboundMax.toString('hex'),
      outboundFrameHex: outboundMax.toString('hex'),
    },
  ],
  replayWindowSequence: {
    windowSize: REPLAY_WINDOW,
    steps: [
      { seq: 0, expected: 'accepted' },
      { seq: 10, expected: 'accepted' },
      { seq: 5, expected: 'accepted' },
      { seq: 64, expected: 'accepted' },
      { seq: 1, expected: 'accepted' },
      { seq: 63, expected: 'accepted' },
    ],
  },
};

const wrongTypeFrame = encodeMultihopFrame({ frameType: 0x51, sessionId: sessionId1, seq: 0, payload: opaqueSmall });
const zeroLenFrame = encodeMultihopFrame({ sessionId: sessionId1, seq: 0, payload: Buffer.alloc(0) });
const tooLargePayload = Buffer.alloc(MULTIHOP_MAX_PAYLOAD + 1, 0xaa);
const tooLargeFrame = encodeMultihopFrame({ sessionId: sessionId1, seq: 0, payload: tooLargePayload });
const truncatedFrame = inboundSmall.subarray(0, inboundSmall.length - 1);

const relayMultihopRejected = [
  {
    name: 'notEnabledByOptIn',
    kind: 'policy',
    optedIn: false,
    frameHex: inboundSmall.toString('hex'),
    expectedError: 'E_PAL3_RELAY_NOT_ENABLED',
    description: 'Multi-hop carried sessions require explicit opt-in and are never enabled by default.',
  },
  {
    name: 'wrongFrameType',
    kind: 'frame',
    optedIn: true,
    frameHex: wrongTypeFrame.toString('hex'),
    expectedError: 'E_PAL3_RELAY_INVALID',
    description: 'frame_type != 0x52 must be dropped.',
  },
  {
    name: 'zeroPayloadLength',
    kind: 'frame',
    optedIn: true,
    frameHex: zeroLenFrame.toString('hex'),
    expectedError: 'E_PAL3_RELAY_INVALID',
    description: 'payload_len == 0 must be dropped.',
  },
  {
    name: 'payloadExceeds1200Bytes',
    kind: 'frame',
    optedIn: true,
    frameHex: tooLargeFrame.toString('hex'),
    expectedError: 'E_PAL3_RELAY_INVALID',
    description: 'payload_len > 1200 must be dropped.',
  },
  {
    name: 'mismatchedByteLength',
    kind: 'frame',
    optedIn: true,
    frameHex: truncatedFrame.toString('hex'),
    expectedError: 'E_PAL3_RELAY_INVALID',
    description: 'Frame whose byte length does not equal 27 + payload_len must be dropped.',
  },
  {
    name: 'duplicateSequence',
    kind: 'replay',
    optedIn: true,
    priorAcceptedSeqs: [0, 1, 2],
    seq: 1,
    expectedError: 'E_PAL3_RELAY_REPLAY',
    description: 'Duplicate sequence number on the same leg must be dropped with E_PAL3_RELAY_REPLAY.',
  },
  {
    name: 'belowReplayWindow',
    kind: 'replay',
    optedIn: true,
    priorAcceptedSeqs: [10, 64],
    seq: 0,
    expectedError: 'E_PAL3_RELAY_REPLAY',
    description: 'Sequence number below the 64-entry sliding replay window (highest 64 -> floor 1) must be dropped with E_PAL3_RELAY_REPLAY.',
  },
];

const idEntry = (i) => ({ seedHex: i.seedHex, dsaPkHex: i.dsaPkHex, identityDigestHex: i.identityDigestHex });
const doc = {
  specVersion: '0.7.0',
  description: 'Sealed relay reservations (relay-seal.v1, ML-DSA-87 body signature, AES-256-GCM relay_token) and multi-hop carried sessions (relay-multihop.v1) of section 14.10.',
  generatedBy: 'bin/generate-v0.6-sealed-relay-vectors.mjs',
  capabilities: {
    sealedReservation: 'relay-seal.v1',
    multihopCarried: 'relay-multihop.v1',
  },
  limits: {
    sessionIdBytes: 16,
    blindClientIdBytes: 48,
    rClientBytes: 32,
    relayTokenBytes: 60,
    clockSkewMs: CLOCK_SKEW_MS,
    multihopFrameType: MULTIHOP_FRAME_TYPE,
    multihopMinPayloadBytes: MULTIHOP_MIN_PAYLOAD,
    multihopMaxPayloadBytes: MULTIHOP_MAX_PAYLOAD,
    multihopMaxFrameBytes: MULTIHOP_MAX_FRAME,
    replayWindowSize: REPLAY_WINDOW,
  },
  identities: { relay: idEntry(relay), wrongRelay: idEntry(wrongRelay), client: idEntry(client), clientTwo: idEntry(clientTwo) },
  relaySeal: [sealCase1, sealCase2, sealCase3],
  relaySealRejected,
  relayMultihop,
  relayMultihopRejected,
};

writeFileSync(out, `${JSON.stringify(doc, null, 2)}\n`);
console.log(`wrote ${out}: ${doc.relaySeal.length} sealed, ${relaySealRejected.length} sealed rejections, ${relayMultihopRejected.length} multi-hop rejections`);

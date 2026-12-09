// Generates test-vectors/v3/pal3-v0.5-vectors.json (TLV, comprehension bits, suite 0x0004 key schedule from a real ML-KEM-1024
// exchange, record AEAD, identity digest, phrase keys: spec 4.4, 5.2, 6.1, A.1), pal3-v0.7-beacon-vectors.json (4, R1 and R3) and
// pal3-v0.7-reset-vectors.json (3.2 stateless reset) with @hn2/protocol/crypto.
// Run: node bin/generate-v0.7-handshake-misc-vectors.mjs --pal-core <path to the hn2/pal-core checkout> [--out-dir <dir>]
// Every seed is fixed and the encapsulation is deterministic (bin/cnsa2-reference.mjs), so two runs are byte-identical.
import { resolve } from 'node:path';
import { loadCnsa2, palCoreArg } from './cnsa2-reference.mjs';
import { ascii, hex, paddedHello, tlv, u16, u64, vectorDir, writeVector } from './handshake-common.mjs';

const { palCore, opt } = palCoreArg('node bin/generate-v0.7-handshake-misc-vectors.mjs --pal-core <path> [--out-dir <dir>]');
const outDir = opt('--out-dir') || vectorDir;
const x = await loadCnsa2(palCore);
const c = x.crypto;
const SPEC = '0.7.0';

// --- pal3-v0.5-vectors.json ---------------------------------------------------------------------------------------------
const tlvEntries = [
  { tag: 1, value: '0003' },
  { tag: 2, value: '0004' },
  { tag: 8, value: hex(ascii('core.v1,stream.v1')) },
];
const tlvWire = tlv(tlvEntries.map((e) => [e.tag, Buffer.from(e.value, 'hex')]));

const comprehensionBits = [1, 0x7fff, 0x8000, 0xbfff, 0xc000, 0xffff].map((tag) => ({
  tag, expectedClass: tag <= 0x7fff ? 'core' : tag <= 0xbfff ? 'critical-extension' : 'optional-extension',
}));

// 5.2: the initiator's ML-KEM-1024 key pair, the responder's encapsulation, HELLO and ACCEPT as TLV payloads.
const initiator = x.kemKeyPair('v05-initiator');
const exchange = x.encapsulate(initiator.publicKey, 'v05-handshake', initiator.secretKey);
const capabilities = ascii('c2-key-update,core.v1,stream.v1');
// Draft 0.7.8: no capabilities_I in HELLO (they travel in FINISH), padded to exactly 2,048 bytes with tag 0x000F.
const hello = paddedHello([
  [0x0001, Buffer.from('0003', 'hex')],
  [0x0002, Buffer.from('0004', 'hex')],
  [0x0003, x.seed('v05-nonce-i')],
  [0x0004, Buffer.alloc(0)],
  [0x0007, initiator.publicKey],
]);
const acceptEntries = [
  [0x0001, Buffer.from('0003', 'hex')],
  [0x0002, Buffer.from('0004', 'hex')],
  [0x0003, x.seed('v05-nonce-r')],
  [0x0006, exchange.ciphertext],
];
const acceptClear = tlv(acceptEntries);
const thHs = c.hash(hello, acceptClear);
const prkHs = c.hkdfExtract(thHs, exchange.sharedSecret);
const kId = c.hkdfExpand(prkHs, 'pal3-hs-id-v2', 32);
const identityPlaintext = tlv([[0x0002, capabilities], [0x0003, u64(0)]]);
const encryptedIdentity = c.aeadEncrypt(kId, Buffer.alloc(12), identityPlaintext, thHs);
const accept = tlv([...acceptEntries, [0x000b, encryptedIdentity]]);
const th = c.hash(hello, accept);
const prk0 = c.hkdfExtract(th, prkHs);
const info = (label, epoch, channel, dir) => Buffer.concat([ascii(label), u16(epoch), Buffer.from([channel]), ascii(dir)]);
const channelKeys = [];
for (let channelId = 0; channelId < 4; channelId++) {
  for (const direction of ['i2r', 'r2i']) {
    channelKeys.push({
      channelId, direction,
      keyHex: hex(c.hkdfExpand(prk0, info('pal3-k-v1', 0, channelId, direction), 32)),
      saltHex: hex(c.hkdfExpand(prk0, info('pal3-s-v1', 0, channelId, direction), 4)),
    });
  }
}
const first = channelKeys[0];
const keySchedule = {
  input: {
    mlkemSeedHex: hex(initiator.secretKey),
    mlkemEkHex: hex(initiator.publicKey),
    mlkemCtHex: hex(exchange.ciphertext),
    mlkemSharedSecretHex: hex(exchange.sharedSecret),
    helloHex: hex(hello),
    acceptClearHex: hex(acceptClear),
    identityPlaintextHex: hex(identityPlaintext),
    epoch: 0,
    channelId: 0,
    direction: 'i2r',
  },
  expected: {
    thHsHex: hex(thHs),
    prkHsHex: hex(prkHs),
    kIdHex: hex(kId),
    encryptedIdentityHex: hex(encryptedIdentity),
    acceptHex: hex(accept),
    thHex: hex(th),
    prk0Hex: hex(prk0),
    keyHex: first.keyHex,
    saltHex: first.saltHex,
    exporterSecretHex: hex(c.hkdfExpand(prk0, Buffer.concat([ascii('pal3-exp-v1'), u16(0)]), 32)),
    channelKeys,
  },
};

// 6.1: a CTRL record on channel 0 i2r under the key and salt derived above.
const record = { type: 0x10, flags: 0, keyEpoch: 0, streamId: 1, channelSeq: 0, plaintextHex: hex(ascii('{"op":"ready"}')) };
const recordHeader = Buffer.alloc(20);
recordHeader.writeUInt8(record.type, 0);
recordHeader.writeUInt8(record.flags, 1);
recordHeader.writeUInt16BE(record.keyEpoch, 2);
recordHeader.writeUInt32BE(record.streamId, 4);
recordHeader.writeBigUInt64BE(BigInt(record.channelSeq), 8);
recordHeader.writeUInt32BE(record.plaintextHex.length / 2, 16);
const recordNonce = Buffer.concat([Buffer.from(first.saltHex, 'hex'), u64(record.channelSeq)]);
const recordWire = Buffer.concat([recordHeader, c.aeadEncrypt(Buffer.from(first.keyHex, 'hex'), recordNonce, Buffer.from(record.plaintextHex, 'hex'), recordHeader)]);

// 4.4: the identity digest, and the keys of the phrase seed table.
const idA = x.identity('A');
const phraseKeys = ['1', '2'].map((label) => {
  const seed = x.seed(`phrase-${label}`);
  const id = c.identityFromSeed(seed);
  return {
    description: `Phrase seed ${label}: HKDF-SHA-384(ikm = seed, salt = empty, info, L) for each row of the 4.4 table`,
    seedHex: hex(seed),
    mldsa87SeedHex: hex(c.hkdf(seed, null, 'pal3-cnsa2-mldsa87-v1', 32)),
    mldsa87PkHex: hex(id.signing.publicKey),
    mlkem1024SeedHex: hex(c.hkdf(seed, null, 'pal3-cnsa2-mlkem1024-v1', 64)),
    mlkem1024EkHex: hex(id.kem.publicKey),
    beaconKeyHex: hex(c.hkdf(seed, null, 'pal3-cnsa2-beacon-v1', 32)),
    identityDigestHex: hex(id.identityDigest),
  };
});
for (const p of phraseKeys) {
  const derived = c.identityFromSeed(Buffer.from(p.seedHex, 'hex'));
  if (hex(derived.beaconKey) !== p.beaconKeyHex || hex(derived.signing.secretKey) !== p.mldsa87SeedHex || hex(derived.kem.secretKey) !== p.mlkem1024SeedHex) throw new Error('identityFromSeed disagrees with the 4.4 table');
}

writeVector(resolve(outDir, 'pal3-v0.5-vectors.json'), {
  specVersion: SPEC,
  suite: '0x0004 (PAL3-CNSA2: ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384)',
  tlv: { entries: tlvEntries, expectedWireHex: hex(tlvWire) },
  comprehensionBits,
  keySchedule,
  recordAead: {
    input: { ...record, keyHex: first.keyHex, saltHex: first.saltHex },
    expected: { headerHex: hex(recordHeader), nonceHex: hex(recordNonce), wireHex: hex(recordWire) },
  },
  identityDigest: { mldsa87PkHex: hex(idA.signing.publicKey), expectedDigestHex: hex(idA.identityDigest) },
  phraseKeys,
});

// --- pal3-v0.7-beacon-vectors.json --------------------------------------------------------------------------------------
const exporterSecret0 = Buffer.alloc(32, 0x33);
const pairKey = c.hkdfExpand(exporterSecret0, 'pal3-pair-beacon-v1', 32);
const unixTimeMs = 1760000000000;
const bucket = u64(Math.floor(unixTimeMs / 1000 / 900));
const mailboxKey = c.hkdfExpand(pairKey, 'pal3-wan-mailbox-v3', 32);
const lanKey = c.hkdfExpand(pairKey, 'pal3-lan-v3', 32);
const digests = [Buffer.alloc(48, 0x11), Buffer.alloc(48, 0x22)];
writeVector(resolve(outDir, 'pal3-v0.7-beacon-vectors.json'), {
  specVersion: SPEC,
  section: '4 R1 R3 pair beacon keys',
  pairBeacon: [{
    description: 'pair_beacon_key = HKDF-Expand(exporter_secret_0, "pal3-pair-beacon-v1", 32); tag = HMAC-SHA-384(HKDF-Expand(pair_beacon_key, "pal3-lan-v3", 32), announcer_identity_digest || u64be(floor(unix_sec / 900)))[0..16]; location = HMAC-SHA-384(HKDF-Expand(pair_beacon_key, "pal3-wan-mailbox-v3", 32), recipient_identity_digest || u64be(epoch))',
    exporterSecret0Hex: hex(exporterSecret0),
    pairBeaconKeyHex: hex(pairKey),
    unixTimeMs,
    mailbox: digests.map((d) => ({ recipientIdentityDigestHex: hex(d), locationHex: hex(c.hmac(mailboxKey, d, bucket)) })),
    lanTag: digests.map((d) => ({ announcerIdentityDigestHex: hex(d), tagHex: hex(c.hmac(lanKey, d, bucket).subarray(0, 16)) })),
  }],
});

// --- pal3-v0.7-reset-vectors.json ---------------------------------------------------------------------------------------
const resetCases = [[0x44, '0102030405060708'], [0x45, 'a1a2a3a4a5a6a7a8']].map(([keyByte, cid]) => {
  const resetKey = Buffer.alloc(32, keyByte);
  return {
    description: 'reset_token = HMAC-SHA-384(reset_key, "pal3-stateless-reset-v1" || cid)[0..16]',
    resetKeyHex: hex(resetKey),
    connectionIdHex: cid,
    tokenHex: hex(c.hmac(resetKey, 'pal3-stateless-reset-v1', Buffer.from(cid, 'hex')).subarray(0, 16)),
  };
});
writeVector(resolve(outDir, 'pal3-v0.7-reset-vectors.json'), {
  specVersion: SPEC,
  section: '3.2 stateless reset',
  statelessResetToken: resetCases,
});

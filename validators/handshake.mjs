// Draft 0.7.0 validators for the handshake group: TLV, key schedule, record AEAD and identity (4.4, 5.2, 6.1, A.1), rekey (5.3),
// C2 packet protection (3.2, A.4), SEALED_HELLO (5.1), registry (A.6), SAS (5.2, 10), pair beacon (4) and stateless reset (3.2).
// Independent of pal-core: node:crypto through cnsa2.mjs only. Every validator takes the parsed vector file as an optional argument.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as c2 from '../cnsa2.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const vectorFile = (name) => JSON.parse(readFileSync(join(root, 'test-vectors', 'v3', name), 'utf8'));
const unhex = (h) => Buffer.from(h, 'hex');
const hexOf = (b) => Buffer.from(b).toString('hex');
const ascii = (s) => Buffer.from(s, 'ascii');
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const requireSpec = (v, fail) => { if (v.specVersion !== '0.7.0') fail(`specVersion must be 0.7.0, got ${v.specVersion}`); };
const checker = (name) => {
  const fail = (m) => { throw new Error(`${name}: ${m}`); };
  const eq = (a, b, what) => { if (hexOf(a) !== (typeof b === 'string' ? b : hexOf(b))) fail(`${what} mismatch`); };
  return { fail, eq };
};

// A.1: u16be tag, u32be length, value; tags strictly ascending. Returns null on any violation.
export function parseTlv(buffer) {
  const fields = new Map();
  let previous = -1;
  for (let offset = 0; offset < buffer.length;) {
    if (offset + 6 > buffer.length) return null;
    const tag = buffer.readUInt16BE(offset);
    const length = buffer.readUInt32BE(offset + 2);
    if (tag <= previous || offset + 6 + length > buffer.length) return null;
    previous = tag;
    fields.set(tag, buffer.subarray(offset + 6, offset + 6 + length));
    offset += 6 + length;
  }
  return fields;
}
export function encodeTlv(entries) {
  return Buffer.concat(entries.flatMap(([tag, value]) => {
    const header = Buffer.alloc(6);
    header.writeUInt16BE(tag, 0);
    header.writeUInt32BE(value.length, 2);
    return [header, value];
  }));
}
const info = (label, epoch, channel, dir) => Buffer.concat([ascii(label), u16(epoch), ...(channel === undefined ? [] : [Buffer.from([channel])]), ascii(dir)]);
const recordHeader = ({ type, flags = 0, epoch, streamId, seq, length }) => {
  const h = Buffer.alloc(20);
  h.writeUInt8(type, 0);
  h.writeUInt8(flags, 1);
  h.writeUInt16BE(epoch, 2);
  h.writeUInt32BE(streamId, 4);
  h.writeBigUInt64BE(BigInt(seq), 8);
  h.writeUInt32BE(length, 16);
  return h;
};
const recordWire = (header, key, salt, seq, plaintext) => Buffer.concat([header, c2.aesGcmSeal(key, Buffer.concat([salt, u64(seq)]), plaintext, header)]);
const channelKeys = (prk, epoch) => {
  const out = [];
  for (let channelId = 0; channelId < 4; channelId++) {
    for (const direction of ['i2r', 'r2i']) {
      out.push({ channelId, direction, key: c2.hkdfExpand384(prk, info('pal3-k-v1', epoch, channelId, direction), 32), salt: c2.hkdfExpand384(prk, info('pal3-s-v1', epoch, channelId, direction), 4) });
    }
  }
  return out;
};
function checkChannelKeys(prk, epoch, listed, eq, fail, label) {
  const derived = channelKeys(prk, epoch);
  if (listed.length !== derived.length) fail(`${label}: channel key count`);
  derived.forEach((d, i) => {
    if (listed[i].channelId !== d.channelId || (listed[i].dir ?? listed[i].direction) !== d.direction) fail(`${label}: channel key ${i} identity`);
    eq(d.key, listed[i].keyHex, `${label}: channel ${d.channelId} ${d.direction} key`);
    eq(d.salt, listed[i].saltHex, `${label}: channel ${d.channelId} ${d.direction} salt`);
  });
}
function checkKem(m, eq, fail, label) {
  const seed = unhex(m.seedHex ?? m.mlkemSeedHex);
  const ek = c2.kemPublicKey(seed);
  eq(ek, m.encapsulationKeyHex ?? m.mlkemEncapsulationKeyHex ?? m.mlkemEkHex, `${label}: encapsulation key from seed`);
  const ct = unhex(m.ciphertextHex ?? m.mlkemCiphertextHex ?? m.mlkemCtHex);
  if (ct.length !== c2.SIZES.kemCiphertext) fail(`${label}: ciphertext size`);
  const ss = c2.kemDecapsulate(seed, ct);
  eq(ss, m.sharedSecretHex ?? m.mlkemSharedSecretHex, `${label}: shared secret`);
  return { seed, ek, ct, ss };
}

// --- pal3-v0.5-vectors.json -----------------------------------------------------------------------------------------------
export function runValidation(v = vectorFile('pal3-v0.5-vectors.json')) {
  const { fail, eq } = checker('v0.5 vector');
  requireSpec(v, fail);

  eq(encodeTlv(v.tlv.entries.map((e) => [e.tag, unhex(e.value)])), v.tlv.expectedWireHex, 'TLV wire');
  const parsed = parseTlv(unhex(v.tlv.expectedWireHex));
  if (!parsed || parsed.size !== v.tlv.entries.length) fail('TLV does not parse back');
  for (const e of v.tlv.entries) eq(parsed.get(e.tag) ?? Buffer.alloc(0), e.value, `TLV tag ${e.tag}`);
  if (parseTlv(encodeTlv([[2, Buffer.alloc(0)], [1, Buffer.alloc(0)]]))) fail('descending TLV tags are accepted');

  for (const b of v.comprehensionBits) {
    const klass = b.tag <= 0x7fff ? 'core' : b.tag <= 0xbfff ? 'critical-extension' : 'optional-extension';
    if (b.expectedClass !== klass) fail(`comprehension class of tag ${b.tag}`);
  }

  const { input: i, expected: e } = v.keySchedule;
  const kem = checkKem({ seedHex: i.mlkemSeedHex, encapsulationKeyHex: i.mlkemEkHex, ciphertextHex: i.mlkemCtHex, sharedSecretHex: i.mlkemSharedSecretHex }, eq, fail, 'key schedule');
  const hello = unhex(i.helloHex);
  const acceptClear = unhex(i.acceptClearHex);
  const helloFields = parseTlv(hello);
  const clearFields = parseTlv(acceptClear);
  if (!helloFields || !clearFields) fail('HELLO or ACCEPT does not parse');
  eq(helloFields.get(0x0007), kem.ek, 'HELLO tag 0x0007 ek');
  if (!helloTlvOk(hello)) fail('HELLO is not a 2,048-byte HELLO of Draft 0.7.8 (no capabilities_I, zero padding last)');
  eq(clearFields.get(0x0006), kem.ct, 'ACCEPT tag 0x0006 ct');
  const thHs = c2.sha384(hello, acceptClear);
  eq(thHs, e.thHsHex, 'th_hs');
  const prkHs = c2.hkdfExtract384(thHs, kem.ss);
  eq(prkHs, e.prkHsHex, 'prk_hs');
  const kId = c2.hkdfExpand384(prkHs, 'pal3-hs-id-v2', 32);
  eq(kId, e.kIdHex, 'k_id');
  const encryptedIdentity = c2.aesGcmSeal(kId, Buffer.alloc(12), unhex(i.identityPlaintextHex), thHs);
  eq(encryptedIdentity, e.encryptedIdentityHex, 'encrypted_identity');
  const opened = c2.aesGcmOpen(kId, Buffer.alloc(12), encryptedIdentity, thHs);
  if (!opened || hexOf(opened) !== i.identityPlaintextHex || !parseTlv(opened)) fail('encrypted_identity does not open to a TLV');
  const acceptFields = parseTlv(unhex(e.acceptHex));
  if (!acceptFields) fail('ACCEPT does not parse');
  eq(acceptFields.get(0x000b), encryptedIdentity, 'ACCEPT tag 0x000b');
  const accept = encodeTlv([...clearFields.entries(), [0x000b, encryptedIdentity]].sort((a, b) => a[0] - b[0]));
  eq(accept, e.acceptHex, 'ACCEPT');
  const th = c2.sha384(hello, accept);
  eq(th, e.thHex, 'th');
  const prk0 = c2.hkdfExtract384(th, prkHs);
  eq(prk0, e.prk0Hex, 'prk_0');
  eq(c2.hkdfExpand384(prk0, Buffer.concat([ascii('pal3-exp-v1'), u16(i.epoch)]), 32), e.exporterSecretHex, 'exporter_secret_0');
  checkChannelKeys(prk0, i.epoch, e.channelKeys, eq, fail, 'key schedule');
  const chosen = e.channelKeys.find((k) => k.channelId === i.channelId && k.direction === i.direction);
  eq(unhex(chosen.keyHex), e.keyHex, 'listed key');
  eq(unhex(chosen.saltHex), e.saltHex, 'listed salt');

  const r = v.recordAead;
  const plaintext = unhex(r.input.plaintextHex);
  const header = recordHeader({ type: r.input.type, flags: r.input.flags, epoch: r.input.keyEpoch, streamId: r.input.streamId, seq: r.input.channelSeq, length: plaintext.length });
  eq(header, r.expected.headerHex, 'record header');
  eq(Buffer.concat([unhex(r.input.saltHex), u64(r.input.channelSeq)]), r.expected.nonceHex, 'record nonce');
  eq(recordWire(header, unhex(r.input.keyHex), unhex(r.input.saltHex), r.input.channelSeq, plaintext), r.expected.wireHex, 'record wire');

  if (v.identityDigest.mldsa87PkHex.length !== 2 * c2.SIZES.dsaPublicKey) fail('identity digest key size');
  eq(c2.identityDigest(unhex(v.identityDigest.mldsa87PkHex)), v.identityDigest.expectedDigestHex, 'identity digest');
  for (const [n, p] of v.phraseKeys.entries()) {
    const id = c2.identityFromSeed(unhex(p.seedHex));
    eq(id.dsaSeed, p.mldsa87SeedHex, `phrase ${n}: ML-DSA-87 seed`);
    eq(id.dsaPk, p.mldsa87PkHex, `phrase ${n}: ML-DSA-87 public key`);
    eq(id.kemSeed, p.mlkem1024SeedHex, `phrase ${n}: ML-KEM-1024 seed`);
    eq(id.kemPk, p.mlkem1024EkHex, `phrase ${n}: ML-KEM-1024 encapsulation key`);
    eq(id.beaconKey, p.beaconKeyHex, `phrase ${n}: beacon key`);
    eq(id.identityDigest, p.identityDigestHex, `phrase ${n}: identity digest`);
  }
  return { ok: true, version: v.specVersion };
}

// --- pal3-v0.7-rekey-vectors.json -----------------------------------------------------------------------------------------
const MAX_EPOCH = 0xffff;
const epochDecision = ({ currentEpoch, action, initEpoch }) => {
  if (action === 'send') return currentEpoch >= MAX_EPOCH ? 'E_PAL3_EPOCH_EXHAUSTED' : 'accepted';
  if (initEpoch !== currentEpoch + 1) return 'E_PAL3_INVALID_EPOCH';
  return initEpoch > MAX_EPOCH ? 'E_PAL3_EPOCH_EXHAUSTED' : 'accepted';
};

export function runRekeyValidation(v = vectorFile('pal3-v0.7-rekey-vectors.json')) {
  const { fail, eq } = checker('rekey vector');
  requireSpec(v, fail);
  let previousExporter = null;
  v.rekeyDerivation.forEach((d, n) => {
    const label = `derivation ${n}`;
    if (d.newEpoch !== d.epoch + 1 || d.newEpoch > MAX_EPOCH) fail(`${label}: epoch`);
    if (n === 1 && hexOf(previousExporter) !== d.prevExporterSecretHex) fail(`${label}: not chained from the previous case`);
    const kem = checkKem(d.mlkem, eq, fail, label);
    const kemContext = Buffer.concat([c2.sha384(kem.ek), c2.sha384(kem.ct)]);
    eq(kemContext, d.kemContextHex, `${label}: kem_context`);
    const ikm = Buffer.concat([kem.ss, kemContext]);
    if (ikm.length !== 128) fail(`${label}: ikm size`);
    eq(ikm, d.ikmHex, `${label}: ikm`);
    const prk = c2.hkdfExtract384(unhex(d.prevExporterSecretHex), ikm);
    eq(prk, d.prkNextHex, `${label}: prk`);
    const exporter = c2.hkdfExpand384(prk, Buffer.concat([ascii('pal3-exp-v1'), u16(d.newEpoch)]), 32);
    eq(exporter, d.exporterSecretNextHex, `${label}: exporter secret`);
    checkChannelKeys(prk, d.newEpoch, d.recordKeys, eq, fail, label);
    for (const k of d.c2PacketKeys) {
      eq(c2.hkdfExpand384(prk, info('pal3-c2-k-v1', d.newEpoch, undefined, k.dir), 32), k.keyHex, `${label}: C2 key ${k.dir}`);
      eq(c2.hkdfExpand384(prk, info('pal3-c2-iv-v1', d.newEpoch, undefined, k.dir), 12), k.ivHex, `${label}: C2 iv ${k.dir}`);
    }
    const s = d.sealedRecord;
    const ch0 = d.recordKeys[0];
    const plaintext = unhex(s.plaintextHex);
    const header = recordHeader({ type: s.type, epoch: d.newEpoch, streamId: s.streamId, seq: s.channelSeq, length: plaintext.length });
    eq(recordWire(header, unhex(ch0.keyHex), unhex(ch0.saltHex), s.channelSeq, plaintext), s.wireHex, `${label}: sealed record`);
    previousExporter = exporter;
  });
  if (v.rekeyDerivation.at(-1).newEpoch !== MAX_EPOCH) fail('the last derivation must reach epoch 65535');

  for (const [n, e] of v.epochLimits.entries()) {
    const expected = epochDecision(e);
    if (e.expectedError !== expected) fail(`epoch case ${n}: expected ${expected}`);
    if (e.sessionClosed !== (expected !== 'accepted')) fail(`epoch case ${n}: sessionClosed`);
  }
  for (const [n, r] of v.peerRekeyRate.entries()) {
    if (r.windowMs !== 60000 || r.maxPerWindow !== 16) fail(`rate case ${n}: limits`);
    const accepted = [];
    for (const [k, step] of r.steps.entries()) {
      const inWindow = accepted.filter((t) => step.atMs - t <= r.windowMs).length;
      const result = inWindow >= r.maxPerWindow ? 'E_PAL3_REKEY_RATE' : 'accepted';
      if (step.result !== result) fail(`rate case ${n} step ${k}: expected ${result}`);
      if (result === 'accepted') accepted.push(step.atMs);
    }
    if (r.sessionClosed !== r.steps.some((s) => s.result === 'E_PAL3_REKEY_RATE')) fail(`rate case ${n}: sessionClosed`);
  }
  return { ok: true, version: v.specVersion, positive: v.rekeyDerivation.length, negative: v.epochLimits.length + v.peerRekeyRate.length };
}

// --- pal3-v0.7-header-protection-vectors.json -----------------------------------------------------------------------------
const TAG = 16;
const c2Keys = (prk0, prkEpoch, epoch, dir) => ({
  key: c2.hkdfExpand384(epoch === 0 ? prk0 : prkEpoch, info('pal3-c2-k-v1', epoch, undefined, dir), 32),
  iv: c2.hkdfExpand384(epoch === 0 ? prk0 : prkEpoch, info('pal3-c2-iv-v1', epoch, undefined, dir), 12),
  hp: c2.hkdfExpand384(prk0, info('pal3-c2-hp-v1', 0, undefined, dir), 32),
});
const c2Nonce = (iv, pn) => {
  const n = Buffer.from(iv);
  const p = u64(pn);
  for (let i = 0; i < 8; i++) n[4 + i] ^= p[i];
  return n;
};
const c2Mask = (hp, sample) => c2.aesEcbBlock(hp, sample).subarray(0, 4);
function c2Reconstruct(largest, truncated) {
  const expected = BigInt(largest) + 1n;
  const win = 1n << 32n;
  const candidate = expected - (expected % win) + BigInt(truncated);
  if (candidate <= expected - win / 2n && candidate + win < (1n << 62n)) return candidate + win;
  if (candidate > expected + win / 2n && candidate >= win) return candidate - win;
  return candidate;
}
function c2Protect({ type, cid, pn, plaintext, keys }) {
  const aad = Buffer.concat([Buffer.from([type]), cid, Buffer.alloc(4)]);
  aad.writeUInt32BE(Number(BigInt(pn) & 0xffffffffn), aad.length - 4);
  const body = c2.aesGcmSeal(keys.key, c2Nonce(keys.iv, pn), plaintext, aad);
  const sample = body.subarray(0, 16);
  const mask = c2Mask(keys.hp, sample);
  const header = Buffer.from(aad);
  for (let i = 0; i < 4; i++) header[header.length - 4 + i] ^= mask[i];
  return { aad, sample, mask, packet: Buffer.concat([header, body]) };
}
// Plaintext, or null when the datagram is dropped silently (3.2, A.4). authenticOnly skips the minimum datagram rule.
function c2Open({ packet, keys, largest, keyUpdateNegotiated = true, cidNegotiated = true, authenticOnly = false }) {
  const type = packet[0];
  if (![0x02, 0x03, 0x04, 0x05].includes(type)) return null;
  if ((type === 0x03 || type === 0x05) && !keyUpdateNegotiated) return null;
  if (type >= 0x04 && !cidNegotiated) return null;
  const hdr = type <= 0x03 ? 9 : 13;
  if (packet.length < hdr + TAG + (authenticOnly ? 0 : 1)) return null;
  const mask = c2Mask(keys.hp, packet.subarray(hdr, hdr + 16));
  const aad = Buffer.from(packet.subarray(0, hdr));
  for (let i = 0; i < 4; i++) aad[hdr - 4 + i] ^= mask[i];
  const pn = c2Reconstruct(largest, aad.readUInt32BE(hdr - 4));
  return c2.aesGcmOpen(keys.key, c2Nonce(keys.iv, pn), packet.subarray(hdr), aad);
}

export function runHeaderProtectionValidation(v = vectorFile('pal3-v0.7-header-protection-vectors.json')) {
  const { fail, eq } = checker('header protection vector');
  requireSpec(v, fail);
  const prkOf = (p) => ({ prk0: unhex(p.prk0Hex), prkEpoch: p.prkEpochHex ? unhex(p.prkEpochHex) : null });
  v.protectedPackets.forEach((p, n) => {
    const label = `packet ${n}`;
    const { prk0, prkEpoch } = prkOf(p);
    const keys = c2Keys(prk0, prkEpoch, p.epoch, p.direction);
    eq(keys.key, p.keyHex, `${label}: key`);
    eq(keys.iv, p.ivHex, `${label}: iv`);
    eq(keys.hp, p.hpKeyHex, `${label}: hp key`);
    const plaintext = unhex(p.plaintextHex);
    if (plaintext.length === 0) fail(`${label}: a zero-length payload must not be sent`);
    const cid = unhex(p.dcidHex ?? p.connIdHex);
    const type = (p.dcidHex ? 0x04 : 0x02) + (p.epoch % 2);
    const built = c2Protect({ type, cid, pn: p.packetNumber, plaintext, keys });
    eq(built.aad, p.unprotectedHeaderHex, `${label}: unprotected header`);
    eq(built.sample, p.sampleHex, `${label}: sample`);
    eq(built.mask, p.maskHex, `${label}: mask`);
    eq(built.packet, p.packetHex, `${label}: packet`);
    const opened = c2Open({ packet: unhex(p.packetHex), keys, largest: p.largestReceivedPn, keyUpdateNegotiated: p.epoch > 0 });
    if (!opened || hexOf(opened) !== p.plaintextHex) fail(`${label}: the packet does not open`);
  });
  v.rejectedPackets.forEach((r, n) => {
    const label = `rejected packet ${n}`;
    const src = v.protectedPackets[r.sourceCase];
    if (!src) fail(`${label}: source case`);
    const { prk0, prkEpoch } = prkOf(src);
    const keys = c2Keys(prk0, prkEpoch, src.epoch, r.receiveDirection);
    if (r.expected !== 'dropped silently' || r.errorCode !== null) fail(`${label}: outcome`);
    const common = { packet: unhex(r.packetHex), keys, largest: src.largestReceivedPn, keyUpdateNegotiated: r.keyUpdateNegotiated, cidNegotiated: r.cidNegotiated };
    if (c2Open(common)) fail(`${label}: accepted`);
    if (r.authenticAead !== undefined) {
      const authentic = c2Open({ ...common, authenticOnly: true });
      if (r.authenticAead !== (authentic !== null)) fail(`${label}: authenticAead claim`);
      if (authentic && hexOf(authentic) !== r.plaintextHex) fail(`${label}: plaintext`);
    }
  });
  const limit = v.packetLimit;
  if (!limit || limit.confidentialityLimit !== 2 ** 23 || limit.rekeyFrom !== 2 ** 22) fail('packetLimit: the limit is 2^23 packets, rekey from 2^22');
  if (!limit.cases.some((c) => !c.seal) || !limit.cases.some((c) => c.startRekey)) fail('packetLimit: a closing and a rekeying case are required');
  for (const c of limit.cases) {
    const seal = c.packetsSealed < limit.confidentialityLimit;
    const startRekey = seal && c.keyUpdateNegotiated && c.packetsSealed + 1 >= limit.rekeyFrom;
    const errorCode = seal ? null : 'E_PAL3_C2_PACKET_LIMIT';
    if (c.seal !== seal || c.startRekey !== startRekey || c.errorCode !== errorCode) fail(`packetLimit ${c.name}: expected seal ${seal} startRekey ${startRekey} errorCode ${errorCode}`);
  }
  return { positive: v.protectedPackets.length, negative: v.rejectedPackets.length };
}

// --- pal3-v0.7-sealed-hello-vectors.json ----------------------------------------------------------------------------------
const HELLO_AAD = ascii('pal3-sealed-hello-v3');
const HELLO_MAC = 48;
const HELLO_TS = 8;
const HELLO_WINDOW_MS = 5 * 60 * 1000;
export const HELLO_SIZE = 2048;
const helloMac = (helloKey, mlkemCt, digest, ts, helloRecord) =>
  c2.hmac384(c2.hkdfExpand384(helloKey, 'pal3-sealed-hello-mac-v1', 32), HELLO_AAD, mlkemCt, digest, u64(ts), helloRecord);

// 5.1 (Draft 0.7.8): a HELLO TLV is exactly 2,048 bytes, carries no tag 0x0006, 0x0008 or extension tag, and ends with zero padding (0x000F).
export function helloTlvOk(tlvBytes) {
  if (tlvBytes.length !== HELLO_SIZE) return false;
  const fields = parseTlv(tlvBytes);
  if (!fields) return false;
  const tags = [...fields.keys()];
  if (tags.some((t) => t === 0x0006 || t === 0x0008 || t >= 0x8000) || tags.at(-1) !== 0x000f) return false;
  return fields.get(0x000f).every((b) => b === 0);
}

function decideSealedHello({ recordHex, openedWith, heldPrekeyIdHex, recipientDigestHex, contactKeysHex, receiverNowMs }) {
  const rec = unhex(recordHex);
  if (rec.length < 20 || rec[0] !== 0x04 || rec.readUInt32BE(16) !== rec.length - 20) return 'E_PAL3_HANDSHAKE_INVALID';
  const fields = parseTlv(rec.subarray(20));
  if (!fields) return 'E_PAL3_HANDSHAKE_INVALID';
  const ct = fields.get(0x0002);
  const body = fields.get(0x0003);
  const prekeyId = fields.get(0x0004);
  if (fields.has(0x0001) || ct?.length !== c2.SIZES.kemCiphertext || !body || body.length < c2.SIZES.gcmTag) return 'E_PAL3_HANDSHAKE_INVALID';
  if (prekeyId && (prekeyId.length !== 8 || hexOf(prekeyId) !== heldPrekeyIdHex)) return 'E_PAL3_HANDSHAKE_INVALID';
  const plaintext = c2.sealOpen(unhex(openedWith.mlkemSeedHex), Buffer.concat([ct, body]), HELLO_AAD);
  if (!plaintext) return 'E_PAL3_HANDSHAKE_AUTH_FAILED';
  if (plaintext.length < 20 + HELLO_TS + HELLO_MAC) return 'E_PAL3_HANDSHAKE_AUTH_FAILED';
  const helloRecord = plaintext.subarray(0, plaintext.length - HELLO_TS - HELLO_MAC);
  const ts = Number(plaintext.readBigUInt64BE(plaintext.length - HELLO_TS - HELLO_MAC));
  const mac = plaintext.subarray(plaintext.length - HELLO_MAC);
  const digest = unhex(recipientDigestHex);
  const verified = contactKeysHex.map((k) => helloMac(unhex(k), ct, digest, ts, helloRecord).equals(mac)).includes(true);
  if (!verified) return 'E_PAL3_HANDSHAKE_AUTH_FAILED';
  if (Math.abs(ts - receiverNowMs) > HELLO_WINDOW_MS) return 'E_PAL3_HANDSHAKE_AUTH_FAILED';
  if (helloRecord[0] !== 0x01 || helloRecord.readUInt32BE(16) !== helloRecord.length - 20) return 'E_PAL3_HANDSHAKE_INVALID';
  return helloTlvOk(helloRecord.subarray(20)) ? 'accepted' : 'E_PAL3_HANDSHAKE_INVALID';
}

export function runSealedHelloValidation(v = vectorFile('pal3-v0.7-sealed-hello-vectors.json')) {
  const { fail, eq } = checker('sealed hello vector');
  requireSpec(v, fail);
  v.sealedHello.forEach((s, n) => {
    const label = `case ${n}`;
    const kem = checkKem({ ...s.recipient, mlkemCiphertextHex: s.mlkemCiphertextHex, mlkemSharedSecretHex: s.mlkemSharedSecretHex }, eq, fail, label);
    eq(unhex(s.aadHex), HELLO_AAD, `${label}: aad`);
    const key = c2.sealKey(kem.ss, kem.ct, kem.ek);
    eq(key, s.sealKeyHex, `${label}: seal key`);
    const helloRecord = unhex(s.helloRecordHex);
    const macKey = c2.hkdfExpand384(unhex(s.helloKeyHex), 'pal3-sealed-hello-mac-v1', 32);
    eq(macKey, s.helloMacKeyHex, `${label}: hello_mac key`);
    eq(helloMac(unhex(s.helloKeyHex), kem.ct, unhex(s.recipientDigestHex), s.timestampMs, helloRecord), s.helloMacHex, `${label}: hello_mac`);
    if (!s.contactKeysHex.includes(s.helloKeyHex)) fail(`${label}: hello_key is not a contact key`);
    const plaintext = unhex(s.plaintextHex);
    eq(plaintext, Buffer.concat([helloRecord, u64(s.timestampMs), unhex(s.helloMacHex)]), `${label}: plaintext`);
    if (!helloTlvOk(helloRecord.subarray(20))) fail(`${label}: the inner HELLO is not a 2,048-byte HELLO of Draft 0.7.8`);
    const body = unhex(s.ciphertextHex);
    if (body.length !== plaintext.length + c2.SIZES.gcmTag) fail(`${label}: ciphertext length`);
    const opened = c2.aesGcmOpen(key, Buffer.alloc(12), body, HELLO_AAD);
    if (!opened || !opened.equals(plaintext)) fail(`${label}: the ciphertext does not open to the plaintext`);
    const box = Buffer.concat([kem.ct, body]);
    eq(box, s.sealedBoxHex, `${label}: sealed box`);
    const viaSeal = c2.sealOpen(kem.seed, box, HELLO_AAD);
    if (!viaSeal || !viaSeal.equals(plaintext)) fail(`${label}: sealOpen`);
    const entries = [[0x0002, kem.ct], [0x0003, body]];
    if (s.prekeyIdHex) entries.push([0x0004, unhex(s.prekeyIdHex)]);
    const payload = encodeTlv(entries);
    eq(payload, s.payloadHex, `${label}: payload`);
    eq(Buffer.concat([recordHeader({ type: 0x04, epoch: 0, streamId: 0, seq: 0, length: payload.length }), payload]), s.recordHex, `${label}: record`);
    if (decideSealedHello({ ...s, openedWith: s.recipient, heldPrekeyIdHex: s.prekeyIdHex }) !== 'accepted') fail(`${label}: not accepted`);
  });
  v.sealedHelloRejected.forEach((r, n) => {
    const got = decideSealedHello(r);
    if (got !== r.expectedError) fail(`rejected case ${n} (${r.description}): got ${got}, expected ${r.expectedError}`);
  });
  return { positive: v.sealedHello.length, negative: v.sealedHelloRejected.length };
}

// --- pal3-v0.7-registry-vectors.json --------------------------------------------------------------------------------------
const SUITE = 0x0004;
const idList = (listHex) => Array.from({ length: listHex.length / 4 }, (_, i) => parseInt(listHex.slice(i * 4, i * 4 + 4), 16));
const malformedList = (h) => h.length < 4 || h.length % 4 !== 0 || !/^[0-9a-f]+$/.test(h);
function respond({ versionListHex, suiteListHex, responderSuites }) {
  if (malformedList(versionListHex) || malformedList(suiteListHex)) return { error: 'E_PAL3_HANDSHAKE_INVALID' };
  const supportsV3 = idList(versionListHex).includes(3);
  const selected = idList(suiteListHex).find((id) => id === SUITE && (responderSuites === null || responderSuites.includes(id)));
  return !supportsV3 || selected === undefined ? { error: 'E_PAL3_DOWNGRADE' } : { selectedVersion: 3, selectedSuite: selected };
}
const canonicalTokens = (tokens) => [...new Set(tokens)].sort((a, b) => Buffer.compare(ascii(a), ascii(b)));
const CNSA2_NAMES = ['ML-KEM-1024', 'ML-DSA-87', 'AES-256-GCM', 'SHA-384'];
function registrationError(r) {
  if (!Number.isInteger(r.suiteId) || r.suiteId < 1 || r.suiteId > 0xffff) return 'E_PAL3_SUITE_INVALID';
  if ([r.kemName, r.sigName, r.aeadName, r.hashName].join() !== CNSA2_NAMES.join()) return 'E_PAL3_SUITE_REJECTED';
  return r.suiteId === SUITE ? 'E_PAL3_SUITE_INVALID' : null;
}

export function runRegistryValidation(v = vectorFile('pal3-v0.7-registry-vectors.json')) {
  const { fail } = checker('registry vector');
  requireSpec(v, fail);
  const s4 = v.registry.suite4;
  if (s4.id !== SUITE || s4.name !== 'PAL3-CNSA2' || [s4.kem, s4.signature, s4.aead, s4.hash].join() !== CNSA2_NAMES.join() || s4.headerProtection !== 'AES-256-ECB' || s4.kdf !== 'HKDF-SHA-384') fail('suite 0x0004 entry');
  if (v.wireProtocolVersion !== 3) fail('wire protocol version');
  if (JSON.stringify([v.registry.reservedIds, v.registry.withdrawnIds, v.registry.unregisteredIds]) !== '[[0],[1],[2,3]]') fail('reserved, withdrawn or unassigned ids');
  for (const s of v.selection) {
    if (JSON.stringify(s.registeredSuites) !== '[4]') fail(`selection ${s.name}: registered suites`);
    const got = respond(s);
    if (JSON.stringify(got) !== JSON.stringify(s.expected)) fail(`selection ${s.name}: expected ${JSON.stringify(got)}`);
  }
  for (const a of v.acceptCheck) {
    const accepted = idList(a.offeredSuiteListHex).includes(a.acceptSuite) && a.acceptSuite === SUITE;
    if (JSON.stringify(a.expected) !== JSON.stringify(accepted ? { accepted: true } : { error: 'E_PAL3_DOWNGRADE' })) fail(`accept check ${a.name}`);
  }
  for (const e of v.capabilityEncoding) {
    const text = canonicalTokens(e.input).join(',');
    if (e.capabilitiesAscii !== text || e.capabilitiesHex !== hexOf(ascii(text))) fail(`capability encoding ${e.name}`);
  }
  for (const [n, e] of v.capabilityIntersection.entries()) {
    if (JSON.stringify(canonicalTokens(e.local.filter((t) => e.remote.includes(t)))) !== JSON.stringify(e.expected)) fail(`capability intersection ${n}`);
  }
  for (const r of v.registrationRejected) {
    const err = registrationError(r);
    if (!err || err !== r.expectedError) fail(`registration ${r.name}: got ${err}`);
  }
  return { selection: v.selection.length, acceptCheck: v.acceptCheck.length, negative: v.registrationRejected.length };
}

// --- pal3-v0.7-sas-vectors.json -------------------------------------------------------------------------------------------
const lp = (b) => { const n = Buffer.alloc(4); n.writeUInt32BE(b.length); return Buffer.concat([n, b]); };
const digits = (okm) => (okm.readBigUInt64BE(0) % 10n ** 8n).toString().padStart(8, '0');
function quickDropSas(i) {
  const exporter = unhex(i.exporterSecretHex);
  const commitment = unhex(i.commitmentHex);
  const nonceS = unhex(i.nonceSHex);
  const nonceR = unhex(i.nonceRHex);
  if (exporter.length !== 32 || commitment.length !== 48 || nonceS.length !== 32 || nonceR.length !== 32) return { error: 'E_PAL3_SAS_INVALID' };
  if (!c2.sha384('pal3-sas-commit-v1', nonceS).equals(commitment)) return { error: 'E_PAL3_SAS_COMMITMENT_MISMATCH' };
  const infoBytes = Buffer.concat([lp(unhex(i.senderPkHex)), lp(unhex(i.receiverPkHex)), lp(unhex(i.rootHex)), lp(unhex(i.offerIdHex)), nonceS, nonceR]);
  return { sas: digits(c2.hkdf384(exporter, 'pal3-sas-v1', infoBytes, 8)) };
}

export function runSasValidation(v = vectorFile('pal3-v0.7-sas-vectors.json')) {
  const { fail } = checker('SAS vector');
  requireSpec(v, fail);
  if (v.wordlist.length !== 64 || new Set(v.wordlist).size !== 64) fail('the word list must hold 64 distinct words');
  v.quickDropSas.forEach((q, n) => {
    for (const f of ['senderPkHex', 'receiverPkHex', 'rootHex']) if (q[f].length !== 96) fail(`case ${n}: ${f} must be 48 bytes`);
    const r = quickDropSas(q);
    if (r.sas !== q.expectedSas) fail(`case ${n}: expected ${r.sas ?? r.error}`);
    if (q.mustDifferFromCase !== undefined && q.expectedSas === v.quickDropSas[q.mustDifferFromCase].expectedSas) fail(`case ${n}: equals case ${q.mustDifferFromCase}`);
  });
  if (!v.quickDropSas.some((q) => q.expectedSas.startsWith('0'))) fail('no case with a leading zero');
  v.quickDropSasRejected.forEach((q, n) => {
    const r = quickDropSas(q);
    if (r.error !== q.expectedError) fail(`rejected case ${n}: got ${r.error ?? r.sas}`);
  });
  v.handshakeSas.forEach((h, n) => {
    const exporter = unhex(h.exporterSecretHex);
    if (exporter.length !== 32) fail(`handshake case ${n}: exporter length`);
    const okm = c2.hkdf384(exporter, 'pal3-handshake-sas-v1', 'sas', 16);
    const words = [0, 1, 2, 3].map((i) => v.wordlist[okm[8 + i] & 0x3f]);
    if (h.expectedDigits !== digits(okm)) fail(`handshake case ${n}: digits`);
    if (JSON.stringify(h.expectedWords) !== JSON.stringify(words) || h.expectedPhrase !== words.join('-')) fail(`handshake case ${n}: words`);
  });
  for (const [n, h] of v.handshakeSasRejected.entries()) {
    if (unhex(h.exporterSecretHex).length === 32 || h.expectedError !== 'E_PAL3_HANDSHAKE_INVALID') fail(`handshake rejected case ${n}`);
  }
  return { positive: v.quickDropSas.length, negative: v.quickDropSasRejected.length + v.handshakeSasRejected.length, handshake: v.handshakeSas.length };
}

// --- pal3-v0.7-beacon-vectors.json ----------------------------------------------------------------------------------------
export function runBeaconValidation(v = vectorFile('pal3-v0.7-beacon-vectors.json')) {
  const { fail, eq } = checker('beacon vector');
  requireSpec(v, fail);
  let checked = 0;
  for (const b of v.pairBeacon) {
    const pairKey = c2.hkdfExpand384(unhex(b.exporterSecret0Hex), 'pal3-pair-beacon-v1', 32);
    eq(pairKey, b.pairBeaconKeyHex, 'pair_beacon_key');
    const bucket = u64(Math.floor(b.unixTimeMs / 1000 / 900));
    const mailboxKey = c2.hkdfExpand384(pairKey, 'pal3-wan-mailbox-v3', 32);
    const lanKey = c2.hkdfExpand384(pairKey, 'pal3-lan-v3', 32);
    for (const m of b.mailbox) { eq(c2.hmac384(mailboxKey, unhex(m.recipientIdentityDigestHex), bucket), m.locationHex, 'mailbox location'); checked++; }
    for (const t of b.lanTag) { eq(c2.hmac384(lanKey, unhex(t.announcerIdentityDigestHex), bucket).subarray(0, 16), t.tagHex, 'LAN tag'); checked++; }
  }
  if (!checked) fail('no case');
  return { ok: true, checked };
}

// --- pal3-v0.7-reset-vectors.json -----------------------------------------------------------------------------------------
export function runResetValidation(v = vectorFile('pal3-v0.7-reset-vectors.json')) {
  const { fail, eq } = checker('reset vector');
  requireSpec(v, fail);
  for (const [n, t] of v.statelessResetToken.entries()) {
    if (unhex(t.connectionIdHex).length !== 8) fail(`token ${n}: cid length`);
    eq(c2.hmac384(unhex(t.resetKeyHex), 'pal3-stateless-reset-v1', unhex(t.connectionIdHex)).subarray(0, 16), t.tokenHex, `token ${n}`);
  }
  if (v.statelessResetToken.length < 2) fail('fewer than two tokens');
  return { ok: true, checked: v.statelessResetToken.length };
}

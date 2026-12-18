// Conformance cases from test-vectors/v3 (hn2/pal-spec#215). Each case: { area, name, op, input, expect }.
// `expect` is { output: { field: value } } (every listed field must match) or { error: true } (the adapter must refuse).
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

export const VECTOR_FILES = [
  'pal3-v0.7-primitive-vectors.json',
  'pal3-v0.7-identifier-vectors.json',
  'pal3-v0.5-vectors.json',
  'pal3-v0.7-plaintext-record-vectors.json',
  'pal3-v0.8-c1-icelite-vectors.json',
];

const pattern = (length) => Buffer.from(Array.from({ length }, (_, i) => (i * 7 + 3) % 251)).toString('hex');
const flipByte = (h, index) => {
  const b = Buffer.from(h, 'hex');
  b[index < 0 ? b.length + index : index] ^= 1;
  return b.toString('hex');
};
const recordHeader = (wireHex) => {
  const w = Buffer.from(wireHex, 'hex');
  return { type: w.readUInt8(0), flags: w.readUInt8(1), epoch: w.readUInt16BE(2), streamId: w.readUInt32BE(4), seq: Number(w.readBigUInt64BE(8)) };
};

export function loadVectors(dir) {
  const raw = Object.fromEntries(VECTOR_FILES.map((f) => [f, readFileSync(join(dir, f))]));
  const digest = createHash('sha384');
  for (const f of VECTOR_FILES) digest.update(f).update(raw[f]);
  const [primitive, identifier, handshake, record, c1] = VECTOR_FILES.map((f) => JSON.parse(raw[f]));
  return { primitive, identifier, handshake, record, c1, vectorSetSha384: digest.digest('hex') };
}

// Handshake key schedule (§5.2), record keys and AEAD records (§6.1), server descriptor (§17.2). hn2/pal-spec#216.
// The must-reject record and HELLO cases are derived from the positive vectors by changing one byte.
function wireCases(add, { handshake: hs, record: pr, c1 }) {
  const { input: ki, expected: ke } = hs.keySchedule;
  const ksInput = { mlkemSeedHex: ki.mlkemSeedHex, helloHex: ki.helloHex, acceptClearHex: ki.acceptClearHex, identityPlaintextHex: ki.identityPlaintextHex, epoch: ki.epoch };
  add('§5.2 handshake', 'key schedule known answer', 'handshake.keySchedule', ksInput, {
    output: {
      sharedSecretHex: ki.mlkemSharedSecretHex, thHsHex: ke.thHsHex, prkHsHex: ke.prkHsHex, kIdHex: ke.kIdHex, encryptedIdentityHex: ke.encryptedIdentityHex,
      acceptHex: ke.acceptHex, thHex: ke.thHex, prk0Hex: ke.prk0Hex, exporterSecretHex: ke.exporterSecretHex,
    },
  });
  add('§5.1 handshake', 'reject a HELLO that is not 2,048 bytes', 'handshake.keySchedule', { ...ksInput, helloHex: ki.helloHex.slice(0, -2) }, { error: true });
  const ekAt = ki.helloHex.indexOf(ki.mlkemEkHex) / 2;
  add('§5.1 handshake', 'reject a HELLO whose ek is not the seed key', 'handshake.keySchedule', { ...ksInput, helloHex: flipByte(ki.helloHex, ekAt + 100) }, { error: true });

  for (const k of ke.channelKeys) {
    add('§5.2 record keys', `prk_0 channel ${k.channelId} ${k.direction}`, 'record.keys', { prkHex: ke.prk0Hex, epoch: ki.epoch, channelId: k.channelId, direction: k.direction }, { output: { keyHex: k.keyHex, saltHex: k.saltHex } });
  }
  for (const r of pr.records) {
    add('§5.2 record keys', `${r.name} keys`, 'record.keys', { prkHex: pr.prkHex, epoch: pr.epoch, channelId: r.channelId, direction: pr.direction }, { output: { keyHex: r.keyHex, saltHex: r.saltHex } });
  }

  const ra = hs.recordAead;
  const sealed = pr.records.find((r) => !r.plaintext);
  const records = [
    { name: 'control record', keyHex: ra.input.keyHex, saltHex: ra.input.saltHex, plaintextHex: ra.input.plaintextHex, wireHex: ra.expected.wireHex },
    { name: sealed.name, keyHex: sealed.keyHex, saltHex: sealed.saltHex, plaintextHex: sealed.payloadHex, wireHex: sealed.wireHex },
  ];
  for (const r of records) {
    const keys = { keyHex: r.keyHex, saltHex: r.saltHex };
    add('§6.1 records', `seal ${r.name}`, 'record.seal', { ...recordHeader(r.wireHex), plaintextHex: r.plaintextHex, ...keys }, { output: { wireHex: r.wireHex } });
    add('§6.1 records', `open ${r.name}`, 'record.open', { wireHex: r.wireHex, ...keys }, { output: { plaintextHex: r.plaintextHex } });
    add('§6.1 records', `reject ${r.name} with a changed tag`, 'record.open', { wireHex: flipByte(r.wireHex, -1), ...keys }, { error: true });
    add('§6.1 records', `reject ${r.name} with a changed header`, 'record.open', { wireHex: flipByte(r.wireHex, 5), ...keys }, { error: true });
    add('§6.1 records', `reject ${r.name} shorter than its length`, 'record.open', { wireHex: r.wireHex.slice(0, -2), ...keys }, { error: true });
  }

  for (const d of c1.descriptor) add('§17.2 server descriptor', `accept ${d.name}`, 'descriptor.validate', { descriptor: d.descriptor }, { output: { normalized: d.normalized } });
  for (const d of c1.descriptorRejected) add('§17.2 server descriptor', `reject ${d.name}`, 'descriptor.validate', { descriptor: d.descriptor }, { error: true });
}

export function buildCases(vectors) {
  const { primitive: p, identifier: id } = vectors;
  const cases = [];
  const add = (area, name, op, input, expect) => cases.push({ area, name, op, input, expect });
  for (const c of p.sha384) add('§15.4 SHA-384', `sha384 ${c.inputHex.length / 2} bytes`, 'sha384', { dataHex: c.inputHex }, { output: { digestHex: c.outputHex } });
  for (const c of p.merkle) add('§8.1 Merkle tree', `merkle root of ${c.length} bytes`, 'merkle.root', { dataHex: pattern(c.length) }, { output: { rootHex: c.rootHex } });
  const box = p.sealedBox;
  add('§15.4 ML-KEM-1024', 'kem public key from seed', 'kem.publicKey', { seedHex: box.recipientKemSeedHex }, { output: { publicKeyHex: box.recipientKemPublicKeyHex } });
  for (const c of box.positive) add('§15.4 sealed box', `open ${c.name}`, 'sealedBox.open', { recipientKemSeedHex: box.recipientKemSeedHex, sealedHex: c.sealedHex, aadHex: c.aadHex }, { output: { plaintextHex: c.plaintextHex } });
  for (const c of box.rejected) add('§15.4 sealed box', `reject ${c.name}`, 'sealedBox.open', { recipientKemSeedHex: box.recipientKemSeedHex, sealedHex: c.sealedHex, aadHex: c.aadHex }, { error: true });
  add('§4.4 identity', 'peer identity from phrase seed', 'identity.fromSeed', { seedHex: id.peer.phraseSeedHex }, { output: { mldsa87PkHex: id.peer.mldsa87PkHex, identityDigestHex: id.peer.identityDigestHex } });
  add('§4.4 identity', 'network admin identity from phrase seed', 'identity.fromSeed', { seedHex: id.network.adminPhraseSeedHex }, { output: { identityDigestHex: id.network.adminIdentityDigestHex } });
  add('§14.5 identifiers', 'peer id', 'id.peer', { mldsa87PkHex: id.peer.mldsa87PkHex }, { output: { idHex: id.peer.idHex } });
  add('§14.5 identifiers', 'file id', 'sha384', { dataHex: pattern(1000) }, { output: { digestHex: id.file.idHex } });
  add('§14.5 identifiers', 'share id = manifest root', 'merkle.root', { dataHex: pattern(id.share.merkleLength) }, { output: { rootHex: id.share.idHex } });
  add('§14.5 identifiers', 'group id', 'id.group', { creatorPeerIdHex: id.group.creatorPeerIdHex, nonceHex: id.group.nonceHex, createdAtMs: id.group.createdAtMs }, { output: { idHex: id.group.idHex } });
  add('§14.5 identifiers', 'network id', 'id.network', { adminIdentityDigestHex: id.network.adminIdentityDigestHex, nonceHex: id.network.nonceHex, createdAtMs: id.network.createdAtMs }, { output: { idHex: id.network.idHex } });
  wireCases(add, vectors);
  return cases;
}

export const OPS = [
  'sha384', 'merkle.root', 'kem.publicKey', 'sealedBox.open', 'identity.fromSeed', 'id.peer', 'id.group', 'id.network',
  'handshake.keySchedule', 'record.keys', 'record.seal', 'record.open', 'descriptor.validate',
];

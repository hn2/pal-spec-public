// Conformance cases from test-vectors/v3 (hn2/pal-spec#215). Each case: { area, name, op, input, expect }.
// `expect` is { output: { field: value } } (every listed field must match) or { error: true } (the adapter must refuse).
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

export const VECTOR_FILES = ['pal3-v0.7-primitive-vectors.json', 'pal3-v0.7-identifier-vectors.json'];

const pattern = (length) => Buffer.from(Array.from({ length }, (_, i) => (i * 7 + 3) % 251)).toString('hex');

export function loadVectors(dir) {
  const raw = Object.fromEntries(VECTOR_FILES.map((f) => [f, readFileSync(join(dir, f))]));
  const digest = createHash('sha384');
  for (const f of VECTOR_FILES) digest.update(f).update(raw[f]);
  return {
    primitive: JSON.parse(raw[VECTOR_FILES[0]]),
    identifier: JSON.parse(raw[VECTOR_FILES[1]]),
    vectorSetSha384: digest.digest('hex'),
  };
}

export function buildCases({ primitive: p, identifier: id }) {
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
  return cases;
}

export const OPS = ['sha384', 'merkle.root', 'kem.publicKey', 'sealedBox.open', 'identity.fromSeed', 'id.peer', 'id.group', 'id.network'];

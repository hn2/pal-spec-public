// Generates test-vectors/v3/pal3-v0.6-identifier-vectors.json (spec 14.5) with @hn2/protocol/crypto.
// Run: node bin/generate-v0.7-identifier-vectors.mjs --pal-core <path to the hn2/pal-core checkout> [--out <file>]
import { writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadCnsa2, palCoreArg } from './cnsa2-reference.mjs';

const { palCore, out: outArg } = palCoreArg('node bin/generate-v0.7-identifier-vectors.mjs --pal-core <path> [--out <file>]');
const out = outArg || resolve(dirname(fileURLToPath(import.meta.url)), '../test-vectors/v3/pal3-v0.6-identifier-vectors.json');
const { crypto: c, seed, identity, hex } = await loadCnsa2(palCore);

const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const tagged = (domain, ...parts) => c.hash(domain, Buffer.alloc(1), ...parts);

const peerSeed = seed('identity-identifier-peer');
const peer = identity('identifier-peer');
const adminSeed = seed('identity-identifier-admin');
const admin = identity('identifier-admin');
const content = Buffer.from(Array.from({ length: 1000 }, (_, i) => (i * 7 + 3) % 251));
const nonce = seed('identifier-nonce');
const createdAtMs = 1762560000000;

const peerId = tagged('pal3-id-peer-v1', peer.signing.publicKey);
const doc = {
  specVersion: '0.7.0',
  section: '14.5',
  generatedBy: 'bin/generate-v0.7-identifier-vectors.mjs',
  hash: 'SHA-384, 48 bytes, 96 lowercase hexadecimal characters',
  peer: {
    domain: 'pal3-id-peer-v1',
    phraseSeedHex: hex(peerSeed),
    mldsa87PkHex: hex(peer.signing.publicKey),
    identityDigestHex: hex(peer.identityDigest),
    idHex: hex(peerId),
  },
  file: {
    contentPattern: 'byte i = (i * 7 + 3) mod 251, 1000 bytes',
    idHex: hex(c.hash(content)),
  },
  share: {
    merkleLength: 786432,
    manifestRootHex: '0736ada1b4d09934a0916b6b61de25f7537af6f14ee57641678831c9889972a4620396afa6607c99dea492e54808626a',
    idHex: '0736ada1b4d09934a0916b6b61de25f7537af6f14ee57641678831c9889972a4620396afa6607c99dea492e54808626a',
  },
  group: {
    domain: 'pal3-id-group-v1',
    creatorPeerIdHex: hex(peerId),
    nonceHex: hex(nonce),
    createdAtMs,
    idHex: hex(tagged('pal3-id-group-v1', peerId, nonce, u64(createdAtMs))),
  },
  network: {
    domain: 'pal3-id-network-v2',
    adminPhraseSeedHex: hex(adminSeed),
    adminIdentityDigestHex: hex(admin.identityDigest),
    nonceHex: hex(nonce),
    createdAtMs,
    idHex: hex(tagged('pal3-id-network-v2', admin.identityDigest, nonce, u64(createdAtMs))),
  },
};
writeFileSync(out, `${JSON.stringify(doc, null, 2)}\n`);
console.log(`wrote ${out}`);

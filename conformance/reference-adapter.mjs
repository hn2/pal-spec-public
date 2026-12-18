#!/usr/bin/env node
// Reference adapter for the conformance kit (hn2/pal-spec#215), written on cnsa2.mjs (node:crypto only).
// It proves that the kit and the vectors agree; an implementation ships its own adapter (conformance/ADAPTER.md).
import { createInterface } from 'node:readline';
import { kemPublicKey, sealOpen, sha384, identityFromSeed } from '../cnsa2.mjs';
import { merkleLevels } from '../validators/identity.mjs';
import { OPS } from './cases.mjs';

const unhex = (h) => Buffer.from(String(h), 'hex');
const hex = (b) => Buffer.from(b).toString('hex');
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const tagged = (domain, ...parts) => sha384(domain, Buffer.alloc(1), ...parts);

const handlers = {
  hello: () => ({ implementation: 'pal-spec reference (cnsa2.mjs)', version: '1', ops: OPS }),
  sha384: ({ dataHex }) => ({ digestHex: hex(sha384(unhex(dataHex))) }),
  'merkle.root': ({ dataHex }) => ({ rootHex: hex(merkleLevels(unhex(dataHex)).root) }),
  'kem.publicKey': ({ seedHex }) => ({ publicKeyHex: hex(kemPublicKey(unhex(seedHex))) }),
  'sealedBox.open': ({ recipientKemSeedHex, sealedHex, aadHex }) => ({ plaintextHex: hex(sealOpen(unhex(recipientKemSeedHex), unhex(sealedHex), unhex(aadHex))) }),
  'identity.fromSeed': ({ seedHex }) => {
    const id = identityFromSeed(unhex(seedHex));
    return { mldsa87PkHex: hex(id.dsaPk), identityDigestHex: hex(id.identityDigest) };
  },
  'id.peer': ({ mldsa87PkHex }) => ({ idHex: hex(tagged('pal3-id-peer-v1', unhex(mldsa87PkHex))) }),
  'id.group': ({ creatorPeerIdHex, nonceHex, createdAtMs }) => ({ idHex: hex(tagged('pal3-id-group-v1', unhex(creatorPeerIdHex), unhex(nonceHex), u64(createdAtMs))) }),
  'id.network': ({ adminIdentityDigestHex, nonceHex, createdAtMs }) => ({ idHex: hex(tagged('pal3-id-network-v2', unhex(adminIdentityDigestHex), unhex(nonceHex), u64(createdAtMs))) }),
};

createInterface({ input: process.stdin }).on('line', (line) => {
  const { id, op, input } = JSON.parse(line);
  let answer;
  try {
    if (!handlers[op]) throw new Error(`unknown op ${op}`);
    answer = { id, output: handlers[op](input) };
  } catch (err) {
    answer = { id, error: err.message };
  }
  process.stdout.write(`${JSON.stringify(answer)}\n`);
});

#!/usr/bin/env node
// Reference adapter for the conformance kit (hn2/pal-spec#215), written on cnsa2.mjs (node:crypto only).
// It proves that the kit and the vectors agree; an implementation ships its own adapter (conformance/ADAPTER.md).
import { createInterface } from 'node:readline';
import { aesGcmOpen, aesGcmSeal, hkdfExpand384, hkdfExtract384, kemDecapsulate, kemPublicKey, sealOpen, sha384, identityFromSeed } from '../cnsa2.mjs';
import { descriptor } from '../validators/c1.mjs';
import { encodeTlv, helloTlvOk, parseTlv } from '../validators/handshake.mjs';
import { merkleLevels } from '../validators/identity.mjs';
import { OPS } from './cases.mjs';

const unhex = (h) => Buffer.from(String(h), 'hex');
const hex = (b) => Buffer.from(b).toString('hex');
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const tagged = (domain, ...parts) => sha384(domain, Buffer.alloc(1), ...parts);
const RECORD_HEADER = 20;
const GCM_TAG = 16;

// §5.2: the initiator's view, from its ML-KEM seed, its HELLO and the responder's ACCEPT before encrypted_identity is added.
function keySchedule({ mlkemSeedHex, helloHex, acceptClearHex, identityPlaintextHex, epoch }) {
  const seed = unhex(mlkemSeedHex);
  const hello = unhex(helloHex);
  const acceptClear = unhex(acceptClearHex);
  if (!helloTlvOk(hello)) throw new Error('not a 2,048-byte HELLO');
  const helloFields = parseTlv(hello);
  const clearFields = parseTlv(acceptClear);
  if (!clearFields || !clearFields.has(0x0006)) throw new Error('ACCEPT carries no ML-KEM ciphertext');
  if (!kemPublicKey(seed).equals(helloFields.get(0x0007) ?? Buffer.alloc(0))) throw new Error('HELLO does not carry the encapsulation key of the seed');
  const ss = kemDecapsulate(seed, clearFields.get(0x0006));
  const thHs = sha384(hello, acceptClear);
  const prkHs = hkdfExtract384(thHs, ss);
  const kId = hkdfExpand384(prkHs, 'pal3-hs-id-v2', 32);
  const encryptedIdentity = aesGcmSeal(kId, Buffer.alloc(12), unhex(identityPlaintextHex), thHs);
  const accept = encodeTlv([...clearFields.entries(), [0x000b, encryptedIdentity]].sort((a, b) => a[0] - b[0]));
  const th = sha384(hello, accept);
  const prk0 = hkdfExtract384(th, prkHs);
  return {
    sharedSecretHex: hex(ss), thHsHex: hex(thHs), prkHsHex: hex(prkHs), kIdHex: hex(kId), encryptedIdentityHex: hex(encryptedIdentity),
    acceptHex: hex(accept), thHex: hex(th), prk0Hex: hex(prk0), exporterSecretHex: hex(hkdfExpand384(prk0, Buffer.concat([Buffer.from('pal3-exp-v1'), u16(epoch)]), 32)),
  };
}

function recordKeys({ prkHex, epoch, channelId, direction }) {
  const info = (label) => Buffer.concat([Buffer.from(label), u16(epoch), Buffer.from([channelId]), Buffer.from(direction)]);
  return { keyHex: hex(hkdfExpand384(unhex(prkHex), info('pal3-k-v1'), 32)), saltHex: hex(hkdfExpand384(unhex(prkHex), info('pal3-s-v1'), 4)) };
}

function recordSeal({ type, flags, epoch, streamId, seq, plaintextHex, keyHex, saltHex }) {
  const plaintext = unhex(plaintextHex);
  const header = Buffer.alloc(RECORD_HEADER);
  header.writeUInt8(type, 0);
  header.writeUInt8(flags, 1);
  header.writeUInt16BE(epoch, 2);
  header.writeUInt32BE(streamId, 4);
  header.writeBigUInt64BE(BigInt(seq), 8);
  header.writeUInt32BE(plaintext.length, 16);
  return { wireHex: hex(Buffer.concat([header, aesGcmSeal(unhex(keyHex), Buffer.concat([unhex(saltHex), u64(seq)]), plaintext, header)])) };
}

function recordOpen({ wireHex, keyHex, saltHex }) {
  const wire = unhex(wireHex);
  if (wire.length < RECORD_HEADER + GCM_TAG) throw new Error('E_PAL3_RECORD_TOO_SHORT');
  const header = wire.subarray(0, RECORD_HEADER);
  if (wire.length !== RECORD_HEADER + header.readUInt32BE(16) + GCM_TAG) throw new Error('E_PAL3_LENGTH_MISMATCH');
  const plaintext = aesGcmOpen(unhex(keyHex), Buffer.concat([unhex(saltHex), header.subarray(8, 16)]), wire.subarray(RECORD_HEADER), header);
  if (!plaintext) throw new Error('E_PAL3_DECRYPT_FAILED');
  return { plaintextHex: hex(plaintext) };
}

function validateDescriptor({ descriptor: d }) {
  try {
    return { normalized: descriptor(d) };
  } catch (err) {
    throw new Error(typeof err === 'string' ? err : err.message);
  }
}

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
  'handshake.keySchedule': keySchedule,
  'record.keys': recordKeys,
  'record.seal': recordSeal,
  'record.open': recordOpen,
  'descriptor.validate': validateDescriptor,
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

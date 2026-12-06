// Generates pal3-v0.6-transport-vectors.json: the mailbox location key v2 and the ML-DSA-87 mailbox blob v3 of section 14.6 (Draft 0.7.0).
// Run: node test-vectors/v3/pal3-v0.6-transport-generate.mjs --pal-core <pal-core checkout> [--out <file>]
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadCnsa2, palCoreArg } from '../../bin/cnsa2-reference.mjs';

const { palCore, out: outArg } = palCoreArg('node pal3-v0.6-transport-generate.mjs --pal-core <checkout> [--out <file>]');
const out = outArg || resolve(dirname(fileURLToPath(import.meta.url)), 'pal3-v0.6-transport-vectors.json');
const { sign, identity, seed, hex } = await loadCnsa2(palCore);

const MAILBOX_CONTEXT = 'palexplorer-mailbox-v3';
const MAX_BYTES = 24576;

const locationInput = (digestHex, dayIndex) => `palexplorer-mailbox-v2\n${digestHex}\n${dayIndex}`;
const locationKey = (digestHex, dayIndex) => createHash('sha384').update(locationInput(digestHex, dayIndex), 'utf8').digest('hex');

const person = (label) => {
  const id = identity(label);
  return { seedHex: hex(seed(`identity-${label}`)), dsaSeed: id.signing.secretKey, publicKey: hex(id.signing.publicKey), identityDigest: hex(id.identityDigest) };
};
const flipLastByte = (h) => { const b = Buffer.from(h, 'hex'); b[b.length - 1] ^= 1; return b.toString('hex'); };

const signedBytesOf = ({ from, timestamp, payload }, v = 3, prefix = MAILBOX_CONTEXT) => Buffer.from(`${prefix}\n${JSON.stringify({ v, from, timestamp, payload })}`, 'utf8');
function signBlob({ from, timestamp, payload }, signer, { v = 3, prefix = MAILBOX_CONTEXT } = {}) {
  const bytes = signedBytesOf({ from, timestamp, payload }, v, prefix);
  const object = { v, from, timestamp, payload, signature: hex(sign(bytes, signer.dsaSeed, prefix)) };
  return { object, signedBytes: bytes, serializedBytes: Buffer.byteLength(JSON.stringify(object), 'utf8') };
}

const recipientIdentityDigest = 'ab'.repeat(48);
const unixSeconds = Date.parse('2026-11-15T12:00:00Z') / 1000;
const dayIndex = Math.floor(unixSeconds / 86400);

const sender = person('mailbox-sender');
const impostor = person('mailbox-impostor');
const timestamp = 1794744000000;
const payload = { v: 1, nonceHex: '01'.repeat(12), ciphertextHex: '50414c332d6d61696c626f782d63697068657274657874' };
const valid = signBlob({ from: sender.publicKey, timestamp, payload }, sender);

// Payload padded (opaque ASCII field) so that the serialized blob has exactly `target` bytes.
const sized = (pad) => ({ v: 1, nonceHex: '02'.repeat(12), ciphertextHex: 'aa'.repeat(4000), padding: 'p'.repeat(pad) });
const probe = signBlob({ from: sender.publicKey, timestamp, payload: sized(0) }, sender);
const payloadOfSize = (target) => sized(target - probe.serializedBytes);
const atLimit = signBlob({ from: sender.publicKey, timestamp, payload: payloadOfSize(MAX_BYTES) }, sender);
const oversized = signBlob({ from: sender.publicKey, timestamp, payload: payloadOfSize(MAX_BYTES + 2) }, sender);
if (atLimit.serializedBytes !== MAX_BYTES || oversized.serializedBytes !== MAX_BYTES + 2) throw new Error('blob size construction failed');

const { signature: _omitted, ...unsigned } = valid.object;
const legacyV1 = { v: 1, from: sender.publicKey.slice(0, 64), timestamp, payload, signature: valid.object.signature.slice(0, 128) };
const legacyV2 = { v: 2, from: sender.publicKey.slice(0, 64), fromDsaPublicKey: sender.publicKey, timestamp, payload, signature: valid.object.signature.slice(0, 128), signatureMldsa65: valid.object.signature };
const rcase = (name, object, expectedError, description, extra = {}) => ({ name, expectedSenderPinHex: sender.identityDigest, object, expectedError, description, ...extra });

const mailboxBlobV3Rejected = [
  rcase('tamperedSignature', { ...valid.object, signature: flipLastByte(valid.object.signature) }, 'E_MAILBOX_BAD_SIGNATURE', 'One bit of the ML-DSA-87 signature is flipped.'),
  rcase('missingSignature', unsigned, 'E_MAILBOX_BAD_SIGNATURE', 'A blob without signature is dropped.'),
  rcase('tamperedTimestamp', { ...valid.object, timestamp: timestamp + 1000 }, 'E_MAILBOX_BAD_SIGNATURE', 'Changing timestamp invalidates the signature.'),
  rcase('tamperedPayload', { ...valid.object, payload: { ...payload, nonceHex: '03'.repeat(12) } }, 'E_MAILBOX_BAD_SIGNATURE', 'Changing payload invalidates the signature.'),
  rcase('wrongSignatureContext', { ...valid.object, signature: hex(sign(valid.signedBytes, sender.dsaSeed, 'palexplorer-mailbox-v2')) }, 'E_MAILBOX_BAD_SIGNATURE', 'Right signed bytes, ML-DSA context palexplorer-mailbox-v2 instead of palexplorer-mailbox-v3.'),
  rcase('signedWithV2ContextAndBytes', signBlob({ from: sender.publicKey, timestamp, payload }, sender, { prefix: 'palexplorer-mailbox-v2' }).object, 'E_MAILBOX_BAD_SIGNATURE', 'Signed bytes and context of Draft 0.6.x.'),
  rcase('signedByAnotherKey', signBlob({ from: sender.publicKey, timestamp, payload }, impostor).object, 'E_MAILBOX_BAD_SIGNATURE', 'from names the sender but the signature is by another key.'),
  rcase('blobVersion4', signBlob({ from: sender.publicKey, timestamp, payload }, sender, { v: 4 }).object, 'E_MAILBOX_BAD_SIGNATURE', 'A blob with another "v" is dropped.'),
  rcase('legacyV1Blob', legacyV1, 'E_MAILBOX_BAD_SIGNATURE', 'The "v": 1 blob of Draft 0.6.x is dropped.'),
  rcase('legacyV2Blob', legacyV2, 'E_MAILBOX_BAD_SIGNATURE', 'The "v": 2 blob of Draft 0.6.x is dropped.'),
  rcase('senderKeyOfClassicalLength', { ...valid.object, from: sender.publicKey.slice(0, 64) }, 'E_MAILBOX_BAD_SIGNATURE', 'from is 64 hexadecimal characters, not 5,184.'),
  rcase('identityMismatch', signBlob({ from: impostor.publicKey, timestamp, payload }, impostor).object, 'E_MAILBOX_IDENTITY_MISMATCH', 'Valid signature under a key whose identity digest is not the pinned digest of the sending pal.'),
  rcase('exceeds24KiB', oversized.object, 'E_MESSAGE_TOO_LARGE', 'A blob of 24,578 bytes exceeds 24 KiB (24,576 bytes).', { serializedBytes: oversized.serializedBytes }),
];

const out_ = {
  specVersion: '0.7.0',
  description: 'Chat mailbox location key v2 over a 96-hex identity digest and mailbox blob v3 signed with ML-DSA-87 (section 14.6).',
  generatedBy: 'test-vectors/v3/pal3-v0.6-transport-generate.mjs',
  mailboxLocationKey: {
    recipientIdentityDigest,
    unixSeconds,
    dayIndex,
    inputUtf8: locationInput(recipientIdentityDigest, dayIndex),
    locationKeyHex: locationKey(recipientIdentityDigest, dayIndex),
    otherDays: [86400 * dayIndex - 1, 86400 * dayIndex].map((s) => ({ unixSeconds: s, dayIndex: Math.floor(s / 86400), locationKeyHex: locationKey(recipientIdentityDigest, Math.floor(s / 86400)) })),
  },
  mailboxBlobV3: {
    sender: { seedHex: sender.seedHex, publicKey: sender.publicKey, identityDigest: sender.identityDigest },
    impostor: { seedHex: impostor.seedHex, publicKey: impostor.publicKey, identityDigest: impostor.identityDigest },
    context: MAILBOX_CONTEXT,
    maxBytes: MAX_BYTES,
    object: valid.object,
    signedBytesUtf8: valid.signedBytes.toString('utf8'),
    signedBytesHex: valid.signedBytes.toString('hex'),
    serializedBytes: valid.serializedBytes,
  },
  mailboxBlobV3AtLimit: { expectedSenderPinHex: sender.identityDigest, object: atLimit.object, serializedBytes: atLimit.serializedBytes },
  mailboxBlobV3Rejected,
};
writeFileSync(out, `${JSON.stringify(out_, null, 2)}\n`);
console.log(`wrote ${out}: ${mailboxBlobV3Rejected.length} rejected cases`);

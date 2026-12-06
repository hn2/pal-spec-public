// Generates test-vectors/v3/pal3-v0.6-private-share-vectors.json (spec section 8.3, AES-256-GCM) with @hn2/protocol/crypto.
// Run: node bin/generate-v0.6-private-share-vectors.mjs --pal-core <path to the hn2/pal-core checkout> [--out <file>]
// Share key, file ids and plaintext (a byte pattern) are fixed, so two runs are byte-identical.
import { writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadCnsa2, palCoreArg } from './cnsa2-reference.mjs';

const { palCore, out: outArg } = palCoreArg('node bin/generate-v0.6-private-share-vectors.mjs --pal-core <path> [--out <file>]');
const out = outArg || resolve(dirname(fileURLToPath(import.meta.url)), '../test-vectors/v3/pal3-v0.6-private-share-vectors.json');
const { crypto: c, hex } = await loadCnsa2(palCore);

const BLOCK = 262144;
const PLAIN_BLOCK = BLOCK - 16;
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const plain = (n, offset = 0) => Buffer.from(Array.from({ length: n }, (_, i) => (7 * (i + offset) + 3) % 251));
const crypt = (fn) => { try { fn(); return 'accepted'; } catch { return 'E_PAL3_CRYPTO'; } };

function fileKey(shareKey, fileId) {
  if (shareKey.length !== 32 || fileId.length !== 16) throw new Error('E_PAL3_CRYPTO: bad key or file_id length');
  return c.hkdf(shareKey, fileId, 'pal3-file-key-v1', 32);
}
const nonceOf = (index) => Buffer.concat([Buffer.from('pal3', 'ascii'), u64(index)]);
const aadOf = (fileId, index) => Buffer.concat([fileId, u64(index)]);
function encrypt(key, fileId, index, block) {
  if (block.length > PLAIN_BLOCK) throw new Error('E_PAL3_CRYPTO: block too large');
  return c.aeadEncrypt(key, nonceOf(index), block, aadOf(fileId, index));
}
function decrypt(key, fileId, index, ct) {
  if (ct.length < 16 || ct.length > BLOCK) throw new Error('E_PAL3_CRYPTO: bad length');
  return c.aeadDecrypt(key, nonceOf(index), ct, aadOf(fileId, index));
}

const shareKey = Buffer.alloc(32, 0x5a);
const fileIdA = Buffer.from('000102030405060708090a0b0c0d0e0f', 'hex');
const fileIdB = Buffer.from('f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff', 'hex');
const fileKeyA = fileKey(shareKey, fileIdA);
const fileKeyB = fileKey(shareKey, fileIdB);

const blocks = [0, 1, 2, 40, 1000, PLAIN_BLOCK].map((len, i) => {
  const block = plain(len);
  const ct = encrypt(fileKeyA, fileIdA, i, block);
  if (!Buffer.from(decrypt(fileKeyA, fileIdA, i, ct)).equals(block)) throw new Error('round trip failed');
  return {
    blockIndex: i, plaintextLength: len, ciphertextLength: ct.length, ciphertextSha384Hex: hex(c.hash(ct)),
    ...(ct.length <= 1100 ? { ciphertextHex: hex(ct) } : {}),
  };
});

// A whole file of 600000 plaintext bytes: 3 blocks, ciphertext of 600048 bytes, Merkle tree over the ciphertext.
const total = 600000;
const parts = [];
for (let i = 0, off = 0; off < total; i++, off += PLAIN_BLOCK) parts.push(encrypt(fileKeyA, fileIdA, i, plain(Math.min(PLAIN_BLOCK, total - off), off)));
const cipher = Buffer.concat(parts);
const leaves = [];
for (let off = 0; off < cipher.length; off += BLOCK) {
  const block = cipher.subarray(off, Math.min(off + BLOCK, cipher.length));
  const len = Buffer.alloc(4); len.writeUInt32BE(block.length);
  leaves.push(c.hash(Buffer.from([0x00]), u64(leaves.length), len, block));
}
let level = leaves;
for (let depth = 1; level.length > 1; depth++) {
  const next = [];
  for (let i = 0; i < level.length; i += 2) next.push(i + 1 < level.length ? c.hash(Buffer.from([0x01, depth]), level[i], level[i + 1]) : level[i]);
  level = next;
}
const root = level[0];
const file = { fileIdHex: hex(fileIdA), plaintextLength: total, ciphertextLength: cipher.length, blockCiphertextSha384Hex: parts.map((p) => hex(c.hash(p))), contentId: `pal3:s3t:${hex(root)}:${cipher.length}` };

const goodBlock1 = encrypt(fileKeyA, fileIdA, 1, plain(1000));
const flipped = Buffer.from(goodBlock1); flipped[10] ^= 0x01;
const rejected = [];
const reject = (name, description, params, run, expectedError) => {
  const got = crypt(run);
  if (got !== expectedError) throw new Error(`reference answered ${got}, not ${expectedError}: ${name}`);
  rejected.push({ name, description, ...params, expectedError });
};
reject('blockOpenedAtAnotherIndex', 'The ciphertext of block 1 opened as block 2: nonce and AAD carry the index',
  { op: 'decrypt', fileIdHex: hex(fileIdA), blockIndex: 2, ciphertextHex: hex(goodBlock1) }, () => decrypt(fileKeyA, fileIdA, 2, goodBlock1), 'E_PAL3_CRYPTO');
reject('blockOpenedUnderAnotherFileId', 'The ciphertext of block 1 opened with the key and file_id of another file of the same share',
  { op: 'decrypt', fileIdHex: hex(fileIdB), blockIndex: 1, ciphertextHex: hex(goodBlock1) }, () => decrypt(fileKeyB, fileIdB, 1, goodBlock1), 'E_PAL3_CRYPTO');
reject('ciphertextBitFlipped', 'One ciphertext bit flipped',
  { op: 'decrypt', fileIdHex: hex(fileIdA), blockIndex: 1, ciphertextHex: hex(flipped) }, () => decrypt(fileKeyA, fileIdA, 1, flipped), 'E_PAL3_CRYPTO');
reject('ciphertextShorterThanTheTag', 'A ciphertext of 15 bytes cannot hold the 16-byte tag',
  { op: 'decrypt', fileIdHex: hex(fileIdA), blockIndex: 0, ciphertextHex: '00'.repeat(15) }, () => decrypt(fileKeyA, fileIdA, 0, Buffer.alloc(15)), 'E_PAL3_CRYPTO');
reject('plaintextBlockOneByteTooLarge', 'A plaintext block of BLOCK_BYTES - 15 bytes would make a ciphertext block larger than one Merkle block',
  { op: 'encrypt', fileIdHex: hex(fileIdA), blockIndex: 0, plaintextLength: PLAIN_BLOCK + 1 }, () => encrypt(fileKeyA, fileIdA, 0, plain(PLAIN_BLOCK + 1)), 'E_PAL3_CRYPTO');
reject('fileIdOfFifteenBytes', 'A file_id that is not 16 bytes', { op: 'deriveKey', fileIdHex: hex(fileIdA.subarray(0, 15)) }, () => fileKey(shareKey, fileIdA.subarray(0, 15)), 'E_PAL3_CRYPTO');
reject('shareKeyOfThirtyOneBytes', 'A share key that is not 32 bytes', { op: 'deriveKey', fileIdHex: hex(fileIdA), shareKeyLength: 31 }, () => fileKey(shareKey.subarray(0, 31), fileIdA), 'E_PAL3_CRYPTO');
// A registry that saw file_id A with this content root refuses the same file_id with another root (nonce reuse).
const secondRoot = Buffer.alloc(48, 0x11);
rejected.push({
  name: 'fileIdReusedForOtherContent', description: 'The registry saw file_id A with this content root; the same file_id with another root is nonce reuse',
  op: 'registry', fileIdHex: hex(fileIdA), firstRootHex: hex(root), secondRootHex: hex(secondRoot), expectedError: 'E_PAL3_FILE_ID_REUSED',
});

const doc = {
  specVersion: '0.7.0',
  section: '8.3',
  description: 'Private encrypted shares: file_key = HKDF-SHA-384(share_key, salt = file_id, info = "pal3-file-key-v1", 32); chunk i sealed with AES-256-GCM (nonce "pal3" || u64be(i), aad = file_id || u64be(i)); Merkle tree over the ciphertext.',
  generatedBy: 'bin/generate-v0.6-private-share-vectors.mjs',
  plaintextPattern: { kind: 'affine-mod-251', multiplier: 7, offset: 3 },
  plainBlockBytes: PLAIN_BLOCK,
  shareKeyHex: hex(shareKey),
  fileKeys: [{ fileIdHex: hex(fileIdA), fileKeyHex: hex(fileKeyA) }, { fileIdHex: hex(fileIdB), fileKeyHex: hex(fileKeyB) }],
  blocks,
  file,
  rejected,
};
writeFileSync(out, `${JSON.stringify(doc, null, 2)}\n`);
console.log(`wrote ${out}: ${blocks.length} blocks, ${rejected.length} rejections`);

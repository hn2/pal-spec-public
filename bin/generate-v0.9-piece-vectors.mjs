// Generates test-vectors/v3/pal3-v0.9-piece-vectors.json (spec 20: piece tree, proofs and operation bodies).
// Uses only node:crypto and the PAL-CBOR encoder of the validators. Run: node bin/generate-v0.9-piece-vectors.mjs [--out <file>]
import { writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodePalCbor } from '../validators/objects.mjs';
import { buildContent, proofOf, pieceLength } from '../validators/pieces.mjs';

const outArg = process.argv.indexOf('--out');
const out = outArg > 0 ? process.argv[outArg + 1] : resolve(dirname(fileURLToPath(import.meta.url)), '../test-vectors/v3/pal3-v0.9-piece-vectors.json');
const hex = (b) => Buffer.from(b).toString('hex');
const P = 16384;

const specs = [
  { name: 'one', size: 100, pieceSize: P, pieceCount: 1, seed: 1 },
  { name: 'three', size: 2 * P + 5000, pieceSize: P, pieceCount: 3, seed: 10 },
  { name: 'four', size: 4 * P, pieceSize: P, pieceCount: 4, seed: 20 },
  { name: 'five', size: 4 * P + 1, pieceSize: P, pieceCount: 5, seed: 30 },
  { name: 'seven', size: 6 * P + 77, pieceSize: P, pieceCount: 7, seed: 40 },
];
const built = new Map();
const contents = specs.map((s) => {
  const b = buildContent(s);
  built.set(s.name, b);
  return { ...s, merkleRoot: b.merkleRoot, leavesHex: b.leaves.map(hex), proofsHex: s.pieceCount ? Array.from({ length: s.pieceCount }, (_, i) => proofOf(b.levels, i).map(hex)) : [] };
});

const rejected = [
  { name: 'flippedDataByte', content: 'five', index: 2, mutation: 'flipDataByte', expected: 'proof_invalid' },
  { name: 'proofTooShort', content: 'five', index: 1, mutation: 'dropProofEntry', expected: 'proof_invalid' },
  { name: 'proofTooLong', content: 'five', index: 1, mutation: 'addProofEntry', expected: 'proof_invalid' },
  { name: 'proofEntriesSwapped', content: 'seven', index: 2, mutation: 'swapProofEntries', expected: 'proof_invalid' },
  { name: 'proofEntryNot48Bytes', content: 'four', index: 3, mutation: 'shortenProofEntry', expected: 'proof_invalid' },
  { name: 'dataOneByteShort', content: 'three', index: 0, mutation: 'truncateData', expected: 'bad_length' },
  { name: 'dataOneByteLong', content: 'three', index: 2, mutation: 'extendData', expected: 'bad_length' },
  { name: 'proofOfNeighbourIndex', content: 'four', index: 2, mutation: 'neighbourIndex', expected: 'proof_invalid' },
  { name: 'indexPastTheEnd', content: 'four', index: 1, mutation: 'indexPastEnd', expected: 'index_out_of_range' },
];

const messageId = Buffer.alloc(16, 0x11);
const header = (name, content, index) => {
  const b = built.get(content);
  return { name, content, index, body: { status: 'ok', size: pieceLength(specs.find((s) => s.name === content), index), proof: proofOf(b.levels, index) } };
};
const ops = [
  { name: 'piece.have.request', body: { merkleRoot: Buffer.from(contents[3].merkleRoot, 'hex') } },
  { name: 'piece.have.response', body: { status: 'ok', ranges: [{ start: 0, count: 2 }, { start: 3, count: 2 }], maxConcurrentRequests: 8, maxBytesPerSecond: 0n } },
  { name: 'piece.request.request', body: { merkleRoot: Buffer.from(contents[3].merkleRoot, 'hex'), index: 4 } },
  header('piece.request.header', 'five', 4),
  { name: 'piece.request.header.busy', body: { status: 'busy', retryAfterMs: 1500 } },
  { name: 'message.deliver.request', body: { type: 'sync.offer', id: messageId, tsMs: 1766200000000n, payload: Buffer.from('opaque application bytes') } },
  { name: 'message.deliver.response', body: { accepted: true, duplicate: false } },
].map(({ body, ...rest }) => ({ ...rest, fields: Object.keys(body).sort().join(), bodyHex: hex(encodePalCbor(body)) }));

const vectors = {
  specVersion: '0.9.8',
  section: '20',
  encoding: 'PAL-CBOR bodies (A.3). A piece of content `name` is `pattern(length, seed + index)` with pattern(n, s)[i] = (i * 31 + s * 7 + (i >> 8)) & 0xff. leaf = SHA-384(0x00 || piece); node = SHA-384(0x01 || left || right); an odd last node is promoted.',
  contents,
  rejected,
  wrongRoot: { content: 'five', otherContent: 'seven', index: 3 },
  operations: ops,
  acceptedMessageTypes: ['sync.offer', 'chat.message', 'a', 'x-1_2.3', 'a'.repeat(64)],
  rejectedMessageTypes: ['', 'Sync', 'sync offer', 'sync/offer', 'a'.repeat(65), 'sync\u00e9'],
};
writeFileSync(out, `${JSON.stringify(vectors, null, 2)}\n`);
console.log(`wrote ${out}`);

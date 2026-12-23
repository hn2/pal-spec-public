// Validator of the multi-source piece and message vectors (spec 20, Draft 0.9.8). Independent of pal-core: node:crypto only.
// It rebuilds every piece tree from the pattern the vector names and runs its own verifier of 20.1 over the cases.
import { createHash, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodePalCbor, decodePalCbor } from './objects.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const vectorFile = (name) => JSON.parse(readFileSync(join(root, 'test-vectors', 'v3', name), 'utf8'));
const sha384 = (...parts) => createHash('sha384').update(Buffer.concat(parts)).digest();
const hex = (b) => Buffer.from(b).toString('hex');
const unhex = (h) => Buffer.from(h, 'hex');

export const pieceData = ({ length, seed }) => Buffer.from(Array.from({ length }, (_, i) => (i * 31 + seed * 7 + (i >> 8)) & 0xff));

const MIN_PIECE = 16384;
const MAX_PIECE = 16777216;
const MAX_PIECES = 1048576;
const MAX_MESSAGE = 49152;
const TYPE_RE = /^[a-z0-9._-]{1,64}$/;

export function pieceLength({ size, pieceSize, pieceCount }, index) {
  return index === pieceCount - 1 ? size - pieceSize * (pieceCount - 1) : pieceSize;
}

export function buildTree(leaves) {
  const levels = [leaves];
  while (levels[levels.length - 1].length > 1) {
    const prev = levels[levels.length - 1];
    const next = [];
    for (let i = 0; i < prev.length; i += 2) next.push(i + 1 < prev.length ? sha384(Buffer.from([1]), prev[i], prev[i + 1]) : prev[i]);
    levels.push(next);
  }
  return levels;
}

export function proofOf(levels, index) {
  const proof = [];
  let idx = index;
  for (let l = 0; l < levels.length - 1; l++) {
    const sib = idx % 2 === 0 ? idx + 1 : idx - 1;
    if (sib < levels[l].length) proof.push(levels[l][sib]);
    idx = Math.floor(idx / 2);
  }
  return proof;
}

// 20.1 requester check: returns 'ok' or the reason for rejecting the piece.
export function verifyPiece(identity, index, data, proof) {
  if (!Number.isInteger(index) || index < 0 || index >= identity.pieceCount) return 'index_out_of_range';
  if (!Buffer.isBuffer(data) || data.length !== pieceLength(identity, index)) return 'bad_length';
  let hash = sha384(Buffer.from([0]), data);
  let idx = index;
  let width = identity.pieceCount;
  let used = 0;
  while (width > 1) {
    const sib = idx % 2 === 0 ? idx + 1 : idx - 1;
    if (sib < width) {
      const s = proof[used++];
      if (!Buffer.isBuffer(s) || s.length !== 48) return 'proof_invalid';
      hash = idx % 2 === 0 ? sha384(Buffer.from([1]), hash, s) : sha384(Buffer.from([1]), s, hash);
    }
    idx = Math.floor(idx / 2);
    width = Math.ceil(width / 2);
  }
  if (used !== proof.length) return 'proof_invalid';
  const rootBuf = unhex(identity.merkleRoot);
  return hash.length === rootBuf.length && timingSafeEqual(hash, rootBuf) ? 'ok' : 'proof_invalid';
}

export const MUTATIONS = {
  flipDataByte: ({ data, proof, index }) => ({ data: Buffer.concat([Buffer.from([data[0] ^ 1]), data.subarray(1)]), proof, index }),
  dropProofEntry: ({ data, proof, index }) => ({ data, proof: proof.slice(0, -1), index }),
  addProofEntry: ({ data, proof, index }) => ({ data, proof: [...proof, Buffer.alloc(48, 7)], index }),
  swapProofEntries: ({ data, proof, index }) => ({ data, proof: [proof[1], proof[0], ...proof.slice(2)], index }),
  shortenProofEntry: ({ data, proof, index }) => ({ data, proof: [proof[0].subarray(0, 47), ...proof.slice(1)], index }),
  truncateData: ({ data, proof, index }) => ({ data: data.subarray(0, data.length - 1), proof, index }),
  extendData: ({ data, proof, index }) => ({ data: Buffer.concat([data, Buffer.from([0])]), proof, index }),
  neighbourIndex: ({ data, proof, index }) => ({ data, proof, index: index === 0 ? 1 : index - 1 }),
  indexPastEnd: ({ data, proof, index }) => ({ data, proof, index: index + 1000000 }),
};

export function buildContent(spec) {
  const pieces = [];
  for (let i = 0; i < spec.pieceCount; i++) pieces.push(pieceData({ length: pieceLength(spec, i), seed: spec.seed + i }));
  const leaves = pieces.map((p) => sha384(Buffer.from([0]), p));
  const levels = buildTree(leaves);
  return { pieces, leaves, levels, merkleRoot: hex(levels[levels.length - 1][0]) };
}

export function runPieceValidation(v = vectorFile('pal3-v0.9-piece-vectors.json')) {
  const fail = (m) => { throw new Error(`20 vectors: ${m}`); };
  if (v.specVersion !== '0.9.8') fail('specVersion must be 0.9.8');
  const built = new Map();
  let proofs = 0;
  for (const c of v.contents) {
    const { size, pieceSize, pieceCount } = c;
    if (!Number.isInteger(pieceSize) || pieceSize < MIN_PIECE || pieceSize > MAX_PIECE || (pieceSize & (pieceSize - 1)) !== 0) fail(`${c.name}: pieceSize`);
    if (pieceCount !== Math.ceil(size / pieceSize) || pieceCount < 1 || pieceCount > MAX_PIECES) fail(`${c.name}: pieceCount`);
    const b = buildContent(c);
    if (hex(Buffer.concat(b.leaves)) !== c.leavesHex.join('')) fail(`${c.name}: leaves`);
    if (b.merkleRoot !== c.merkleRoot) fail(`${c.name}: merkleRoot`);
    for (let i = 0; i < pieceCount; i++) {
      const proof = proofOf(b.levels, i);
      if (JSON.stringify(proof.map(hex)) !== JSON.stringify(c.proofsHex[i])) fail(`${c.name}: proof ${i}`);
      if (proof.length > 20) fail(`${c.name}: proof longer than 20 entries`);
      if (verifyPiece(c, i, b.pieces[i], proof) !== 'ok') fail(`${c.name}: piece ${i} does not verify`);
      proofs++;
    }
    built.set(c.name, { ...b, identity: c });
  }
  let rejected = 0;
  for (const r of v.rejected) {
    const b = built.get(r.content);
    if (!b) fail(`${r.name}: unknown content`);
    const mutate = MUTATIONS[r.mutation];
    if (!mutate) fail(`${r.name}: unknown mutation`);
    const input = mutate({ data: b.pieces[r.index], proof: proofOf(b.levels, r.index), index: r.index });
    const got = verifyPiece(b.identity, input.index, input.data, input.proof);
    if (got !== r.expected) fail(`${r.name}: expected ${r.expected}, got ${got}`);
    rejected++;
  }
  const wrongRoot = built.get(v.wrongRoot.content);
  const other = { ...wrongRoot.identity, merkleRoot: built.get(v.wrongRoot.otherContent).identity.merkleRoot };
  if (verifyPiece(other, v.wrongRoot.index, wrongRoot.pieces[v.wrongRoot.index], proofOf(wrongRoot.levels, v.wrongRoot.index)) !== 'proof_invalid') fail('a piece of another content verifies');
  rejected++;

  let operations = 0;
  for (const o of v.operations) {
    const body = decodePalCbor(unhex(o.bodyHex));
    if (hex(encodePalCbor(body)) !== o.bodyHex) fail(`${o.name}: body is not canonical PAL-CBOR`);
    const keys = Object.keys(body).join();
    if (keys !== o.fields) fail(`${o.name}: fields ${keys}`);
    const root48 = (x) => Buffer.isBuffer(x) && x.length === 48;
    if (o.name === 'piece.have.request' || o.name === 'piece.request.request') {
      if (!root48(body.merkleRoot)) fail(`${o.name}: merkleRoot is 48 bytes`);
      if (o.name === 'piece.request.request' && !(Number.isInteger(body.index) && body.index >= 0 && body.index < 2 ** 32)) fail(`${o.name}: index is a u32`);
    } else if (o.name === 'piece.have.response') {
      if (!['ok', 'unavailable', 'revoked'].includes(body.status) || body.ranges.length > 256) fail(`${o.name}: status or ranges`);
      let next = 0;
      for (const r of body.ranges) { if (r.start < next || r.count < 1) fail(`${o.name}: ranges are sorted and disjoint`); next = r.start + r.count; }
      if (body.maxConcurrentRequests < 1 || body.maxConcurrentRequests > 64 || typeof body.maxBytesPerSecond !== 'bigint') fail(`${o.name}: limits`);
    } else if (o.name === 'piece.request.header') {
      const c = built.get(o.content);
      if (body.status !== 'ok' || body.size !== pieceLength(c.identity, o.index)) fail(`${o.name}: size`);
      if (body.proof.length !== proofOf(c.levels, o.index).length || body.proof.some((p, i) => !p.equals(proofOf(c.levels, o.index)[i]))) fail(`${o.name}: proof`);
    } else if (o.name === 'piece.request.header.busy') {
      if (body.status !== 'busy' || !(body.retryAfterMs >= 100 && body.retryAfterMs <= 60000)) fail(`${o.name}: retryAfterMs`);
    } else if (o.name === 'message.deliver.request') {
      if (!TYPE_RE.test(body.type) || !Buffer.isBuffer(body.id) || body.id.length !== 16 || typeof body.tsMs !== 'bigint' || !Buffer.isBuffer(body.payload) || body.payload.length > MAX_MESSAGE) fail(`${o.name}: fields`);
    } else if (o.name === 'message.deliver.response') {
      if (typeof body.accepted !== 'boolean' || typeof body.duplicate !== 'boolean') fail(`${o.name}: fields`);
    } else fail(`${o.name}: unknown operation vector`);
    operations++;
  }
  for (const bad of v.rejectedMessageTypes) if (TYPE_RE.test(bad)) fail(`type ${JSON.stringify(bad)} must be rejected`);
  for (const good of v.acceptedMessageTypes) if (!TYPE_RE.test(good)) fail(`type ${JSON.stringify(good)} must be accepted`);
  return { ok: true, contents: v.contents.length, proofs, rejected, operations };
}

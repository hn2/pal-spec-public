// Validator of the FRAME record vectors (spec 6.3, Draft 0.7.2). Independent of pal-core: node:crypto through cnsa2.mjs only.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as c2 from '../cnsa2.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const vectorFile = (name) => JSON.parse(readFileSync(join(root, 'test-vectors', 'v3', name), 'utf8'));
const unhex = (h) => Buffer.from(h, 'hex');
const hex = (b) => Buffer.from(b).toString('hex');
const failer = (label) => (m) => { throw new Error(`${label}: ${m}`); };

const MAX_RECORD = 65536;
const FIRST_HEADER = 5;
const TYPE_FRAME = 0x1e;
const CONT = 0x01;

const pattern = (n, seed) => Buffer.from(Array.from({ length: n }, (_, i) => (i * 7 + seed) & 0xff));
const info = (label, epoch, channel, dir) => Buffer.concat([Buffer.from(label, 'ascii'), Buffer.from([epoch >> 8, epoch & 255, channel]), Buffer.from(dir, 'ascii')]);
const header = ({ flags, epoch, streamId, seq, length }) => {
  const h = Buffer.alloc(20);
  h.writeUInt8(TYPE_FRAME, 0); h.writeUInt8(flags, 1); h.writeUInt16BE(epoch, 2); h.writeUInt32BE(streamId, 4); h.writeBigUInt64BE(BigInt(seq), 8); h.writeUInt32BE(length, 16);
  return h;
};
const wire = (k, seq, hdr, plaintext) => {
  const nonce = Buffer.alloc(12); k.salt.copy(nonce); nonce.writeBigUInt64BE(BigInt(seq), 4);
  return Buffer.concat([hdr, c2.aesGcmSeal(k.key, nonce, plaintext, hdr)]);
};

// 6.3 sender: canonical split. First record: kind || u32 total || up to 65,531 bytes; then 65,536-byte continuations.
function splitFrame(kind, payload) {
  const head = Buffer.alloc(FIRST_HEADER); head.writeUInt8(kind, 0); head.writeUInt32BE(payload.length, 1);
  const firstLen = Math.min(payload.length, MAX_RECORD - FIRST_HEADER);
  const out = [{ flags: 0, plaintext: Buffer.concat([head, payload.subarray(0, firstLen)]) }];
  for (let at = firstLen; at < payload.length; at += MAX_RECORD) out.push({ flags: CONT, plaintext: payload.subarray(at, Math.min(at + MAX_RECORD, payload.length)) });
  return out;
}

// 6.3 receiver: returns { frames } or { error, at }. Only the plaintexts are needed.
function reassemble(records, limits) {
  const open = new Map();
  const frames = [];
  for (let i = 0; i < records.length; i++) {
    const { streamId, flags, plaintext } = records[i];
    const bad = (error) => ({ error, at: i });
    if (flags & ~CONT) return bad('E_PAL3_FRAME_INVALID');
    if (!(flags & CONT)) {
      if (open.has(streamId) || plaintext.length < FIRST_HEADER) return bad('E_PAL3_FRAME_INVALID');
      const total = plaintext.readUInt32BE(1);
      if (total > limits.maxFramePayload) return bad('E_PAL3_FRAME_TOO_LARGE');
      const data = plaintext.length - FIRST_HEADER;
      if (data !== Math.min(total, MAX_RECORD - FIRST_HEADER)) return bad('E_PAL3_FRAME_INVALID');
      if (data === total) { frames.push({ kind: plaintext[0], streamId, payloadLength: total }); continue; }
      if (open.size >= limits.maxOpenFrames) return bad('E_PAL3_FRAME_LIMIT');
      open.set(streamId, { kind: plaintext[0], total, have: data });
    } else {
      const st = open.get(streamId);
      if (!st || plaintext.length !== Math.min(MAX_RECORD, st.total - st.have)) return bad('E_PAL3_FRAME_INVALID');
      st.have += plaintext.length;
      if (st.have === st.total) { open.delete(streamId); frames.push({ kind: st.kind, streamId, payloadLength: st.total }); }
    }
  }
  return { frames };
}

export function runFrameValidation(v = vectorFile('pal3-v0.7-frame-vectors.json')) {
  const fail = failer('frame vectors');
  if (v.limits.maxRecordPayload !== MAX_RECORD || v.limits.maxFramePayload !== 1048576 || v.limits.maxOpenFrames !== 8) fail('limits');
  const prk = unhex(v.prkHex);
  const k = { key: c2.hkdfExpand384(prk, info('pal3-k-v1', v.epoch, v.channelId, v.direction), 32), salt: c2.hkdfExpand384(prk, info('pal3-s-v1', v.epoch, v.channelId, v.direction), 4) };
  if (!v.seal.some((c) => c.payloadLength === 262144 && c.records.length === 5)) fail('no 256 KiB case of five records');
  if (!v.seal.some((c) => c.payloadLength === 1048576)) fail('no maximum frame case');
  let records = 0;
  for (const c of v.seal) {
    const parts = splitFrame(c.kind, pattern(c.payloadLength, c.patternSeed));
    if (parts.length !== c.records.length) fail(`${c.name}: record count ${parts.length}`);
    parts.forEach((p, i) => {
      if (p.plaintext.length > MAX_RECORD) fail(`${c.name}: record ${i} above 64 KiB`);
      if (i < parts.length - 1 && p.plaintext.length !== MAX_RECORD && !(i === 0 && p.plaintext.length === MAX_RECORD)) fail(`${c.name}: record ${i} not full`);
      const w = wire(k, i, header({ flags: p.flags, epoch: v.epoch, streamId: c.streamId, seq: i, length: p.plaintext.length }), p.plaintext);
      const want = c.records[i];
      if (want.flags !== p.flags || want.plaintextLength !== p.plaintext.length) fail(`${c.name}: record ${i} flags or length`);
      if (hex(c2.sha384(w)) !== want.wireSha384Hex) fail(`${c.name}: record ${i} wire`);
      if (c.wireHex && i === 0 && hex(w) !== c.wireHex) fail(`${c.name}: wire bytes`);
      records++;
    });
    const back = reassemble(parts.map((p) => ({ streamId: c.streamId, flags: p.flags, plaintext: p.plaintext })), v.limits);
    if (back.error || back.frames.length !== 1 || back.frames[0].payloadLength !== c.payloadLength || back.frames[0].kind !== c.kind) fail(`${c.name}: reassembly`);
  }
  for (const r of v.reassembly) {
    const recs = r.records.map((x) => ({ streamId: x.streamId, flags: x.flags, plaintext: Buffer.concat([unhex(x.prefixHex ?? ''), pattern(x.patternLength ?? 0, x.patternSeed ?? 0)]) }));
    const got = reassemble(recs, v.limits);
    if (r.error) {
      if (got.error !== r.error || got.at !== r.atRecord) fail(`${r.name}: expected ${r.error} at ${r.atRecord}, got ${got.error} at ${got.at}`);
    } else if (got.error || JSON.stringify(got.frames) !== JSON.stringify(r.frames)) fail(`${r.name}: frames`);
  }
  for (const n of ['continuationWithoutOpenFrame', 'nonFinalRecordNotFull', 'declaredTotalAboveTheLimit', 'ninthOpenFrame', 'unknownFlagBit']) {
    if (!v.reassembly.some((r) => r.name === n && r.error)) fail(`no rejected case ${n}`);
  }
  return { ok: true, seal: v.seal.length, records, reassembly: v.reassembly.length };
}

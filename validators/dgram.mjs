// Validator of the DGRAM record vectors (spec 18, Draft 0.8.1). Independent of pal-core: node:crypto through cnsa2.mjs only.
// It rebuilds every record from the vector fields, checks the hash of the bytes, and runs its own receiver of 18.2 over them.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as c2 from '../cnsa2.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const vectorFile = (name) => JSON.parse(readFileSync(join(root, 'test-vectors', 'v3', name), 'utf8'));
const unhex = (h) => Buffer.from(h, 'hex');
const hex = (b) => Buffer.from(b).toString('hex');
const failer = (label) => (m) => { throw new Error(`${label}: ${m}`); };

const TYPE_DGRAM = 0x1f;
const CHANNEL = 4;
const MAX_PAYLOAD = 1100;
const WINDOW = 1024;
const MIN_RETENTION = 2000;

const pattern = (n, seed) => Buffer.from(Array.from({ length: n }, (_, i) => (i * 7 + seed) & 0xff));
const info = (label, epoch, dir) => Buffer.concat([Buffer.from(label, 'ascii'), Buffer.from([epoch >> 8, epoch & 255, CHANNEL]), Buffer.from(dir, 'ascii')]);
const keys = (prk, epoch, dir) => ({ key: c2.hkdfExpand384(prk, info('pal3-k-v1', epoch, dir), 32), salt: c2.hkdfExpand384(prk, info('pal3-s-v1', epoch, dir), 4) });
const nonce = (k, seq) => { const n = Buffer.alloc(12); k.salt.copy(n); n.writeBigUInt64BE(BigInt(seq), 4); return n; };
const header = ({ type, flags, epoch, flow, seq, length }) => {
  const h = Buffer.alloc(20);
  h.writeUInt8(type, 0); h.writeUInt8(flags, 1); h.writeUInt16BE(epoch, 2); h.writeUInt32BE(flow, 4); h.writeBigUInt64BE(BigInt(seq), 8); h.writeUInt32BE(length, 16);
  return h;
};
const build = (k, { type = TYPE_DGRAM, flags = 0, epoch, flow, seq, payloadLength, patternSeed, seed }) => {
  const plain = pattern(payloadLength, patternSeed ?? seed);
  const h = header({ type, flags, epoch, flow, seq, length: plain.length });
  return Buffer.concat([h, c2.aesGcmSeal(k.key, nonce(k, seq), plain, h)]);
};
const tamper = {
  flipTag: (w) => { const c = Buffer.from(w); c[c.length - 1] ^= 1; return c; },
  flipFlowInHeader: (w) => { const c = Buffer.from(w); c[7] ^= 1; return c; },
  truncateOne: (w) => w.subarray(0, w.length - 1),
  appendOne: (w) => Buffer.concat([w, Buffer.from([0])]),
};

// 18.2 receiver. State: per epoch the keys, the largest accepted channel_seq, the accepted set inside the window, and the erase time.
class Receiver {
  constructor(prk0, prk1, ptoMs) {
    this.prks = { 0: prk0, 1: prk1 };
    this.ptoMs = ptoMs;
    this.epochs = new Map([[0, { k: keys(prk0, 0, 'i2r'), largest: -1, seen: new Set(), eraseAfter: Infinity }]]);
    this.newest = 0;
  }

  install(epoch, nowMs) {
    for (const st of this.epochs.values()) if (st.eraseAfter === Infinity) st.eraseAfter = nowMs + Math.max(3 * this.ptoMs, MIN_RETENTION);
    this.epochs.set(epoch, { k: keys(this.prks[epoch], epoch, 'i2r'), largest: -1, seen: new Set(), eraseAfter: Infinity });
    this.newest = epoch;
  }

  receive(wire, nowMs) {
    for (const [e, st] of this.epochs) if (nowMs > st.eraseAfter) this.epochs.delete(e);
    if (wire.length < 20) return { dropped: true };
    const length = wire.readUInt32BE(16);
    if (length > MAX_PAYLOAD || wire.length !== 20 + length + 16) return { dropped: true };
    const st = this.epochs.get(wire.readUInt16BE(2));
    if (!st) return { dropped: true };
    const seq = Number(wire.readBigUInt64BE(8));
    if (!(seq > st.largest || (st.largest - seq <= WINDOW && !st.seen.has(seq)))) return { dropped: true };
    const aad = wire.subarray(0, 20);
    let plain;
    try { plain = c2.aesGcmOpen(st.k.key, nonce(st.k, seq), wire.subarray(20), aad); } catch { return { dropped: true }; }
    if (!plain) return { dropped: true };
    st.seen.add(seq);
    if (seq > st.largest) { st.largest = seq; for (const s of st.seen) if (st.largest - s > WINDOW) st.seen.delete(s); }
    if (wire[0] !== TYPE_DGRAM) return { error: 'E_PAL3_INVALID_RECORD_TYPE' };
    if (wire[1] !== 0) return { error: 'E_PAL3_DGRAM_INVALID' };
    return { delivered: { flow: wire.readUInt32BE(4), channelSeq: seq, payloadLength: plain.length } };
  }
}

export function runDgramValidation(v = vectorFile('pal3-v0.8-dgram-vectors.json')) {
  const fail = failer('dgram vectors');
  const lim = v.limits;
  if (lim.maxDgramPayload !== MAX_PAYLOAD || lim.maxRecordWire !== 1136 || lim.replayWindow !== WINDOW || lim.minEpochRetentionMs !== MIN_RETENTION || lim.authFailureLimitLog2 !== 36) fail('limits');
  if (v.channelId !== CHANNEL || v.direction !== 'i2r') fail('channel or direction');
  const prk0 = unhex(v.prk0Hex);
  const prk1 = unhex(v.prk1Hex);
  const wrong = unhex(v.wrongPrkHex);
  const kOf = (epoch) => keys(epoch === 1 ? prk1 : prk0, epoch, 'i2r');

  let records = 0;
  if (!v.seal.some((c) => c.payloadLength === MAX_PAYLOAD && c.wireLength === 1136)) fail('no maximum record of 1136 bytes');
  const nextSeq = { 0: 0, 1: 0 };
  for (const c of v.seal) {
    const w = build(kOf(c.epoch), { epoch: c.epoch, flow: c.flow, seq: nextSeq[c.epoch], payloadLength: c.payloadLength, patternSeed: c.patternSeed });
    if (c.channelSeq !== nextSeq[c.epoch]++) fail(`${c.name}: channel_seq not consecutive`);
    if (w.length !== c.wireLength || hex(c2.sha384(w)) !== c.wireSha384Hex) fail(`${c.name}: wire`);
    if (c.wireHex && hex(w) !== c.wireHex) fail(`${c.name}: wire bytes`);
    records++;
  }
  if (!v.sealRejected.some((r) => r.payloadLength === MAX_PAYLOAD + 1 && r.error === 'E_PAL3_DGRAM_TOO_LARGE')) fail('no sender size rejection');

  let delivered = 0;
  let dropped = 0;
  let errors = 0;
  for (const s of v.receive) {
    const rx = new Receiver(prk0, prk1, s.ptoMs);
    let closed = null;
    s.events.forEach((e, i) => {
      if (closed) fail(`${s.name}: event ${i} after the close`);
      if (e.installEpoch !== undefined) { rx.install(e.installEpoch, e.atMs); return; }
      const r = e.record;
      let w = build(r.wrongKey ? keys(wrong, r.epoch, 'i2r') : kOf(r.epoch), { ...r, patternSeed: r.seed });
      if (e.tamper) w = tamper[e.tamper](w);
      if (hex(c2.sha384(w)) !== e.wireSha384Hex) fail(`${s.name}: event ${i} wire`);
      const got = rx.receive(w, e.atMs);
      const want = e.error ? { error: e.error } : e.delivered ? { delivered: e.delivered } : { dropped: true };
      if (JSON.stringify(got) !== JSON.stringify(want)) fail(`${s.name}: event ${i} expected ${JSON.stringify(want)}, got ${JSON.stringify(got)}`);
      if (got.error) { closed = got.error; errors++; } else if (got.delivered) delivered++; else dropped++;
    });
    if ((s.closedWith ?? null) !== closed) fail(`${s.name}: closedWith`);
  }
  const names = new Set(v.receive.map((s) => s.name));
  for (const n of ['duplicateIsDropped', 'windowEdge', 'forgedRecordDoesNotMoveTheWindow', 'lengthChecksComeFirst', 'flagContOnAnAuthenticRecordCloses', 'otherRecordTypeOnChannel4Closes', 'oldEpochKeptTwoSeconds', 'oldEpochKeptThreePtoWhenLonger', 'windowsAreKeptPerEpoch']) {
    if (!names.has(n)) fail(`no case ${n}`);
  }
  return { ok: true, seal: v.seal.length, records, receive: v.receive.length, delivered, dropped, errors };
}

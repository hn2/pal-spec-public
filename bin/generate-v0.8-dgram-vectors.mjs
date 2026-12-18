// Generates test-vectors/v3/pal3-v0.8-dgram-vectors.json (spec 18, DGRAM records on channel 4) with DatagramChannelProtector of @hn2/protocol/pal3.
// Run: node bin/generate-v0.8-dgram-vectors.mjs --pal-core <path to the hn2/pal-core checkout> [--out <file>]
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { palCoreArg } from './cnsa2-reference.mjs';

const { palCore, out: outArg } = palCoreArg('node bin/generate-v0.8-dgram-vectors.mjs --pal-core <path> [--out <file>]');
const out = outArg || resolve(dirname(fileURLToPath(import.meta.url)), '../test-vectors/v3/pal3-v0.8-dgram-vectors.json');
const lib = (f) => import(pathToFileURL(resolve(palCore, 'packages/protocol/lib/pal3', f)).href);
const { DatagramChannelProtector, deriveChannelTrafficSecret, decodeRecordHeader, MAX_DGRAM_PAYLOAD } = await lib('index.js');
const { sealInto } = await lib('suite.js');

const CHANNEL = 4;
const prk0 = Buffer.alloc(48, 0x42);
const prk1 = Buffer.alloc(48, 0x43);
const prkOther = Buffer.alloc(48, 0x99);
const pattern = (n, seed) => Buffer.from(Array.from({ length: n }, (_, i) => (i * 7 + seed) & 0xff));
const sha384 = (b) => createHash('sha384').update(b).digest('hex');

// A record sealed by hand with the channel-4 keys of `prk`, so any header field can be set (the protector itself never emits a bad record).
function handSeal({ type = 0x1f, flags = 0, epoch = 0, flow = 0, seq = 0, payloadLength = 0, seed = 0, key = prk0 }) {
  const payload = pattern(payloadLength, seed);
  const { key: k, salt } = deriveChannelTrafficSecret(key, epoch, CHANNEL, 'i2r');
  const wire = Buffer.alloc(20 + payload.length + 16);
  wire.writeUInt8(type, 0); wire.writeUInt8(flags, 1); wire.writeUInt16BE(epoch, 2); wire.writeUInt32BE(flow, 4);
  wire.writeBigUInt64BE(BigInt(seq), 8); wire.writeUInt32BE(payload.length, 16);
  const nonce = Buffer.alloc(12); salt.copy(nonce, 0); nonce.writeBigUInt64BE(BigInt(seq), 4);
  sealInto(wire.subarray(20), payload, wire.subarray(0, 20), nonce, k);
  return wire;
}
const tampers = {
  flipTag: (w) => { const c = Buffer.from(w); c[c.length - 1] ^= 1; return c; },
  flipFlowInHeader: (w) => { const c = Buffer.from(w); c[7] ^= 1; return c; },
  truncateOne: (w) => w.subarray(0, w.length - 1),
  appendOne: (w) => Buffer.concat([w, Buffer.from([0])]),
};

// ---- seal: the sender, in channel_seq order ----
const sealCases = [
  ['empty', 0, 0, 0], ['oneByte', 7, 1, 1], ['hello', 7, 12, 2], ['flowMax', 0xffffffff, 100, 3], ['maximum', 1, MAX_DGRAM_PAYLOAD, 4],
].map(([name, flow, length, seed]) => ({ name, flow, payloadLength: length, patternSeed: seed }));
const tx0 = new DatagramChannelProtector({ isInitiator: true, prk: prk0 });
const sealRecords = sealCases.map((c, i) => {
  const w = tx0.seal(c.flow, pattern(c.payloadLength, c.patternSeed));
  const h = decodeRecordHeader(w);
  if (h.channelSeq !== BigInt(i) || w.length !== 20 + c.payloadLength + 16 || !w.equals(handSeal({ flow: c.flow, seq: i, payloadLength: c.payloadLength, seed: c.patternSeed }))) throw new Error(`${c.name}: sender mismatch`);
  return { ...c, epoch: 0, channelSeq: i, wireLength: w.length, wireSha384Hex: sha384(w), ...(w.length <= 64 ? { wireHex: w.toString('hex') } : {}) };
});
tx0.installEpoch(1, prk1);
tx0.advanceSendEpoch(1);
const w1 = tx0.seal(9, pattern(40, 5));
if (decodeRecordHeader(w1).channelSeq !== 0n || decodeRecordHeader(w1).keyEpoch !== 1) throw new Error('epoch 1 record');
sealRecords.push({ name: 'firstRecordOfEpoch1', flow: 9, payloadLength: 40, patternSeed: 5, epoch: 1, channelSeq: 0, wireLength: w1.length, wireSha384Hex: sha384(w1) });
let tooLarge = null;
try { tx0.seal(1, Buffer.alloc(MAX_DGRAM_PAYLOAD + 1)); } catch (e) { tooLarge = e.code; }
if (tooLarge !== 'E_PAL3_DGRAM_TOO_LARGE') throw new Error('too large');

// ---- receive: the receiver of 18.2 ----
const rec = (seq, extra = {}) => ({ epoch: 0, flow: 1, seq, payloadLength: 4, seed: seq & 0xff, ...extra });
const wireOf = (r, tamper) => {
  const { tamper: _t, atMs: _a, ...fields } = r;
  const w = handSeal({ ...fields, key: r.wrongKey ? prkOther : (r.epoch === 1 ? prk1 : prk0) });
  return tamper ? tampers[tamper](w) : w;
};
function scenario(name, { ptoMs = 0, events }) {
  const t = { now: 0 };
  const rx = new DatagramChannelProtector({ isInitiator: false, prk: prk0, now: () => t.now, ptoMs: () => ptoMs });
  let closed = null;
  const steps = events.map((e) => {
    if (e.installEpoch !== undefined) {
      t.now = e.atMs;
      rx.installEpoch(e.installEpoch, prk1);
      rx.advanceSendEpoch(e.installEpoch);
      return { installEpoch: e.installEpoch, atMs: e.atMs };
    }
    const { tamper, atMs = t.now, ...r } = e;
    t.now = atMs;
    const wire = wireOf(r, tamper);
    let result;
    try {
      const got = rx.open(Buffer.from(wire));
      result = got ? { delivered: { flow: got.streamId, channelSeq: Number(got.channelSeq), payloadLength: got.payload.length } } : { dropped: true };
    } catch (err) {
      result = { error: err.code };
      closed = err.code;
    }
    if (closed && result.error === undefined) throw new Error(`${name}: event after close`);
    return { record: r, ...(tamper ? { tamper } : {}), atMs, wireSha384Hex: sha384(wire), ...result };
  });
  return { name, ptoMs, events: steps, ...(closed ? { closedWith: closed } : {}) };
}

const receive = [
  scenario('inOrder', { events: [rec(0), rec(1), rec(2)] }),
  scenario('duplicateIsDropped', { events: [rec(0), rec(0)] }),
  scenario('reorderInsideTheWindow', { events: [rec(5), rec(3), rec(4), rec(3), rec(5)] }),
  scenario('windowEdge', { events: [rec(1025), rec(1), rec(0), rec(1)] }),
  scenario('farForwardJump', { events: [rec(10), rec(5000), rec(3976), rec(3975), rec(10)] }),
  scenario('forgedRecordDoesNotMoveTheWindow', { events: [rec(7), rec(9000, { wrongKey: true }), rec(8), rec(20, { tamper: 'flipTag' }), rec(20)] }),
  scenario('headerIsAuthenticated', { events: [rec(0, { tamper: 'flipFlowInHeader' }), rec(0)] }),
  scenario('lengthChecksComeFirst', { events: [rec(0, { tamper: 'truncateOne' }), rec(0, { tamper: 'appendOne' }), rec(0, { payloadLength: 1101 }), rec(0, { payloadLength: 1100 })] }),
  scenario('keyEpochNotHeldIsDropped', { events: [rec(0, { epoch: 1 }), rec(0)] }),
  scenario('flagContOnAnAuthenticRecordCloses', { events: [rec(0), rec(1, { flags: 0x01 })] }),
  scenario('flagPlaintextOnAnAuthenticRecordCloses', { events: [rec(0, { flags: 0x80 })] }),
  scenario('otherRecordTypeOnChannel4Closes', { events: [rec(0, { type: 0x13 })] }),
  scenario('oldEpochKeptTwoSeconds', { ptoMs: 100, events: [rec(0), { installEpoch: 1, atMs: 1000 }, rec(1, { atMs: 2999 }), rec(2, { atMs: 2999 }), rec(0, { epoch: 1, atMs: 3000 }), rec(3, { atMs: 3001 })] }),
  scenario('oldEpochKeptThreePtoWhenLonger', { ptoMs: 1500, events: [{ installEpoch: 1, atMs: 0 }, rec(1, { atMs: 4499 }), rec(2, { atMs: 4501 })] }),
  scenario('windowsAreKeptPerEpoch', { ptoMs: 100, events: [rec(5), { installEpoch: 1, atMs: 10 }, rec(0, { epoch: 1, atMs: 20 }), rec(5, { atMs: 30 }), rec(6, { atMs: 40 }), rec(0, { epoch: 1, atMs: 50 })] }),
];

const doc = {
  specVersion: '0.8.1',
  section: '18',
  note: 'DGRAM records (type 0x1F) on channel 4 (pal3/dgram). Keys: channel 4, initiator to responder, epoch e, from prk_e with the labels of 5.2 (prk0Hex for epoch 0, prk1Hex for epoch 1, wrongPrkHex for a forged record). payload byte i = (i * 7 + patternSeed) mod 256. seal[] lists the records of one sender in channel_seq order (epoch 0 from channel_seq 0, then epoch 1 from 0). receive[] runs the receiver of 18.2 on one record at a time: record gives the header fields and payload, tamper the change made to the sealed bytes, wireSha384Hex the record as received; a result is delivered, dropped (silently, no state change) or an error that closes the session. installEpoch gives the time the receiver installs the channel-4 keys of epoch 1 and moves its own channel 4 to epoch 1 (18.4); an earlier epoch stays readable until atMs > that time + max(3 x ptoMs, 2000).',
  limits: { maxDgramPayload: MAX_DGRAM_PAYLOAD, maxRecordWire: 20 + MAX_DGRAM_PAYLOAD + 16, replayWindow: 1024, minEpochRetentionMs: 2000, authFailureLimitLog2: 36 },
  prk0Hex: prk0.toString('hex'),
  prk1Hex: prk1.toString('hex'),
  wrongPrkHex: prkOther.toString('hex'),
  channelId: CHANNEL,
  direction: 'i2r',
  seal: sealRecords,
  sealRejected: [{ name: 'payloadOneByteOverTheLimit', payloadLength: MAX_DGRAM_PAYLOAD + 1, error: tooLarge }],
  receive,
};
writeFileSync(out, `${JSON.stringify(doc, null, 2)}\n`);

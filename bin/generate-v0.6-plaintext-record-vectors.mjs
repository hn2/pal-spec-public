// Generates test-vectors/v3/pal3-v0.7-plaintext-record-vectors.json (spec sections 5.2, 6.1 and 6.2, capability c2-bulk-plaintext-record).
// Run: node bin/generate-v0.6-plaintext-record-vectors.mjs [--out <file>]   (--pal-core is accepted and ignored: no pal-core code is used)
// Record keys come from a fixed PRK with HKDF-Expand-SHA-384 (5.2); sealed records are AES-256-GCM (6.1). Decisions come from the spec rules. Two runs are byte-identical.
import { writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as c2 from '../cnsa2.mjs';

const args = process.argv.slice(2);
const opt = (name) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : null; };
const out = opt('--out') || resolve(dirname(fileURLToPath(import.meta.url)), '../test-vectors/v3/pal3-v0.7-plaintext-record-vectors.json');

const FLAG_PLAINTEXT = 0x80;
const DATA = 0x13;
const PING = 0x18;
const CTL = 0;
const MEDIA = 1;
const BULK_0 = 2;
const BULK_1 = 3;
const hex = (b) => Buffer.from(b).toString('hex');
const prk = Buffer.alloc(48, 0x5c);
const payload = (n) => Buffer.from(Array.from({ length: n }, (_, i) => (13 * i + 5) % 251));
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const keys = (channelId, dir = 'i2r', epoch = 0) => {
  const info = (label) => Buffer.concat([Buffer.from(label, 'ascii'), u16(epoch), Buffer.from([channelId]), Buffer.from(dir, 'ascii')]);
  return { key: c2.hkdfExpand384(prk, info('pal3-k-v1'), 32), salt: c2.hkdfExpand384(prk, info('pal3-s-v1'), 4) };
};
const header = (type, flags, streamId, seq, length) => {
  const h = Buffer.alloc(20);
  h.writeUInt8(type, 0); h.writeUInt8(flags, 1); h.writeUInt16BE(0, 2); h.writeUInt32BE(streamId, 4); h.writeBigUInt64BE(BigInt(seq), 8); h.writeUInt32BE(length, 16);
  return h;
};
const seal = (channelId, type, streamId, seq, pt) => {
  const { key, salt } = keys(channelId);
  const h = header(type, 0, streamId, seq, pt.length);
  const nonce = Buffer.concat([salt, (() => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(seq)); return b; })()]);
  return Buffer.concat([h, c2.aesGcmSeal(key, nonce, pt, h)]);
};

const accepted = [];
function positive(name, description, channelId, streamId, payloadLength, plaintext) {
  const pt = payload(payloadLength);
  const wire = plaintext ? Buffer.concat([header(DATA, FLAG_PLAINTEXT, streamId, 0, pt.length), pt]) : seal(channelId, DATA, streamId, 0, pt);
  const k = keys(channelId);
  accepted.push({ name, description, channelId, keyHex: hex(k.key), saltHex: hex(k.salt), wireHex: hex(wire), flags: wire[1], plaintext, payloadHex: hex(pt), wireLength: wire.length });
}
positive('plaintextDataOnBulk0', 'A DATA record of 100 bytes on pal3/bulk/0 with FLAG_PLAINTEXT: wire length 120, no tag', BULK_0, 4, 100, true);
positive('plaintextDataOnBulk1', 'The same on pal3/bulk/1', BULK_1, 6, 100, true);
positive('plaintextEmptyPayload', 'An empty plaintext DATA record is 20 bytes', BULK_0, 8, 0, true);
positive('sealedDataOnBulk0', 'The same 100 bytes sealed with AES-256-GCM: wire length 136 with the 16-byte tag, flag 0x00', BULK_0, 4, 100, false);

const bulk = [BULK_0, BULK_1];
const rejected = [];
function negative(name, description, channelId, allow, wire, expectedError) {
  rejected.push({ name, description, channelId, receiverAllowsPlaintext: allow, wireHex: hex(wire), expectedError });
}
const h40 = (type, seq) => header(type, FLAG_PLAINTEXT, 4, seq, 40);
const body = payload(40);
negative('plaintextFlagOnAPing', 'FLAG_PLAINTEXT on a non-DATA record', BULK_0, true, Buffer.concat([h40(PING, 0), body]), 'E_PAL3_PLAINTEXT_FORBIDDEN');
negative('plaintextFlagOnTheControlChannel', 'FLAG_PLAINTEXT on pal3/ctl, which never allows it', CTL, false, Buffer.concat([h40(DATA, 0), body]), 'E_PAL3_PLAINTEXT_FORBIDDEN');
negative('plaintextFlagOnTheMediaChannel', 'FLAG_PLAINTEXT on pal3/media', MEDIA, false, Buffer.concat([h40(DATA, 0), body]), 'E_PAL3_PLAINTEXT_FORBIDDEN');
negative('plaintextFlagWithoutTheNegotiatedCapability', 'FLAG_PLAINTEXT DATA on pal3/bulk/0 although the capability was not negotiated', BULK_0, false, Buffer.concat([h40(DATA, 0), body]), 'E_PAL3_PLAINTEXT_FORBIDDEN');
negative('plaintextRecordWithATagAppended', 'A plaintext record whose wire length is 20 + payload_length + 16', BULK_0, true, Buffer.concat([h40(DATA, 0), body, Buffer.alloc(16)]), 'E_PAL3_LENGTH_MISMATCH');
negative('plaintextRecordShorterThanItsLength', 'A plaintext record that is shorter than 20 + payload_length', BULK_0, true, Buffer.concat([h40(DATA, 0), body.subarray(0, 39)]), 'E_PAL3_LENGTH_MISMATCH');
negative('plaintextRecordOutOfSequence', 'The channel_seq rules of 6.1 apply unchanged: sequence 5 when 0 is expected', BULK_0, true, Buffer.concat([h40(DATA, 5), body]), 'E_PAL3_SEQ_MISMATCH');
const sendSide = [
  ['sendPlaintextWithoutAllow', 'A sender that has not enabled plaintext records', BULK_0, false, DATA],
  ['sendPlaintextOnControlChannel', 'A sender asks for plaintext on pal3/ctl', CTL, true, DATA],
  ['sendPlaintextNonData', 'A sender asks for a plaintext PING', BULK_0, true, PING],
].map(([name, description, channelId, enabled, recordType]) => ({ name, description, channelId, enabled, recordType, expectedError: 'E_PAL3_PLAINTEXT_FORBIDDEN' }));

// Session gate (6.2): negotiated capabilities, carrier and the active path decide whether a sender may send plaintext records
// and whether a receiver still accepts them (3 s drain window after the path stops being direct).
const KEY = 'c2-key-update';
const BULK = 'c2-bulk-plaintext-record';
const DRAIN = 3000;
const directKinds = ['lan', 'direct_udp', 'stun_punch'];
const isDirect = (k) => directKinds.includes(k);
const gateScenarios = [
  ['directC2BothCapabilities', 'Both capabilities, carrier C2, direct UDP path', [KEY, BULK], 'c2', 'direct_udp', []],
  ['lanPath', 'The local network path is direct', [KEY, BULK], 'c2', 'lan', []],
  ['stunPunchPath', 'A hole-punched path is direct', [KEY, BULK], 'c2', 'stun_punch', []],
  ['withoutKeyUpdate', 'c2-bulk-plaintext-record without c2-key-update: always sealed', [BULK], 'c2', 'direct_udp', []],
  ['withoutBulkCapability', 'Only c2-key-update: always sealed', [KEY], 'c2', 'direct_udp', []],
  ['carrierC1', 'Carrier C1 never carries plaintext records', [KEY, BULK], 'c1', 'direct_udp', []],
  ['unknownPath', 'No path kind asserted: sealed', [KEY, BULK], 'c2', null, []],
  ['relayPath', 'A relayed path never carries plaintext records', [KEY, BULK], 'c2', 'buddy_relay', []],
  ['directThenRelay', 'The path leaves direct at t=1000 ms: the sender stops at once, the receiver drains until t=4000 ms', [KEY, BULK], 'c2', 'direct_udp',
    [{ atMs: 1000, setPath: 'buddy_relay' }]],
  ['relayThenDirect', 'A relayed session upgrades to a direct path at t=500 ms', [KEY, BULK], 'c2', 'buddy_relay', [{ atMs: 500, setPath: 'direct_udp' }]],
  ['directThenTurnThenDirect', 'Direct, then TURN at t=100, then direct again at t=2000: the drain window is cancelled', [KEY, BULK], 'c2', 'direct_udp',
    [{ atMs: 100, setPath: 'turn_relay' }, { atMs: 2000, setPath: 'direct_udp' }]],
];
const gate = gateScenarios.map(([name, description, caps, carrier, pathKind, changes]) => {
  const negotiated = caps.includes(BULK) && caps.includes(KEY) && carrier === 'c2';
  const times = [...new Set([0, ...changes.map((c) => c.atMs), 1500, 2999, 3999, 4000, 4001, 6000])].sort((a, b) => a - b);
  let path = pathKind;
  let recvUntil = 0;
  const samples = times.map((t) => {
    for (const c of changes.filter((x) => x.atMs === t)) {
      if (isDirect(path) && !isDirect(c.setPath)) recvUntil = t + DRAIN;
      else if (isDirect(c.setPath)) recvUntil = 0;
      path = c.setPath;
    }
    return { atMs: t, senderMayUsePlaintext: negotiated && isDirect(path), receiverAcceptsPlaintext: negotiated && (isDirect(path) || t < recvUntil) };
  });
  return { name, description, capabilities: caps, carrier, initialPathKind: pathKind, pathChanges: changes, drainWindowMs: DRAIN, samples };
});

// Stream rule (6.2 Receiver): plaintext DATA is delivered only on a stream the receiver opened for a block or batch read while
// plaintext is accepted; trailing data of a cancelled or finished read is discarded; every other plaintext record closes the session.
const streamScenarios = [
  ['blockReadOpenDirect', 'A block read the receiver opened, path direct: the plaintext DATA is accepted and Merkle-verified', 'blockRead', 'open', null, 0],
  ['batchReadOpenDirect', 'A batch read the receiver opened, path direct', 'batchRead', 'open', null, 0],
  ['blockReadOpenInsideDrainWindow', 'The path left direct at t=1000 ms; plaintext DATA in flight arrives at t=2000 ms', 'blockRead', 'open', { atMs: 1000, to: 'buddy_relay' }, 2000],
  ['blockReadOpenLastMillisecondOfDrainWindow', 'The same at t=3999 ms (the window is [1000, 4000))', 'blockRead', 'open', { atMs: 1000, to: 'buddy_relay' }, 3999],
  ['blockReadOpenAtEndOfDrainWindow', 'The same at t=4000 ms: the window has ended, the session closes', 'blockRead', 'open', { atMs: 1000, to: 'buddy_relay' }, 4000],
  ['plaintextOnAStreamNeverOpened', 'Plaintext DATA on a stream id the receiver never opened', 'none', 'unknown', null, 0],
  ['plaintextOnARequestStream', 'Plaintext DATA on a stream opened for an ordinary request (not a block or batch read)', 'rpcRequest', 'open', null, 0],
  ['plaintextOnARequestStreamInsideDrainWindow', 'The drain window does not make a request stream eligible', 'rpcRequest', 'open', { atMs: 1000, to: 'buddy_relay' }, 2000],
  ['trailingOnACancelledBlockStream', 'Plaintext DATA after the receiver cancelled its block read: discarded, the session stays open', 'blockRead', 'cancelled', null, 0],
  ['trailingOnAFinishedBlockStream', 'Plaintext DATA after a block read finished: discarded', 'blockRead', 'finished', null, 0],
  ['trailingOnAFinishedBatchStream', 'Plaintext DATA after a batch read finished: discarded', 'batchRead', 'finished', null, 0],
  ['trailingOnACancelledStreamInsideDrainWindow', 'Trailing plaintext DATA of a cancelled stream at t=2000 ms after the path left direct at t=1000 ms: discarded', 'blockRead', 'cancelled', { atMs: 1000, to: 'buddy_relay' }, 2000],
  ['trailingOnACancelledStreamAfterDrainWindow', 'The same at t=4000 ms: outside the drain window on a non-direct path the record closes the session', 'blockRead', 'cancelled', { atMs: 1000, to: 'buddy_relay' }, 4000],
  ['trailingOnAFinishedStreamAfterDrainWindow', 'A finished stream, the path left direct, t=4000 ms: closes the session', 'blockRead', 'finished', { atMs: 1000, to: 'buddy_relay' }, 4000],
];
const streamRule = streamScenarios.map(([name, description, stream, streamState, pathChange, arrivalMs]) => {
  const accepting = !pathChange || arrivalMs < pathChange.atMs + DRAIN;
  const verified = stream === 'blockRead' || stream === 'batchRead';
  let expected;
  if (!accepting) expected = { outcome: 'closed', error: 'E_PAL3_PLAINTEXT_FORBIDDEN' };
  else if (verified && streamState === 'open') expected = { outcome: 'delivered' };
  else if (verified) expected = { outcome: 'discarded' };
  else expected = { outcome: 'closed', error: 'E_PAL3_PLAINTEXT_FORBIDDEN' };
  return { name, description, stream, streamState, pathChange, arrivalMs, drainWindowMs: DRAIN, expected };
});

const doc = {
  specVersion: '0.7.0',
  section: '6.2',
  description: 'Plaintext bulk records: FLAG_PLAINTEXT (0x80) DATA records on pal3/bulk/0..1, their wire form, the AES-256-GCM sealed record for comparison (keys from prkHex by the 5.2 key schedule), the record-layer rejections, and the session gate (capabilities, carrier, path kind, 3 s drain window).',
  generatedBy: 'bin/generate-v0.6-plaintext-record-vectors.mjs',
  prkHex: hex(prk),
  epoch: 0,
  direction: 'i2r',
  flagPlaintext: FLAG_PLAINTEXT,
  recordTypeData: DATA,
  bulkChannelIds: bulk,
  directPathKinds: directKinds,
  records: accepted,
  rejected,
  sendSideRejected: sendSide,
  gate,
  streamRule,
};
writeFileSync(out, `${JSON.stringify(doc, null, 2)}\n`);
console.log(`wrote ${out}: ${accepted.length} records, ${rejected.length} rejected, ${gate.length} gate scenarios, ${streamRule.length} stream rule scenarios`);

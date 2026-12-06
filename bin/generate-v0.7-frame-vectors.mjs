// Generates test-vectors/v3/pal3-v0.7-frame-vectors.json (spec 6.3, FRAME records) with Pal3FrameChannel of @hn2/protocol/pal3.
// Run: node bin/generate-v0.7-frame-vectors.mjs --pal-core <path to the hn2/pal-core checkout> [--out <file>]
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { palCoreArg } from './cnsa2-reference.mjs';

const { palCore, out: outArg } = palCoreArg('node bin/generate-v0.7-frame-vectors.mjs --pal-core <path> [--out <file>]');
const out = outArg || resolve(dirname(fileURLToPath(import.meta.url)), '../test-vectors/v3/pal3-v0.7-frame-vectors.json');
const p3 = await import(pathToFileURL(resolve(palCore, 'packages/protocol/lib/pal3/index.js')).href);
const { Pal3FrameChannel, RECORD_TYPE, CHANNEL_ID, FRAME_FLAG_CONT, decodeRecordHeader } = p3;

const prk = Buffer.alloc(48, 0x42);
const CHANNEL = CHANNEL_ID.BULK_0;
const pattern = (n, seed) => Buffer.from(Array.from({ length: n }, (_, i) => (i * 7 + seed) & 0xff));
const sha384 = (b) => createHash('sha384').update(b).digest('hex');
const mkSender = () => new Pal3FrameChannel({ channelId: CHANNEL, isInitiator: true, prk });
const mkReceiver = () => new Pal3FrameChannel({ channelId: CHANNEL, isInitiator: false, prk });
const first = (kind, total, data) => { const h = Buffer.alloc(5); h.writeUInt8(kind, 0); h.writeUInt32BE(total, 1); return Buffer.concat([h, data]); };

const sealCases = [
  ['empty', 0x00, 0, 0, 0],
  ['small', 0x91, 7, 5, 1],
  ['oneRecordMax', 0x13, 1, 65531, 2],
  ['twoRecordsMin', 0x13, 1, 65532, 3],
  ['merkleBlock256KiB', 0x13, 99, 262144, 4],
  ['maxFrame1MiB', 0xff, 4294967295, 1048576, 5],
].map(([name, kind, streamId, length, seed]) => {
  const payload = pattern(length, seed);
  const recs = mkSender().seal(kind, streamId, payload);
  const rx = mkReceiver();
  let got = null;
  for (const r of recs) got = rx.open(Buffer.from(r));
  if (!got || got.kind !== kind || got.streamId !== streamId || !got.payload.equals(payload)) throw new Error(`${name}: round trip failed`);
  const c = { name, kind, streamId, payloadLength: length, patternSeed: seed, records: recs.map((r) => { const h = decodeRecordHeader(r); return { flags: h.flags, plaintextLength: h.payloadLength, wireSha384Hex: sha384(r) }; }) };
  if (recs.length === 1 && length <= 256) c.wireHex = recs[0].toString('hex');
  return c;
});

// Hostile record sequences. Records are sealed with the real keys, then the receiver is run; the plaintexts are listed so a validator
// can apply the rules to them without the AEAD.
const plain = (r) => Buffer.concat([Buffer.from(r.prefixHex ?? '', 'hex'), pattern(r.patternLength ?? 0, r.patternSeed ?? 0)]);
const hostile = (name, records, expectError) => {
  const tx = mkSender();
  const rx = mkReceiver();
  const wires = records.map((r) => tx.protector.seal({ type: RECORD_TYPE.FRAME, streamId: r.streamId, flags: r.flags, payload: plain(r) }));
  let error = null;
  let at = -1;
  const frames = [];
  for (let i = 0; i < wires.length && !error; i++) {
    try { const f = rx.open(wires[i]); if (f) frames.push({ kind: f.kind, streamId: f.streamId, payloadLength: f.payload.length }); } catch (e) { error = e.code; at = i; }
  }
  if ((error ?? null) !== (expectError ?? null)) throw new Error(`${name}: expected ${expectError}, got ${error}`);
  return { name, records, ...(error ? { error, atRecord: at } : { frames }) };
};
const hdr5 = (kind, total) => first(kind, total, Buffer.alloc(0)).toString('hex');
const fullFirst = (kind, total, streamId, flags = 0) => ({ streamId, flags, prefixHex: hdr5(kind, total), patternLength: 65531, patternSeed: 9 });
const small = (streamId, flags, hex) => ({ streamId, flags, prefixHex: hex });
const pat = (streamId, flags, length, seed = 1, prefixHex = '') => ({ streamId, flags, prefixHex, patternLength: length, patternSeed: seed });
const reassembly = [
  hostile('interleavedStreamsBothComplete', [fullFirst(1, 70000, 10), small(20, 0, hdr5(2, 3) + '616263'), pat(10, FRAME_FLAG_CONT, 70000 - 65531, 9)], null),
  hostile('continuationWithoutOpenFrame', [small(1, FRAME_FLAG_CONT, '00000000')], 'E_PAL3_FRAME_INVALID'),
  hostile('firstRecordOnOpenStream', [fullFirst(1, 70000, 1), small(1, 0, hdr5(1, 0))], 'E_PAL3_FRAME_INVALID'),
  hostile('declaredTotalAboveTheLimit', [small(1, 0, hdr5(1, 1048577))], 'E_PAL3_FRAME_TOO_LARGE'),
  hostile('firstRecordShorterThanItsHeader', [small(1, 0, '01000000')], 'E_PAL3_FRAME_INVALID'),
  hostile('nonFinalRecordNotFull', [pat(1, 0, 100, 1, hdr5(1, 70000))], 'E_PAL3_FRAME_INVALID'),
  hostile('dataLongerThanDeclared', [pat(1, 0, 20, 1, hdr5(1, 10))], 'E_PAL3_FRAME_INVALID'),
  hostile('finalContinuationTooLong', [fullFirst(1, 65531 + 10, 1), pat(1, FRAME_FLAG_CONT, 11)], 'E_PAL3_FRAME_INVALID'),
  hostile('finalContinuationTooShort', [fullFirst(1, 65531 + 10, 1), pat(1, FRAME_FLAG_CONT, 9)], 'E_PAL3_FRAME_INVALID'),
  hostile('unknownFlagBit', [small(1, 0x02, hdr5(1, 0))], 'E_PAL3_FRAME_INVALID'),
  hostile('ninthOpenFrame', Array.from({ length: 9 }, (_, s) => fullFirst(1, 70000, s)), 'E_PAL3_FRAME_LIMIT'),
];

const doc = {
  specVersion: '0.7.2',
  section: '6.3',
  note: 'FRAME records (type 0x1E). Keys: channel 2 (pal3/bulk/0), initiator to responder, epoch 0, from prk with the labels of 5.2. payload byte i = (i * 7 + patternSeed) mod 256. Records are listed in channel_seq order starting at 0. A first record is kind(u8) || total_length(u32be) || data, flags 0; a continuation has flag 0x01 and data only. Every non-final record carries the maximum (65,536 plaintext bytes). reassembly[] lists records sealed in sequence, each with plaintext = prefixHex || pattern(patternLength, patternSeed); the receiver stops at the first error.',
  limits: { maxRecordPayload: 65536, maxFramePayload: 1048576, maxOpenFrames: 8 },
  prkHex: prk.toString('hex'),
  channelId: CHANNEL,
  direction: 'i2r',
  epoch: 0,
  seal: sealCases,
  reassembly,
};
writeFileSync(out, `${JSON.stringify(doc, null, 2)}\n`);

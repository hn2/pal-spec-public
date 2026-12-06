// Generates test-vectors/v3/pal3-v0.6-hardening-vectors.json (spec section 11.2 items 1, 3, 4, 5, 7).
// Run: node bin/generate-v0.6-hardening-vectors.mjs --pal-core <path to the hn2/pal-core checkout> [--out <file>]
// Nothing random reaches the file: reassembly scenarios use fixed frames and message ids, the clock is a scenario input, the
// ML-KEM-1024 keys come from fixed seeds. URI and reassembly decisions come from pal-core (carrier.js); the ML-KEM-1024 input
// checks run through @hn2/protocol/crypto; the credit and range decisions (item 4) are the spec rules applied to the cases, because
// a 0.7.0 responder session needs the handshake of pal-core, which this generator does not use.
import { writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadCnsa2, palCoreArg } from './cnsa2-reference.mjs';

const { palCore, out: outArg } = palCoreArg('node bin/generate-v0.6-hardening-vectors.mjs --pal-core <path> [--out <file>]');
const out = outArg || resolve(dirname(fileURLToPath(import.meta.url)), '../test-vectors/v3/pal3-v0.6-hardening-vectors.json');
const { crypto: c, kemKeyPair, signKeyPair, sign, lib, hex } = await loadCnsa2(palCore);
const carrier = await lib('pal3/carrier.js');
const { MAX_DATA_PAYLOAD } = await lib('pal3/records.js');

const code = (fn) => { try { return { value: fn() }; } catch (err) { return { error: /^(E_[A-Z0-9_]+)/.exec(err.message)?.[1] ?? err.code ?? err.message }; } };

// --- item 5: URI validation ---------------------------------------------------------------------------------------------
const uriInputs = [
  ['plainHandle', 'pal://@alice'],
  ['handleShareAndPath', 'pal://@alice/share1/docs/a.txt'],
  ['handleWithoutAt', 'pal://alice/share1'],
  ['byteRange', 'pal://@alice/share1/a.bin?range=0-1023'],
  ['openEndedRange', 'pal://@alice/share1/a.bin?range=10-'],
  ['encodedSpaceIsKept', 'pal://@alice/share1/my%20file.txt'],
  ['encodedSlashInSegment', 'pal://@alice/share1/a%2Fb'],
  ['encodedBackslash', 'pal://@alice/share1/a%5Cb'],
  ['encodedColon', 'pal://@alice/share1/a%3Ab'],
  ['plainDotDot', 'pal://@alice/share1/../secret'],
  ['encodedDotDot', 'pal://@alice/share1/%2e%2e/secret'],
  ['encodedDot', 'pal://@alice/share1/%2e/a'],
  ['encodedNul', 'pal://@alice/share1/a%00b'],
  ['encodedNewline', 'pal://@alice/share1/a%0Ab'],
  ['encodedDel', 'pal://@alice/share1/a%7Fb'],
  ['encodedSlashInHandle', 'pal://%40al%2Fice/share1'],
  ['malformedPercentEncoding', 'pal://@alice/share1/%E0%A4%A'],
  ['missingHandle', 'pal://'],
  ['wrongScheme', 'http://@alice/share1'],
  ['reversedRange', 'pal://@alice/share1/a.bin?range=9-3'],
];
const uri = uriInputs.map(([name, input]) => {
  const r = code(() => carrier.parsePalUri(input));
  if (r.error) return { name, input, expectedError: r.error };
  const { scheme, handle, shareId, filePath, range } = r.value;
  return { name, input, expected: { scheme, handle, shareId, filePath, range } };
});

// --- items 1 and 7: ML-KEM-1024 input checks ----------------------------------------------------------------------------
// ek = 1536 bytes of 12-bit coefficients (each below q = 3329) || 32-byte rho. Only the first 1536 bytes are checked.
const KEM_SEED = Buffer.concat([c.hash('pal3-vector-hardening-kem-1'), c.hash('pal3-vector-hardening-kem-2')]).subarray(0, 64);
const kem = c.kemKeyPair(KEM_SEED);
const modulusModel = (ek) => {
  for (let i = 0; i < 1536; i += 3) {
    if ((ek[i] | ((ek[i + 1] & 0x0f) << 8)) >= 3329 || ((ek[i + 1] >> 4) | (ek[i + 2] << 4)) >= 3329) return false;
  }
  return true;
};
const withCoefficient = (i, lo, hi) => { const pk = Buffer.from(kem.publicKey); pk[i] = lo; pk[i + 1] = (pk[i + 1] & 0xf0) | hi; return pk; };
const kemInputs = [
  ['reducedKey', Buffer.from(kem.publicKey)],
  ['firstCoefficient4095', withCoefficient(0, 0xff, 0x0f)],
  ['firstCoefficient3329', withCoefficient(0, 0x01, 0x0d)],
  ['firstCoefficient3328', withCoefficient(0, 0x00, 0x0d)],
  ['lastCoefficientOfTheVector4095', (() => { const pk = Buffer.from(kem.publicKey); const i = 1536 - 3; pk[i + 1] = (pk[i + 1] & 0x0f) | 0xf0; pk[i + 2] = 0xff; return pk; })()],
  ['rhoAllOnesIsNotChecked', (() => { const pk = Buffer.from(kem.publicKey); pk.fill(0xff, 1536); return pk; })()],
];
const kemCases = kemInputs.map(([name, pk]) => {
  const r = code(() => c.encapsulate(pk));
  const decision = r.error ? 'rejected' : 'accepted';
  if (decision !== (modulusModel(pk) ? 'accepted' : 'rejected') || (r.error && r.error !== 'E_PAL3_KEM_INVALID_KEY')) throw new Error(`module and modulus model disagree: ${name} ${r.error}`);
  return { name, encapsulationKeyHex: hex(pk), decision, ...(r.error ? { expectedError: r.error } : {}) };
});
// Wrong lengths are rejected before use, never padded or truncated.
const lengthRule = { encapsulationKey: 1568, ciphertext: 1568, dsaPublicKey: 2592 };
const sealedByKem = c.encapsulate(kem.publicKey);
const goodSig = sign(Buffer.from('m'), signKeyPair('hardening').secretKey, 'ctx');
const lengthCases = [];
for (const [name, kind, length] of [
  ['ekExact', 'encapsulationKey', 1568], ['ekOneShort', 'encapsulationKey', 1567], ['ekOneLong', 'encapsulationKey', 1569], ['ekEmpty', 'encapsulationKey', 0],
  ['ctExact', 'ciphertext', 1568], ['ctOneShort', 'ciphertext', 1567], ['ctOneLong', 'ciphertext', 1569],
  ['pkExact', 'dsaPublicKey', 2592], ['pkOneShort', 'dsaPublicKey', 2591], ['pkOneLong', 'dsaPublicKey', 2593], ['pkOldMldsa65Size', 'dsaPublicKey', 1952],
]) {
  const decision = length === lengthRule[kind] ? 'accepted' : 'rejected';
  let got;
  if (kind === 'encapsulationKey') got = code(() => c.encapsulate(length === 1568 ? kem.publicKey : Buffer.alloc(length, 1))).error ? 'rejected' : 'accepted';
  else if (kind === 'ciphertext') got = code(() => c.decapsulate(length === 1568 ? sealedByKem.ciphertext : Buffer.alloc(length, 1), KEM_SEED)).error ? 'rejected' : 'accepted';
  else {
    const dsa = signKeyPair('hardening');
    got = c.verify(goodSig, Buffer.from('m'), length === 2592 ? dsa.publicKey : Buffer.alloc(length, 1), 'ctx') ? 'accepted' : 'rejected';
  }
  if (got !== decision) throw new Error(`module answered ${got}, not ${decision}: ${name}`);
  lengthCases.push({ name, kind, length, decision });
}
const mlkem = {
  rule: 'every 12-bit coefficient of the first 1536 bytes must be below 3329 (E_PAL3_KEM_INVALID_KEY); the last 32 bytes (rho) are not checked',
  kemSeedHex: hex(KEM_SEED),
  cases: kemCases,
  lengths: { rule: 'ML-KEM-1024 encapsulation key 1568 bytes, ciphertext 1568 bytes, ML-DSA-87 public key 2592 bytes; any other length is rejected', cases: lengthCases },
};

// --- item 3: datagram reassembly ----------------------------------------------------------------------------------------
const MAX = 1200;
const frame = (len, fill) => Buffer.alloc(len, fill);
const clock = { t: 0 };
const mk = () => new carrier.Pal3DatagramFragmenter({ now: () => clock.t });
const split = (len, fill, messageId) => new carrier.Pal3DatagramFragmenter().fragment(frame(len, fill), messageId).map(hex);
function scenario(name, description, steps) {
  const f = mk();
  clock.t = 0;
  const recorded = steps.map((s) => {
    clock.t = s.atMs;
    const r = code(() => f.acceptPacket(Buffer.from(s.packetHex, 'hex'), s.source, s.group ?? s.source));
    const step = { atMs: s.atMs, source: s.source, ...(s.group ? { group: s.group } : {}), packetHex: s.packetHex };
    if (r.error) return { ...step, expectedError: r.error };
    return { ...step, expected: r.value ? { complete: true, frameHex: hex(r.value) } : { complete: false } };
  });
  return { name, description, steps: recorded };
}
const three = split(MAX * 2 + 100, 0x31, 0x1001);
const two = split(MAX + 10, 0x32, 0x2002);
const conflicting = (pktHex) => { const b = Buffer.from(pktHex, 'hex'); b[b.length - 1] ^= 0xff; return hex(b); };
const rewriteTotal = (pktHex, total) => { const b = Buffer.from(pktHex, 'hex'); b.writeUInt16BE(total, 6); return hex(b); };
const hdr = (id, idx, total, payload) => { const b = Buffer.alloc(8 + payload.length); b.writeUInt32BE(id, 0); b.writeUInt16BE(idx, 4); b.writeUInt16BE(total, 6); payload.copy(b, 8); return hex(b); };
const first = (id, n) => hdr(id, 0, 2, frame(MAX, n & 0xff));
const reassembly = [
  scenario('fragmentsInAnyOrderComplete', 'Three fragments arrive as 2, 0, 1; the frame is returned with the last one', [
    { atMs: 0, source: 'a', packetHex: three[2] }, { atMs: 1, source: 'a', packetHex: three[0] }, { atMs: 2, source: 'a', packetHex: three[1] }]),
  scenario('singleFragmentFrameNeedsNoState', 'total = 1 is returned at once', [
    { atMs: 0, source: 'a', packetHex: split(100, 0x33, 0x3003)[0] }]),
  scenario('identicalRetransmissionIsHarmless', 'The same fragment twice changes nothing', [
    { atMs: 0, source: 'a', packetHex: two[0] }, { atMs: 1, source: 'a', packetHex: two[0] }, { atMs: 2, source: 'a', packetHex: two[1] }]),
  scenario('conflictingDuplicateDropsTheMessage', 'First write wins; a different payload for the same index drops the whole message, so the late fragment starts a new entry', [
    { atMs: 0, source: 'a', packetHex: two[0] }, { atMs: 1, source: 'a', packetHex: conflicting(two[0]) }, { atMs: 2, source: 'a', packetHex: two[1] }]),
  scenario('inconsistentTotalDropsOnlyThatPacket', 'A packet with another total for the same message_id is refused and the legitimate message still completes', [
    { atMs: 0, source: 'a', packetHex: three[0] }, { atMs: 1, source: 'a', packetHex: rewriteTotal(three[1], 4) },
    { atMs: 2, source: 'a', packetHex: three[1] }, { atMs: 3, source: 'a', packetHex: three[2] }]),
  scenario('nonFinalFragmentMustBeFullSize', 'A short fragment that is not the last is refused', [
    { atMs: 0, source: 'a', packetHex: hdr(0x4004, 0, 2, frame(MAX - 1, 0x34)) }]),
  scenario('fragmentLargerThanTheLimitIsRefused', 'A final fragment above 1200 bytes is refused', [
    { atMs: 0, source: 'a', packetHex: hdr(0x4005, 1, 2, frame(MAX + 1, 0x35)) }]),
  scenario('indexNotBelowTotalIsRefused', 'idx = total', [{ atMs: 0, source: 'a', packetHex: hdr(0x4006, 2, 2, frame(10, 1)) }]),
  scenario('totalZeroIsRefused', 'total = 0', [{ atMs: 0, source: 'a', packetHex: hdr(0x4007, 0, 0, frame(10, 1)) }]),
  scenario('totalAboveSixtyFourIsRefused', 'total = 65', [{ atMs: 0, source: 'a', packetHex: hdr(0x4008, 0, 65, frame(MAX, 1)) }]),
  scenario('packetShorterThanTheHeaderIsRefused', '7 bytes', [{ atMs: 0, source: 'a', packetHex: '00112233445566' }]),
  scenario('entryExpiresAfterFiveSeconds', 'The second fragment arrives 5000 ms after the first: the first is gone and the second starts a new, incomplete entry', [
    { atMs: 0, source: 'a', packetHex: two[0] }, { atMs: 5000, source: 'a', packetHex: two[1] }]),
  scenario('entryStillLivesJustBeforeFiveSeconds', '4999 ms', [
    { atMs: 0, source: 'a', packetHex: two[0] }, { atMs: 4999, source: 'a', packetHex: two[1] }]),
  scenario('sourcesNeverMixFragments', 'The same message_id from another source with another payload is a different message, not a conflict', [
    { atMs: 0, source: 'a', packetHex: two[0] }, { atMs: 1, source: 'b', packetHex: conflicting(two[0]) },
    { atMs: 2, source: 'a', packetHex: two[1] }]),
  scenario('perSourceCapOfSixteenEvictsTheOldest', 'Seventeen incomplete messages from one source evict the first one: the second message still completes, and the late fragment of the first one only starts a new incomplete entry', [
    ...Array.from({ length: 17 }, (_, i) => ({ atMs: i, source: 'a', packetHex: first(0x5000 + i, i) })),
    { atMs: 20, source: 'a', packetHex: hdr(0x5001, 1, 2, frame(5, 1)) },
    { atMs: 21, source: 'a', packetHex: hdr(0x5000, 1, 2, frame(5, 0)) }]),
  scenario('globalCapOf128EvictsTheOldest', '129 incomplete messages from 129 sources: the first one was evicted, the last one completes', [
    ...Array.from({ length: 129 }, (_, i) => ({ atMs: i, source: `s${i}`, group: `g${i}`, packetHex: first(0x6000 + i, i) })),
    { atMs: 200, source: 's0', group: 'g0', packetHex: hdr(0x6000, 1, 2, frame(5, 0)) },
    { atMs: 201, source: 's128', group: 'g128', packetHex: hdr(0x6000 + 128, 1, 2, frame(5, 128)) }]),
];

// --- item 4: peer credit is clamped to 16 MiB; block ranges are validated -------------------------------------------------
const MiB = 1024 * 1024;
const BLOCK = 262144;
const MAX_CREDIT = 16 * MiB;
const bigFile = 40 * MiB;
const creditRun = (fileBytes, requestCredit, grants) => {
  const totalBlocks = Math.ceil(fileBytes / BLOCK);
  let left = Math.max(0, Math.min(MAX_CREDIT, Math.floor(requestCredit)));
  let blocks = 0;
  const sent = [];
  const pump = () => { const n = Math.min(Math.floor(left / BLOCK), totalBlocks - blocks); blocks += n; left -= n * BLOCK; sent.push(Math.min(blocks * BLOCK, fileBytes)); };
  pump();
  for (const g of grants) { left = Math.min(MAX_CREDIT, left + Math.max(0, g)); pump(); }
  return sent;
};
const creditScenarios = [
  ['oneMebibyte', 'The requester grants 1 MiB: the responder stops after 1 MiB', 1 * MiB, []],
  ['sixteenMebibytes', 'A grant of exactly 16 MiB', 16 * MiB, []],
  ['sixtyFourMebibytesIsClampedToSixteen', 'A grant of 64 MiB is clamped to 16 MiB', 64 * MiB, []],
  ['noCreditSendsNothing', 'A grant of 0: nothing is sent until CREDIT arrives', 0, []],
  ['negativeCreditIsZero', 'A negative grant is clamped to 0', -5, []],
  ['creditMessagesAddCredit', 'A grant of 1 MiB, then CREDIT of 1 MiB and of 2 MiB', 1 * MiB, [1 * MiB, 2 * MiB]],
  ['aCreditMessageIsClampedToSixteen', 'A grant of 0, then CREDIT of 1 GiB: at most 16 MiB are sent', 0, [1024 * MiB]],
  ['creditBelowOneBlock', 'A grant of 100000 bytes is less than one 256 KiB block: a block is sent whole, so nothing is sent', 100000, []],
  ['creditOfOneAndAHalfBlocks', 'A grant of 393216 bytes: one whole block is sent', 393216, []],
  ['creditBelowOneBlockThenTopUp', 'A grant of 100000 bytes, then CREDIT of 162144 bytes: together exactly one block', 100000, [162144]],
];
const credit = creditScenarios.map(([name, description, requestCredit, creditMessages]) => (
  { name, description, fileBytes: bigFile, requestCredit, creditMessages, sentBytesAfterEachStep: creditRun(bigFile, requestCredit, creditMessages) }));
const smallFile = 3 * BLOCK - 100;
const rangeCases = [
  ['wholeFile', 'Blocks 0 to 2 of a 3-block file', 0, 2],
  ['lastBlockOnly', 'Block 2 only', 2, 2],
  ['endBeyondTheLastBlock', 'endBlock 3 in a 3-block file', 0, 3],
  ['startBeyondTheLastBlock', 'startBlock 3', 3, 3],
  ['endBeforeStart', 'endBlock 1 before startBlock 2', 2, 1],
  ['negativeStart', 'startBlock -1', -1, 1],
  ['fractionalStart', 'startBlock 0.5', 0.5, 1],
  ['textStart', 'startBlock "0"', '0', 1],
];
const ranges = rangeCases.map(([name, description, startBlock, endBlock]) => {
  const valid = Number.isInteger(startBlock) && Number.isInteger(endBlock) && startBlock >= 0 && startBlock <= endBlock && endBlock < 3;
  const dataBytes = valid ? Math.min(smallFile, (endBlock + 1) * BLOCK) - startBlock * BLOCK : 0;
  return { name, description, fileBytes: smallFile, blockCount: 3, startBlock, endBlock, expected: valid ? { decision: 'accepted', dataBytes } : { error: 'E_PAL3_INVALID_RANGE', dataBytes: 0 } };
});

const doc = {
  specVersion: '0.7.0',
  section: '11.2',
  description: 'Hardening invariants that are decisions on bytes: pal:// URI validation (item 5), the ML-KEM-1024 input checks (item 1: exact lengths of the encapsulation key, ciphertext and ML-DSA-87 public key; item 7: the FIPS 203 modulus check of encapsulation keys), datagram reassembly (item 3), peer credit and block ranges (item 4).',
  generatedBy: 'bin/generate-v0.6-hardening-vectors.mjs',
  limits: { maxPeerCreditBytes: MAX_CREDIT, dataRecordBytes: MAX_DATA_PAYLOAD, blockBytes: BLOCK, maxPayloadBytes: MAX, maxFragmentsPerMessage: 64, perSourceMessages: 16, globalMessages: 128, expiryMs: 5000 },
  uri,
  mlkem,
  reassembly,
  credit,
  ranges,
};
writeFileSync(out, `${JSON.stringify(doc, null, 2)}\n`);
console.log(`wrote ${out}: ${uri.length} uri, ${kemCases.length} mlkem, ${lengthCases.length} lengths, ${reassembly.length} reassembly scenarios, ${credit.length} credit, ${ranges.length} ranges`);

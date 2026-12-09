// Generates test-vectors/v3/pal3-v0.7-sas-vectors.json (spec section 10 item 5, Quick Drop SAS, and 5.2, Handshake SAS) with @hn2/protocol/crypto.
// Run: node bin/generate-v0.6-sas-vectors.mjs --pal-core <path to the hn2/pal-core checkout> [--out <file>]
// The exporter secret is the one of pal3-v0.7-beacon-vectors.json (0x33 * 32). sender_pk and receiver_pk are the 48-byte identity
// digests (4.4) of the test identities "A" and "B" of bin/cnsa2-reference.mjs, the roots are fixed SHA-384 values.
import { resolve } from 'node:path';
import { loadCnsa2, palCoreArg } from './cnsa2-reference.mjs';
import { hex, unhex, vectorDir, writeVector } from './handshake-common.mjs';

const { palCore, out } = palCoreArg('node bin/generate-v0.6-sas-vectors.mjs --pal-core <path> [--out <file>]');
const x = await loadCnsa2(palCore);
const c = x.crypto;

// 5.2, the 64-word list (index 0 first).
const WORDLIST = [
  'amber', 'anchor', 'apollo', 'atlas', 'aurora', 'beacon', 'bison', 'breeze',
  'canyon', 'cedar', 'cobalt', 'comet', 'coral', 'cosmos', 'crystal', 'cypress',
  'delta', 'dolphin', 'dragon', 'dune', 'eagle', 'echo', 'ember', 'emerald',
  'falcon', 'fjord', 'flint', 'forest', 'frost', 'galaxy', 'garnet', 'glacier',
  'granite', 'harbor', 'horizon', 'husky', 'indigo', 'island', 'ivory', 'jade',
  'jasper', 'juniper', 'kestrel', 'lagoon', 'lantern', 'laurel', 'legend', 'lotus',
  'magnet', 'maple', 'marble', 'meadow', 'mercury', 'meteor', 'mirage', 'monarch',
  'nebula', 'nectar', 'nimbus', 'nomad', 'obsidian', 'ocean', 'olive', 'onyx',
];

const exporterSecretHex = '33'.repeat(32);
const senderPkHex = hex(x.identity('A').identityDigest);
const receiverPkHex = hex(x.identity('B').identityDigest);
const rootHex = hex(c.hash('pal3-vector-sas-root-file'));
const otherRootHex = hex(c.hash('pal3-vector-sas-root-share'));

const commitmentOf = (nonce) => c.hash('pal3-sas-commit-v1', nonce);
const lp = (b) => { const n = Buffer.alloc(4); n.writeUInt32BE(b.length); return Buffer.concat([n, b]); };
// 10 item 5, with the error rules of that item: lengths first, then the commitment.
function quickDrop(i) {
  const exporter = unhex(i.exporterSecretHex);
  const commitment = unhex(i.commitmentHex);
  const nonceS = unhex(i.nonceSHex);
  const nonceR = unhex(i.nonceRHex);
  if (exporter.length !== 32 || commitment.length !== 48 || nonceS.length !== 32 || nonceR.length !== 32) return { error: 'E_PAL3_SAS_INVALID' };
  if (!commitmentOf(nonceS).equals(commitment)) return { error: 'E_PAL3_SAS_COMMITMENT_MISMATCH' };
  const info = Buffer.concat([lp(unhex(i.senderPkHex)), lp(unhex(i.receiverPkHex)), lp(unhex(i.rootHex)), lp(unhex(i.offerIdHex)), nonceS, nonceR]);
  const okm = c.hkdf(exporter, 'pal3-sas-v1', info, 8);
  return { sas: (okm.readBigUInt64BE(0) % 10n ** 8n).toString().padStart(8, '0') };
}
const nonceS = Buffer.alloc(32, 0x5a);
const base = {
  exporterSecretHex, senderPkHex, receiverPkHex, rootHex, offerIdHex: '0f0e0d0c0b0a09080706050403020100',
  nonceSHex: hex(nonceS), nonceRHex: hex(Buffer.alloc(32, 0xa5)),
};
const full = (i) => ({ ...i, commitmentHex: hex(commitmentOf(unhex(i.nonceSHex))) });
const positive = (description, i, extra = {}) => {
  const input = full(i);
  const r = quickDrop(input);
  if (r.error) throw new Error(`${description}: ${r.error}`);
  return { description, ...input, ...extra, expectedSas: r.sas };
};
const negative = (description, input, expectedError) => {
  const r = quickDrop(input);
  if (r.error !== expectedError) throw new Error(`${description}: got ${r.error ?? r.sas}, not ${expectedError}`);
  return { description, ...input, expectedError };
};

let zeroNonceR;
for (let i = 0; ; i++) {
  const n = Buffer.alloc(32, 0xc3);
  n.writeUInt32BE(i, 28);
  if (quickDrop(full({ ...base, nonceRHex: hex(n) })).sas.startsWith('000')) { zeroNonceR = n; break; }
}

function handshakeSas(exporter) {
  if (exporter.length !== 32) return { error: 'E_PAL3_HANDSHAKE_INVALID' };
  const okm = c.hkdf(exporter, 'pal3-handshake-sas-v1', 'sas', 16);
  const words = [0, 1, 2, 3].map((i) => WORDLIST[okm[8 + i] & 0x3f]);
  return { digits: (okm.readBigUInt64BE(0) % 10n ** 8n).toString().padStart(8, '0'), words, phrase: words.join('-') };
}
const handshakeCase = (description, exporter) => {
  const s = handshakeSas(exporter);
  return { description, exporterSecretHex: hex(exporter), expectedDigits: s.digits, expectedWords: s.words, expectedPhrase: s.phrase };
};
let zeroDigits;
for (let i = 0; ; i++) {
  const secret = Buffer.alloc(32, 0x71);
  secret.writeUInt32BE(i, 28);
  if (handshakeSas(secret).digits.startsWith('000')) { zeroDigits = secret; break; }
}
const handshakeSasRejected = [31, 33, 0].map((n) => {
  if (handshakeSas(Buffer.alloc(n, 1)).error !== 'E_PAL3_HANDSHAKE_INVALID') throw new Error('length rule');
  return { description: `The exporter secret is ${n} bytes instead of 32`, exporterSecretHex: '01'.repeat(n), expectedError: 'E_PAL3_HANDSHAKE_INVALID' };
});

const baseline = positive('Baseline: sender A, receiver B (48-byte identity digests), 8 digits', base);
const quickDropSas = [
  baseline,
  positive('Another root and offer: the code is bound to the offer', { ...base, rootHex: otherRootHex, offerIdHex: 'f0e0d0c0b0a090807060504030201000' }, { mustDifferFromCase: 0 }),
  positive('Leading zeros are kept: the code always has 8 digits', { ...base, nonceRHex: hex(zeroNonceR) }),
  positive('Swapped roles: the receiver acting as sender (sender_pk and receiver_pk exchanged) gets a different code', { ...base, senderPkHex: receiverPkHex, receiverPkHex: senderPkHex }, { mustDifferFromCase: 0 }),
  positive('A man in the middle holds a session with another exporter secret and gets a different code', { ...base, exporterSecretHex: '44'.repeat(32) }, { mustDifferFromCase: 0 }),
];
for (const q of quickDropSas) if (q.mustDifferFromCase !== undefined && q.expectedSas === baseline.expectedSas) throw new Error('a case that must differ equals the baseline');

writeVector(out || resolve(vectorDir, 'pal3-v0.7-sas-vectors.json'), {
  specVersion: '0.7.0',
  section: '10 item 5, Quick Drop SAS (commit-then-reveal); 5.2, Handshake SAS',
  description: 'SAS = HKDF-SHA-384(ikm = exporter_secret, salt = "pal3-sas-v1", info = lp(sender_pk) || lp(receiver_pk) || lp(root) || lp(offer_id) || nonce_S || nonce_R, 8 bytes) read as a big-endian u64, mod 10^8, printed as 8 digits with leading zeros. lp is a u32be length prefix. All inputs are byte strings given in hex (sender_pk and receiver_pk are the 48-byte identity digests of 4.4, root is the 48-byte SHA-384 root, offer_id is 16 bytes). commitment = SHA-384("pal3-sas-commit-v1" || nonce_S) and the revealed nonce_S must match it before a code is computed. handshakeSas: okm = HKDF-SHA-384(ikm = exporter_secret_0, salt = "pal3-handshake-sas-v1", info = "sas", 16 bytes); digits = u64be(okm[0..8]) mod 10^8 printed as 8 digits with leading zeros; word i (0..3) = wordlist[okm[8 + i] & 0x3f]; the phrase joins the four words with "-".',
  wordlist: WORDLIST,
  quickDropSas,
  handshakeSas: [
    handshakeCase('Baseline: the exporter secret of the beacon vector', unhex(exporterSecretHex)),
    handshakeCase('Another exporter secret gives another code', Buffer.alloc(32, 0x44)),
    handshakeCase('Leading zeros are kept: the digits are always 8 characters', zeroDigits),
    handshakeCase('All-zero exporter secret', Buffer.alloc(32, 0)),
  ],
  handshakeSasRejected,
  quickDropSasRejected: [
    negative('The revealed nonce_S does not match the commitment', { ...base, nonceSHex: hex(Buffer.alloc(32, 0x5b)), commitmentHex: hex(commitmentOf(nonceS)) }, 'E_PAL3_SAS_COMMITMENT_MISMATCH'),
    negative('The exporter secret is 31 bytes instead of 32', full({ ...base, exporterSecretHex: '33'.repeat(31) }), 'E_PAL3_SAS_INVALID'),
    negative('nonce_R is 16 bytes instead of 32', full({ ...base, nonceRHex: '11'.repeat(16) }), 'E_PAL3_SAS_INVALID'),
    negative('The commitment is 32 bytes instead of 48', { ...full(base), commitmentHex: hex(Buffer.alloc(32, 0x01)) }, 'E_PAL3_SAS_INVALID'),
  ],
});

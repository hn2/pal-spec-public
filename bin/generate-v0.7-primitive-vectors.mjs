// Generates test-vectors/v3/pal3-v0.6-primitive-vectors.json (spec 5.4, 5.5, 8.1, 8.2, 14.5 and the sealed box of 15.4).
// Run: node bin/generate-v0.7-primitive-vectors.mjs --pal-core <path to the hn2/pal-core checkout> [--out <file>]
// Everything is fixed input or deterministic: the sealed boxes use the deterministic encapsulation of bin/cnsa2-reference.mjs.
import { writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadCnsa2, palCoreArg } from './cnsa2-reference.mjs';
import { paddedHello, tlv, tlvMap } from './handshake-common.mjs';

const { palCore, out: outArg } = palCoreArg('node bin/generate-v0.7-primitive-vectors.mjs --pal-core <path> [--out <file>]');
const out = outArg || resolve(dirname(fileURLToPath(import.meta.url)), '../test-vectors/v3/pal3-v0.6-primitive-vectors.json');
const { crypto: c, kemKeyPair, encapsulate, hex } = await loadCnsa2(palCore);

const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const BLOCK = 262144;
const pattern = (length) => Buffer.from(Array.from({ length }, (_, i) => (i * 7 + 3) % 251));
const leafHash = (index, block) => { const len = Buffer.alloc(4); len.writeUInt32BE(block.length); return c.hash(Buffer.from([0x00]), u64(index), len, block); };
const nodeHash = (level, l, r) => c.hash(Buffer.from([0x01, level]), l, r);
const emptyRoot = c.hash(Buffer.from([0x02]), u64(0));

function merkleCase(length) {
  const data = pattern(length);
  const leaves = [];
  for (let off = 0; off < data.length; off += BLOCK) leaves.push(leafHash(leaves.length, data.subarray(off, Math.min(off + BLOCK, data.length))));
  const levels = [leaves];
  let cur = leaves;
  for (let level = 1; cur.length > 1; level++) {
    const next = [];
    for (let i = 0; i < cur.length; i += 2) next.push(i + 1 < cur.length ? nodeHash(level, cur[i], cur[i + 1]) : cur[i]);
    levels.push(next);
    cur = next;
  }
  const root = leaves.length === 0 ? emptyRoot : cur[0];
  const proofs = leaves.map((_, blockIndex) => {
    let idx = blockIndex;
    const siblingsHex = [];
    for (let lvl = 0; lvl < levels.length - 1; lvl++) {
      const sib = idx % 2 === 0 ? idx + 1 : idx - 1;
      if (sib < levels[lvl].length) siblingsHex.push(hex(levels[lvl][sib]));
      idx = Math.floor(idx / 2);
    }
    return { blockIndex, siblingsHex };
  });
  return {
    length, pattern: 'byte i = (i * 7 + 3) mod 251', blockCount: leaves.length, leavesHex: leaves.map(hex), rootHex: hex(root),
    contentId: `pal3:s3t:${hex(root)}:${length}`, proofs: proofs.filter((p, i) => i === 0 || i === proofs.length - 1 || proofs.length <= 3),
  };
}
const merkle = [0, 1, 262144, 262145, 786432, 1310730].map(merkleCase);

// 5.4 cookie and proof of work (cookie = HMAC-SHA-384(...)[0..15] || u8(pow_bits), 16 bytes).
const cookieIn = { secretHex: '5a'.repeat(32), address: '203.0.113.7', port: 52474, connId: 0xdeadbeef, nowMs: 1762560000000, powBits: 8 };
const cookie = Buffer.concat([
  c.hmac(Buffer.from(cookieIn.secretHex, 'hex'), `pal3-cookie-v1:${cookieIn.address}:${cookieIn.port}:${cookieIn.connId}:${Math.floor(cookieIn.nowMs / 60000)}:${cookieIn.powBits}`).subarray(0, 15),
  Buffer.from([cookieIn.powBits]),
]);
const leadingZeros = (d) => { let n = 0; for (const byte of d) { if (byte === 0) { n += 8; continue; } n += Math.clz32(byte) - 24; break; } return n; };
const powHash = (nonce) => { const h = Buffer.alloc(8); h.writeUInt32BE(cookieIn.connId, 0); h.writeUInt32BE(nonce, 4); return c.hash('pal3-pow-v1', cookie, h); };
let nonce = 0;
while (leadingZeros(powHash(nonce)) < cookieIn.powBits) nonce++;

// 5.5 resumption secret and binder.
const prk = Buffer.alloc(48, 0x11);
const resumptionSecret = c.hkdfExpand(prk, 'pal3-res-v1', 32);
const hello = Buffer.from(Array.from({ length: 200 }, (_, i) => (i * 7 + 3) % 251));
const binder = c.hmac(c.hkdfExpand(resumptionSecret, 'pal3-binder-v1', 32), c.hash(hello));

// 5.4/5.5 HELLO-level cookie retry of a resuming initiator (Draft 0.7.10). Each try carries its own binder over its own HELLO
// without tag 0x000A; "HELLO without cookie" leaves tag 0x000A out, so the first try and the retry give the same cookie hash.
const binderKey = c.hkdfExpand(resumptionSecret, 'pal3-binder-v1', 32);
const retryTicket = Buffer.from(Array.from({ length: 160 }, (_, i) => (i * 13 + 5) % 251));
const retryEk = kemKeyPair('cookie-retry-initiator').publicKey;
const retryCookie = c.hash('pal3-vector-hello-cookie');
const withoutTag = (helloBytes, drop) => tlv([...tlvMap(helloBytes)].filter(([t]) => t !== drop));
const resumingHello = (cookieBytes) => {
  const entries = (binderBytes) => [
    [0x0001, Buffer.from('0003', 'hex')], [0x0002, Buffer.from('0004', 'hex')], [0x0003, c.hash('pal3-vector-cookie-retry-nonce').subarray(0, 32)],
    [0x0004, cookieBytes], [0x0007, retryEk], [0x0009, retryTicket], [0x000a, binderBytes],
  ];
  const draft = paddedHello(entries(Buffer.alloc(48)));
  const binderBytes = c.hmac(binderKey, c.hash(withoutTag(draft, 0x000a)));
  return paddedHello(entries(binderBytes));
};
const firstTry = resumingHello(Buffer.alloc(0));
const retry = resumingHello(retryCookie);
const rf = tlvMap(retry);
const helloWithoutCookie = tlv([
  ...[...rf].filter(([t]) => t !== 0x0004 && t !== 0x000a && t !== 0x000f),
  [0x0004, Buffer.alloc(0)],
  [0x000f, Buffer.alloc(rf.get(0x000f).length + rf.get(0x0004).length)],
].sort((a, b) => a[0] - b[0]));
if (!helloWithoutCookie.equals(withoutTag(firstTry, 0x000a))) throw new Error('HELLO without cookie differs from the first try without its binder');
if (tlvMap(firstTry).get(0x000a).equals(rf.get(0x000a))) throw new Error('the two tries should carry different binders');
const helloCookieRetry = {
  rule: 'HELLO without cookie = the HELLO TLV without tag 0x000A, with an empty tag 0x0004 and the padding (0x000F) lengthened by the cookie length; cookie hash = SHA-384(HELLO without cookie)',
  binderKeyFrom: 'resumption.resumptionSecretHex',
  firstTryHelloHex: hex(firstTry),
  retryHelloHex: hex(retry),
  helloWithoutCookieHex: hex(helloWithoutCookie),
  cookieHashHex: hex(c.hash(helloWithoutCookie)),
};

// 8.2 manifest revision rules.
const side = (counter, d, h) => ({ counter, deviceIdHex: d.repeat(16), hashHex: h.repeat(48) });
const rev = (name, prev, next, expected) => ({ name, prev, next, expected });
const manifestRevision = [
  rev('first seen share', null, side('1', '01', '01'), 'accept'),
  rev('higher counter', side('5', '01', '01'), side('6', '01', '02'), 'accept'),
  rev('lower counter is a rollback', side('5', '01', '01'), side('4', '01', '02'), 'rollback'),
  rev('same counter and hash is the same manifest', side('5', '01', '01'), side('5', '01', '01'), 'accept'),
  rev('same counter, same device, other hash is equivocation', side('5', '01', '01'), side('5', '01', '02'), 'equivocation'),
  rev('same counter, larger device id wins', side('5', '01', '01'), side('5', '02', '02'), 'accept'),
  rev('same counter, smaller device id loses', side('5', '02', '01'), side('5', '01', '02'), 'rollback'),
  rev('jump of exactly 2^32 is allowed', side('1', '01', '01'), side('4294967297', '01', '02'), 'accept'),
  rev('jump above 2^32 is rejected', side('1', '01', '01'), side('4294967298', '01', '02'), 'jump'),
];

const sha384 = [Buffer.alloc(0), Buffer.from('abc'), Buffer.alloc(48)].map((input) => ({ inputHex: hex(input), outputHex: hex(c.hash(input)) }));

// 15.4 sealed box v2. The recipient key comes from a fixed 64-byte seed, the encapsulation is deterministic.
const recipientSeed = Buffer.concat([c.hash('pal3-vector-sealed-box-recipient-1'), c.hash('pal3-vector-sealed-box-recipient-2')]).subarray(0, 64);
const recipient = c.kemKeyPair(recipientSeed);
const sealedCase = (name, plaintext, aad, label) => {
  const { ciphertext, sharedSecret } = encapsulate(recipient.publicKey, label, recipientSeed);
  const key = c.hkdf(sharedSecret, c.hash(ciphertext, recipient.publicKey), 'pal3-cnsa2-seal-v1', 32);
  const sealed = Buffer.concat([ciphertext, c.aeadEncrypt(key, Buffer.alloc(12), plaintext, aad)]);
  if (!c.open(recipientSeed, sealed, aad).equals(plaintext)) throw new Error('sealed box does not open');
  return { name, plaintextHex: hex(plaintext), aadHex: hex(aad), sealedHex: hex(sealed) };
};
const positive = [
  sealedCase('withAad', Buffer.from('pal3 sealed box v2: signaling payload', 'utf8'), Buffer.from('pal3-signal-aad', 'utf8'), 'sealed-box-1'),
  sealedCase('emptyPlaintextEmptyAad', Buffer.alloc(0), Buffer.alloc(0), 'sealed-box-2'),
];
const base = Buffer.from(positive[0].sealedHex, 'hex');
const flip = (buf, i) => { const b = Buffer.from(buf); b[i] ^= 0x01; return b; };
const openCode = (sealed, aad) => { try { c.open(recipientSeed, sealed, aad); return 'accepted'; } catch (err) { return err.code ?? err.message; } };
const rejectedBox = (name, description, sealed, aad = Buffer.from(positive[0].aadHex, 'hex')) => {
  const expectedError = openCode(sealed, aad);
  if (expectedError !== 'E_PAL3_AEAD_AUTH') throw new Error(`reference answered ${expectedError}: ${name}`);
  return { name, description, sealedHex: hex(sealed), aadHex: hex(aad), expectedError };
};
const sealedBox = {
  rule: 'sealed = ct (1568) || AES-256-GCM(key, nonce 0^12, m, aad); key = HKDF-SHA-384(ss, salt = SHA-384(ct || ek), "pal3-cnsa2-seal-v1", 32); overhead 1584',
  recipientKemSeedHex: hex(recipientSeed),
  recipientKemPublicKeyHex: hex(recipient.publicKey),
  positive,
  rejected: [
    rejectedBox('shorterThanTheOverhead', 'One byte less than the 1,584-byte overhead of an empty message', base.subarray(0, 1583)),
    rejectedBox('tamperedCiphertext', 'One bit of the ML-KEM-1024 ciphertext flipped: implicit rejection gives another shared secret', flip(base, 100)),
    rejectedBox('tamperedAeadBody', 'One bit of the AES-256-GCM ciphertext flipped', flip(base, 1568 + 2)),
    rejectedBox('tamperedTag', 'One bit of the 16-byte tag flipped', flip(base, base.length - 1)),
    rejectedBox('wrongAad', 'Opened with other associated data', base, Buffer.from('pal3-signal-aaX', 'utf8')),
  ],
};

const doc = {
  specVersion: '0.7.0',
  section: '5.4 5.5 8.1 8.2 14.5 15.4 primitives',
  generatedBy: 'bin/generate-v0.7-primitive-vectors.mjs',
  merkle,
  cookie: { ...cookieIn, expectedCookieHex: hex(cookie), pow: { bits: cookieIn.powBits, nonce, domain: 'pal3-pow-v1' } },
  resumption: { prkHex: hex(prk), resumptionSecretHex: hex(resumptionSecret), helloWithoutBinderHex: hex(hello), binderHex: hex(binder) },
  helloCookieRetry,
  manifestRevision,
  sha384,
  sealedBox,
};
writeFileSync(out, `${JSON.stringify(doc, null, 2)}\n`);
console.log(`wrote ${out}`);

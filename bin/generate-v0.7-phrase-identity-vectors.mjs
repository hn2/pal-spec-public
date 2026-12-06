// Generates test-vectors/v3/pal3-v0.7-phrase-identity-vectors.json (spec 4.4, keys from the recovery phrase) with @hn2/protocol/crypto.
// Run: node bin/generate-v0.7-phrase-identity-vectors.mjs --pal-core <path to the hn2/pal-core checkout> [--out <file>]
// Seed rule (4.4): 32 bytes of BIP39 entropy (24 words) are the seed as they are; 16, 20, 24 or 28 bytes (12, 15, 18, 21 words) give
// the first 32 bytes of SHA-384(entropy). No mnemonicToSeed, no PBKDF2. The phrases are derived from the entropy (validators/bip39.mjs, English list).
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadCnsa2, palCoreArg } from './cnsa2-reference.mjs';
import { entropyToPhrase } from '../validators/bip39.mjs';

const { palCore, out: outArg } = palCoreArg('node bin/generate-v0.7-phrase-identity-vectors.mjs --pal-core <path> [--out <file>]');
const out = outArg || resolve(dirname(fileURLToPath(import.meta.url)), '../test-vectors/v3/pal3-v0.7-phrase-identity-vectors.json');
const { crypto: c, hex } = await loadCnsa2(palCore);

const ascending = (n) => Buffer.from(Array.from({ length: n }, (_, i) => i));
const rawSeed = (e) => e;
const hashedSeed = (e) => createHash('sha384').update(e).digest().subarray(0, 32);

const phrases = Object.fromEntries([16, 20, 24, 28, 32].map((n) => [n, entropyToPhrase(ascending(n))]));
const nine = { 16: entropyToPhrase(Buffer.alloc(16, 0x09)), 32: entropyToPhrase(Buffer.alloc(32, 0x09)) };

const identity = (seed) => {
  const id = c.identityFromSeed(seed);
  return { mldsa87PkHex: hex(id.signing.publicKey), identityDigestHex: hex(id.identityDigest), beaconKeyHex: hex(id.beaconKey) };
};
const mk = (name, path, entropy, phrase, note) => {
  const seed = path === 'entropyAsSeed' ? rawSeed(entropy) : hashedSeed(entropy);
  return { name, words: phrase.split(' ').length, entropyHex: hex(entropy), phrase, seedPath: path, phraseSeedHex: hex(seed), ...(note ? { note } : {}), ...identity(seed) };
};

const doc = {
  specVersion: '0.7.1',
  section: '4.4',
  note: 'seed rule: 32 bytes of entropy (24 words) = the seed as it is (seedPath entropyAsSeed); 16, 20, 24 or 28 bytes (12, 15, 18, 21 words) = the first 32 bytes of SHA-384(entropy) (seedPath sha384First32). Keys are HKDF-SHA-384(ikm = seed, salt = empty, info, L). Implementations that derive identities from a phrase MUST produce these pins.',
  cases: [
    mk('words12', 'sha384First32', ascending(16), phrases[16]),
    mk('words15', 'sha384First32', ascending(20), phrases[20]),
    mk('words18', 'sha384First32', ascending(24), phrases[24]),
    mk('words21', 'sha384First32', ascending(28), phrases[28]),
    mk('words24Ascending', 'entropyAsSeed', ascending(32), phrases[32]),
    mk('words24AllNine', 'entropyAsSeed', Buffer.alloc(32, 0x09), nine[32], 'the 24-word path: the entropy is the seed'),
    mk('words12AllNine', 'sha384First32', Buffer.alloc(16, 0x09), nine[16], 'the non-24 path with 16 bytes 0x09'),
  ],
  // The 32 bytes 0x09 put through the non-24 path. A 24-word phrase MUST NOT use it; this pin exists so that the two paths cannot be confused.
  wrongPathForTwentyFourWords: (() => {
    const entropy = Buffer.alloc(32, 0x09);
    const seed = hashedSeed(entropy);
    return { name: 'words24AllNineThroughSha384', phrase: nine[32], entropyHex: hex(entropy), seedPath: 'sha384First32', phraseSeedHex: hex(seed), note: 'NOT the identity of this phrase; the identity of this phrase is words24AllNine', ...identity(seed) };
  })(),
  rejectedPhrases: [
    { name: 'badChecksum', phrase: phrases[32].split(' ').slice(0, -1).concat('abandon').join(' '), reason: 'checksum does not match' },
    { name: 'unknownWord', phrase: `notaword ${phrases[16].split(' ').slice(1).join(' ')}`, reason: 'word not in the BIP39 English list' },
    { name: 'thirteenWords', phrase: `${phrases[16]} abandon`, reason: 'not 12, 15, 18, 21 or 24 words' },
    { name: 'twentyFiveWords', phrase: `${phrases[32]} abandon`, reason: 'not 12, 15, 18, 21 or 24 words' },
    { name: 'elevenWords', phrase: phrases[16].split(' ').slice(0, 11).join(' '), reason: 'not 12, 15, 18, 21 or 24 words' },
  ],
  rejected: [
    { name: 'entropy12Bytes', entropyBytes: 12, words: 9, reason: 'shorter than 16 bytes' },
    { name: 'entropy8Bytes', entropyBytes: 8, words: 6, reason: 'shorter than 16 bytes' },
    { name: 'entropy0Bytes', entropyBytes: 0, words: 0, reason: 'shorter than 16 bytes' },
    { name: 'entropy18Bytes', entropyBytes: 18, words: 14, reason: 'not a BIP39 length (16, 20, 24, 28 or 32 bytes)' },
    { name: 'entropy36Bytes', entropyBytes: 36, words: 27, reason: 'not a BIP39 length (16, 20, 24, 28 or 32 bytes)' },
    { name: 'entropy64Bytes', entropyBytes: 64, words: 48, reason: 'not a BIP39 length (16, 20, 24, 28 or 32 bytes)' },
  ],
};
writeFileSync(out, `${JSON.stringify(doc, null, 2)}\n`);

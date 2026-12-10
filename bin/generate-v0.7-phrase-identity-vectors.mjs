// Generates test-vectors/v3/pal3-v0.7-phrase-identity-vectors.json (spec 4.4, keys from the recovery phrase) with @hn2/protocol/crypto.
// Run: node bin/generate-v0.7-phrase-identity-vectors.mjs --pal-core <path to the hn2/pal-core checkout> [--out <file>]
// Seed rule (4.4, Draft 0.9.0): a phrase is exactly 24 BIP39 words; the 32 bytes of entropy are the seed as they are. Phrases of 12, 15, 18 or 21 words
// are rejected even with a valid checksum. No mnemonicToSeed, no PBKDF2, no hash of short entropy, no legacy import. Phrases come from the entropy (validators/bip39.mjs, English list).
import { writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadCnsa2, palCoreArg } from './cnsa2-reference.mjs';
import { entropyToPhrase } from '../validators/bip39.mjs';

const { palCore, out: outArg } = palCoreArg('node bin/generate-v0.7-phrase-identity-vectors.mjs --pal-core <path> [--out <file>]');
const out = outArg || resolve(dirname(fileURLToPath(import.meta.url)), '../test-vectors/v3/pal3-v0.7-phrase-identity-vectors.json');
const { crypto: c, hex } = await loadCnsa2(palCore);

const ascending = (n) => Buffer.from(Array.from({ length: n }, (_, i) => i));
const phrase = (e) => entropyToPhrase(e);
const identity = (seed) => {
  const id = c.identityFromSeed(seed);
  return { mldsa87PkHex: hex(id.signing.publicKey), identityDigestHex: hex(id.identityDigest), beaconKeyHex: hex(id.beaconKey) };
};
const mk = (name, entropy, note) => ({ name, words: 24, entropyHex: hex(entropy), phrase: phrase(entropy), seedPath: 'entropyAsSeed', phraseSeedHex: hex(entropy), ...(note ? { note } : {}), ...identity(entropy) });

const short = [['words12', 16], ['words15', 20], ['words18', 24], ['words21', 28]].map(([name, n]) => ({
  name, words: (n * 8 + n / 4) / 11, phrase: phrase(ascending(n)), entropyBits: n * 8, reason: 'valid BIP39 checksum but fewer than 24 words (less than 256 bits of entropy)',
}));

const doc = {
  specVersion: '0.9.0',
  section: '4.4',
  note: 'A recovery phrase is exactly 24 BIP39 English words (256 bits of entropy). The 32 bytes of entropy are the seed as they are (seedPath entropyAsSeed). Keys are HKDF-SHA-384(ikm = seed, salt = empty, info, L). Implementations that derive identities from a phrase MUST produce these pins and MUST reject every phrase in rejectedPhrases and shortPhrases.',
  cases: [
    mk('words24Ascending', ascending(32)),
    mk('words24AllNine', Buffer.alloc(32, 0x09), 'the entropy is the seed'),
    mk('words24AllZero', Buffer.alloc(32, 0x00)),
    mk('words24AllFf', Buffer.alloc(32, 0xff)),
  ],
  // Well-formed BIP39 phrases of fewer than 24 words: rejected, never hashed, padded or truncated into a seed.
  shortPhrases: short,
  rejectedPhrases: [
    { name: 'badChecksum', phrase: phrase(ascending(32)).split(' ').slice(0, -1).concat('abandon').join(' '), reason: 'checksum does not match' },
    { name: 'unknownWord', phrase: `notaword ${phrase(ascending(32)).split(' ').slice(1).join(' ')}`, reason: 'word not in the BIP39 English list' },
    { name: 'twentyFiveWords', phrase: `${phrase(ascending(32))} abandon`, reason: 'not 24 words' },
    { name: 'twentyThreeWords', phrase: phrase(ascending(32)).split(' ').slice(0, 23).join(' '), reason: 'not 24 words' },
    { name: 'empty', phrase: '', reason: 'not 24 words' },
  ],
  rejected: [
    { name: 'entropy16Bytes', entropyBytes: 16, words: 12, reason: 'not 32 bytes' },
    { name: 'entropy28Bytes', entropyBytes: 28, words: 21, reason: 'not 32 bytes' },
    { name: 'entropy12Bytes', entropyBytes: 12, words: 9, reason: 'not 32 bytes' },
    { name: 'entropy0Bytes', entropyBytes: 0, words: 0, reason: 'not 32 bytes' },
    { name: 'entropy36Bytes', entropyBytes: 36, words: 27, reason: 'not 32 bytes' },
    { name: 'entropy64Bytes', entropyBytes: 64, words: 48, reason: 'not 32 bytes' },
  ],
};
writeFileSync(out, `${JSON.stringify(doc, null, 2)}\n`);

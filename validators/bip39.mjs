// BIP-39 English phrase <-> entropy with node:crypto only (checksum = first entropy_bits/32 bits of SHA-256). Used by the phrase vectors.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const WORDS = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'bip39-english.json'), 'utf8'));
const INDEX = new Map(WORDS.map((w, i) => [w, i]));
const sha256 = (b) => createHash('sha256').update(b).digest();

export function entropyToPhrase(entropy) {
  const bits = [...entropy, sha256(entropy)[0]].flatMap((b) => Array.from({ length: 8 }, (_, i) => (b >> (7 - i)) & 1));
  const count = (entropy.length * 8 + entropy.length / 4) / 11;
  return Array.from({ length: count }, (_, w) => WORDS[bits.slice(w * 11, w * 11 + 11).reduce((a, b) => (a << 1) | b, 0)]).join(' ');
}

// Entropy (32 bytes) of a valid phrase, or null: word list, exactly 24 words, checksum. Shorter phrases (12/15/18/21 words, < 256 bits) are rejected (spec 4.4).
export function phraseToEntropy(phrase) {
  const words = phrase.normalize('NFKD').split(' ');
  if (words.length !== 24) return null;
  const bits = [];
  for (const w of words) {
    const i = INDEX.get(w);
    if (i === undefined) return null;
    for (let k = 10; k >= 0; k--) bits.push((i >> k) & 1);
  }
  const entBits = (words.length * 11 * 32) / 33;
  const entropy = Buffer.alloc(entBits / 8);
  for (let i = 0; i < entBits; i++) entropy[i >> 3] |= bits[i] << (7 - (i & 7));
  const h = sha256(entropy);
  for (let i = 0; i < entBits / 32; i++) if (((h[i >> 3] >> (7 - (i & 7))) & 1) !== bits[entBits + i]) return null;
  return entropy;
}

// Entropy of any BIP39 phrase length (12/15/18/21/24 words), or null. Only for the vectors that show a shorter phrase is well formed yet rejected.
export function anyLengthPhraseToEntropy(phrase) {
  const words = phrase.normalize('NFKD').split(' ');
  if (![12, 15, 18, 21, 24].includes(words.length)) return null;
  const bits = [];
  for (const w of words) {
    const i = INDEX.get(w);
    if (i === undefined) return null;
    for (let k = 10; k >= 0; k--) bits.push((i >> k) & 1);
  }
  const entBits = (words.length * 11 * 32) / 33;
  const entropy = Buffer.alloc(entBits / 8);
  for (let i = 0; i < entBits; i++) entropy[i >> 3] |= bits[i] << (7 - (i & 7));
  const h = sha256(entropy);
  for (let i = 0; i < entBits / 32; i++) if (((h[i >> 3] >> (7 - (i & 7))) & 1) !== bits[entBits + i]) return null;
  return entropy;
}

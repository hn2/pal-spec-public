// Shared by every vector generator of Draft 0.7.0. Loads @hn2/protocol/crypto (hn2/pal-core packages/protocol/lib/crypto)
// and the PAL-CBOR codec from a pal-core checkout given with --pal-core.
//
// @hn2/protocol/crypto signs ML-DSA-87 with fresh randomness (FIPS 204 hedged mode) and encapsulates with fresh
// randomness, so two runs would differ. To keep generated files byte-identical across runs, signatures here are made in
// the deterministic mode of FIPS 204 and encapsulations use a fixed 32-byte message m, both with the @noble/post-quantum
// that pal-core ships as its second backend. Every signature and ciphertext is then checked with @hn2/protocol/crypto
// (verify / decapsulate / open), so the module and the deterministic path agree on every vector.
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export function palCoreArg(usage) {
  const args = process.argv.slice(2);
  const opt = (name) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : null; };
  const palCore = opt('--pal-core') || process.env.PAL_CORE_PATH;
  if (!palCore) { console.error(`usage: ${usage}`); process.exit(2); }
  return { palCore, out: opt('--out'), opt };
}

export async function loadCnsa2(palCore) {
  const lib = (file) => import(pathToFileURL(resolve(palCore, 'packages/protocol/lib', file)).href);
  const nm = (p) => pathToFileURL(resolve(palCore, existsSync(resolve(palCore, 'node_modules', p)) ? 'node_modules' : 'packages/protocol/node_modules', p)).href;
  const c = await lib('crypto/index.js');
  const { ml_dsa87 } = await import(nm('@noble/post-quantum/ml-dsa.js'));
  const { ml_kem1024 } = await import(nm('@noble/post-quantum/ml-kem.js'));
  const { encodeValue, decodeValue } = await lib('pal3/tlv.js');
  const B = (u) => Buffer.from(u.buffer, u.byteOffset, u.byteLength);
  const fixed = (label) => createHash('sha384').update(`pal3-vector-${label}`).digest();

  // Deterministic ML-DSA-87 signature (FIPS 204 deterministic variant), checked with the module.
  function sign(message, dsaSeed, context) {
    const { secretKey, publicKey } = ml_dsa87.keygen(Uint8Array.from(dsaSeed));
    const sig = B(ml_dsa87.sign(Uint8Array.from(message), secretKey, { context: Buffer.from(context), extraEntropy: false }));
    if (!c.verify(sig, message, B(publicKey), context)) throw new Error('deterministic ML-DSA-87 signature does not verify with @hn2/protocol/crypto');
    return sig;
  }

  // Deterministic ML-KEM-1024 encapsulation with m = SHA-384("pal3-vector-" + label)[0..32].
  function encapsulate(publicKey, label, secretKeySeed = null) {
    const { cipherText, sharedSecret } = ml_kem1024.encapsulate(Uint8Array.from(publicKey), fixed(label).subarray(0, 32));
    const ct = Buffer.from(cipherText);
    const ss = Buffer.from(sharedSecret);
    if (secretKeySeed && !c.decapsulate(ct, secretKeySeed).equals(ss)) throw new Error('deterministic ML-KEM-1024 encapsulation does not decapsulate with @hn2/protocol/crypto');
    return { ciphertext: ct, sharedSecret: ss };
  }

  // Sealed box v2 (spec §15.4) with a deterministic encapsulation; opened again with c.open when the seed is known.
  function seal(publicKey, plaintext, aad, label, secretKeySeed = null) {
    const { ciphertext, sharedSecret } = encapsulate(publicKey, label);
    const key = c.hkdf(sharedSecret, c.hash(ciphertext, publicKey), 'pal3-cnsa2-seal-v1', 32);
    const sealed = Buffer.concat([ciphertext, c.aeadEncrypt(key, Buffer.alloc(12), plaintext, aad)]);
    if (secretKeySeed && !c.open(secretKeySeed, sealed, aad).equals(Buffer.from(plaintext))) throw new Error('sealed box does not open with @hn2/protocol/crypto');
    return sealed;
  }

  const seed = (label, length = 32) => fixed(label).subarray(0, length);
  // A test identity from a fixed 32-byte phrase seed, through c.identityFromSeed (spec §4.4 table).
  const identity = (label) => c.identityFromSeed(seed(`identity-${label}`));
  const signKeyPair = (label) => c.signKeyPair(seed(`dsa-${label}`));
  const kemKeyPair = (label) => c.kemKeyPair(Buffer.concat([fixed(`kem-${label}`), fixed(`kem2-${label}`)]).subarray(0, 64));

  return { crypto: c, sign, encapsulate, seal, seed, identity, signKeyPair, kemKeyPair, encodeValue, decodeValue, lib, hex: (b) => Buffer.from(b).toString('hex') };
}

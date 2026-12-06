// Suite 0x0004 PAL3-CNSA2 primitives for the validator, written with node:crypto only (Node 24.7+ on OpenSSL 3.5+).
// The generators use @hn2/protocol/crypto (bin/cnsa2-reference.mjs); the validator checks their output with this
// independent implementation. Secret keys are FIPS 203 / FIPS 204 seeds, as in the specification (Conventions).
import crypto from 'node:crypto';

export const SIZES = Object.freeze({
  hash: 48, symmetricKey: 32, gcmNonce: 12, gcmTag: 16, aesBlock: 16, ctrIv: 16,
  dsaSeed: 32, dsaPublicKey: 2592, dsaSignature: 4627,
  kemSeed: 64, kemPublicKey: 1568, kemCiphertext: 1568, kemSharedSecret: 32,
  identityDigest: 48, beaconKey: 32, sealOverhead: 1584,
});

const KEM_OID = Buffer.from('0609608648016503040403', 'hex');
const kemPkcs8 = (seed) => Buffer.concat([Buffer.from('3054020100300b', 'hex'), KEM_OID, Buffer.from('04428040', 'hex'), seed]);
const kemSpki = (pk) => Buffer.concat([Buffer.from('30820632300b', 'hex'), KEM_OID, Buffer.from('0382062100', 'hex'), pk]);
const dsaPkcs8 = (seed) => Buffer.concat([Buffer.from('30340201003' + '00b0609608648016503040313' + '04228020', 'hex'), seed]);

const buf = (v) => (typeof v === 'string' ? Buffer.from(v, 'utf8') : Buffer.from(v));
const cat = (parts) => Buffer.concat(parts.map(buf));

export function cnsa2Supported() {
  try {
    crypto.generateKeyPairSync('ml-dsa-87');
    crypto.generateKeyPairSync('ml-kem-1024');
    return typeof crypto.encapsulate === 'function';
  } catch {
    return false;
  }
}

export const sha384 = (...parts) => crypto.createHash('sha384').update(cat(parts)).digest();
export const hmac384 = (key, ...parts) => crypto.createHmac('sha384', buf(key)).update(cat(parts)).digest();
export function hkdf384(ikm, salt, info, length) {
  const s = salt == null || buf(salt).length === 0 ? Buffer.alloc(48) : buf(salt);
  const prk = hmac384(s, ikm);
  return hkdfExpand384(prk, info, length);
}
export function hkdfExpand384(prk, info, length) {
  const out = [];
  let t = Buffer.alloc(0);
  for (let n = 1; out.length * 48 < length; n++) {
    t = hmac384(prk, t, buf(info ?? ''), Buffer.from([n]));
    out.push(t);
  }
  return Buffer.concat(out).subarray(0, length);
}
export const hkdfExtract384 = (salt, ikm) => hmac384(salt == null || buf(salt).length === 0 ? Buffer.alloc(48) : salt, ikm);

export function aesGcmSeal(key, nonce, plaintext, aad = Buffer.alloc(0)) {
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  c.setAAD(buf(aad));
  return Buffer.concat([c.update(buf(plaintext)), c.final(), c.getAuthTag()]);
}
export function aesGcmOpen(key, nonce, sealed, aad = Buffer.alloc(0)) {
  if (sealed.length < 16) return null;
  const d = crypto.createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  d.setAAD(buf(aad));
  d.setAuthTag(sealed.subarray(sealed.length - 16));
  try {
    return Buffer.concat([d.update(sealed.subarray(0, sealed.length - 16)), d.final()]);
  } catch {
    return null;
  }
}
export function aesEcbBlock(key, block) {
  const c = crypto.createCipheriv('aes-256-ecb', key, null).setAutoPadding(false);
  return Buffer.concat([c.update(block), c.final()]);
}
export function aesCtr(key, iv, data) {
  const c = crypto.createCipheriv('aes-256-ctr', key, iv);
  return Buffer.concat([c.update(data), c.final()]);
}
export const aesCtrStream = (key, length) => aesCtr(key, Buffer.alloc(16), Buffer.alloc(length));

// ML-DSA-87, pure mode with a context string.
const dsaPrivate = (seed) => crypto.createPrivateKey({ key: dsaPkcs8(Buffer.from(seed)), format: 'der', type: 'pkcs8' });
export const dsaPublicKey = (seed) => Buffer.from(crypto.createPublicKey(dsaPrivate(seed)).export({ format: 'jwk' }).pub, 'base64url');
export const dsaSign = (seed, message, context) => crypto.sign(null, buf(message), { key: dsaPrivate(seed), context: buf(context) });
export function dsaVerify(signature, message, publicKey, context) {
  try {
    const sig = Buffer.from(signature);
    const pk = Buffer.from(publicKey);
    if (sig.length !== SIZES.dsaSignature || pk.length !== SIZES.dsaPublicKey) return false;
    const key = crypto.createPublicKey({ key: { kty: 'AKP', alg: 'ML-DSA-87', pub: pk.toString('base64url') }, format: 'jwk' });
    return crypto.verify(null, buf(message), { key, context: buf(context) }, sig) === true;
  } catch {
    return false;
  }
}

// ML-KEM-1024.
const kemPrivate = (seed) => crypto.createPrivateKey({ key: kemPkcs8(Buffer.from(seed)), format: 'der', type: 'pkcs8' });
export const kemPublicKey = (seed) => crypto.createPublicKey(kemPrivate(seed)).export({ format: 'der', type: 'spki' }).subarray(-SIZES.kemPublicKey);
export function kemEncapsulate(publicKey) {
  const key = crypto.createPublicKey({ key: kemSpki(Buffer.from(publicKey)), format: 'der', type: 'spki' });
  const { sharedKey, ciphertext } = crypto.encapsulate(key);
  return { ciphertext: Buffer.from(ciphertext), sharedSecret: Buffer.from(sharedKey) };
}
export const kemDecapsulate = (seed, ciphertext) => Buffer.from(crypto.decapsulate(kemPrivate(seed), Buffer.from(ciphertext)));

// FIPS 203 §7.2 modulus check: every 12-bit coefficient of the 1,536-byte polynomial part is below q = 3329.
export function kemModulusCheck(ek) {
  const e = Buffer.from(ek);
  if (e.length !== SIZES.kemPublicKey) return false;
  for (let i = 0; i < 1536; i += 3) {
    const a = e[i] | ((e[i + 1] & 0x0f) << 8);
    const b = (e[i + 1] >> 4) | (e[i + 2] << 4);
    if (a >= 3329 || b >= 3329) return false;
  }
  return true;
}

// Sealed box v2 (spec §15.4).
export const sealKey = (sharedSecret, ciphertext, publicKey) => hkdf384(sharedSecret, sha384(ciphertext, publicKey), 'pal3-cnsa2-seal-v1', 32);
export function sealOpen(seed, sealed, aad = Buffer.alloc(0)) {
  const s = Buffer.from(sealed);
  if (s.length < SIZES.sealOverhead) return null;
  const ct = s.subarray(0, SIZES.kemCiphertext);
  const key = sealKey(kemDecapsulate(seed, ct), ct, kemPublicKey(seed));
  return aesGcmOpen(key, Buffer.alloc(12), s.subarray(SIZES.kemCiphertext), aad);
}
export function seal(publicKey, plaintext, aad = Buffer.alloc(0)) {
  const { ciphertext, sharedSecret } = kemEncapsulate(publicKey);
  return Buffer.concat([ciphertext, aesGcmSeal(sealKey(sharedSecret, ciphertext, publicKey), Buffer.alloc(12), plaintext, aad)]);
}

// Identity (spec §4.4).
export const identityDigest = (dsaPk) => sha384('pal3-identity-v2', dsaPk);
export function identityFromSeed(seed) {
  const dsaSeed = hkdf384(seed, null, 'pal3-cnsa2-mldsa87-v1', 32);
  const kemSeed = hkdf384(seed, null, 'pal3-cnsa2-mlkem1024-v1', 64);
  const dsaPk = dsaPublicKey(dsaSeed);
  return { dsaSeed, dsaPk, kemSeed, kemPk: kemPublicKey(kemSeed), beaconKey: hkdf384(seed, null, 'pal3-cnsa2-beacon-v1', 32), identityDigest: identityDigest(dsaPk) };
}

// Signed object (spec A.5 item 4): msg = ascii(context) || SHA-384(body).
export const signedObjectMessage = (prefix, body) => Buffer.concat([Buffer.from(prefix, 'ascii'), sha384(body)]);
export const verifySignedObject = ({ body, sig, publicKey, prefix, context = prefix }) => dsaVerify(sig, signedObjectMessage(prefix, body), publicKey, context);

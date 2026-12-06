// Generates test-vectors/v3/pal3-v0.6-prekey-vectors.json (spec 4.5 signed signaling prekeys) with @hn2/protocol/crypto.
// Run: node bin/generate-v0.7-prekey-vectors.mjs --pal-core <path to the hn2/pal-core checkout> [--out <file>]
import { writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadCnsa2, palCoreArg } from './cnsa2-reference.mjs';

const { palCore, out: outArg } = palCoreArg('node bin/generate-v0.7-prekey-vectors.mjs --pal-core <path> [--out <file>]');
const out = outArg || resolve(dirname(fileURLToPath(import.meta.url)), '../test-vectors/v3/pal3-v0.6-prekey-vectors.json');
const { crypto: c, sign, seed, signKeyPair, kemKeyPair, encodeValue, lib, hex } = await loadCnsa2(palCore);
const { encodeTlv } = await lib('pal3/tlv.js');

const DAY = 24 * 3600 * 1000;
const createdAtMs = 1760000000000;
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const device = signKeyPair('prekey-device');
const otherDevice = signKeyPair('prekey-other-device');
const kemSeed = Buffer.concat([c.hash('pal3-vector-prekey-kem-1'), c.hash('pal3-vector-prekey-kem-2')]).subarray(0, 64);
const kem = c.kemKeyPair(kemSeed);

const publicTlv = ({ ek = kem.publicKey, created = createdAtMs, expires = createdAtMs + 14 * DAY, extra = [] } = {}) =>
  encodeTlv([...extra, [0x0002, Buffer.from(ek)], [0x0003, u64(created)], [0x0004, u64(expires)]]);
const signed = (pub, key = device, flipSig = false) => {
  const sig = Buffer.from(sign(Buffer.concat([Buffer.from('pal3-prekey-v1', 'ascii'), c.hash(pub)]), key.secretKey, 'pal3-prekey-v1'));
  if (flipSig) sig[10] ^= 0x01;
  return encodeValue({ pub, sigMldsa87: sig });
};

const mainPub = publicTlv();
const mainSigned = signed(mainPub);
const prekeyIdHex = hex(c.hash(mainPub).subarray(0, 8));
const positive = (name, verifyAtUnixMs) => ({
  name, signedHex: hex(mainSigned), verifyAtUnixMs, prekeyIdHex, createdAtMs, expiresAtMs: createdAtMs + 14 * DAY, kemSeedHex: hex(kemSeed), mustVerify: true,
});

const badEk = Buffer.from(kem.publicKey);
badEk[0] = 0xff;
badEk[1] |= 0x0f;
const reject = (name, description, signedBytes, verifyAtUnixMs, expectedError) => ({ name, description, signedHex: hex(signedBytes), verifyAtUnixMs, expectedError });

const doc = {
  specVersion: '0.7.0',
  section: '4.5 signed signaling prekeys',
  generatedBy: 'bin/generate-v0.7-prekey-vectors.mjs',
  description: 'A signed prekey { pub, sigMldsa87 } is verified against the device ML-DSA-87 key of the session. pub is the TLV 0x0002 mlkem_ek (1568 B), 0x0003 created_at_ms, 0x0004 expires_at_ms; the signature covers "pal3-prekey-v1" || SHA-384(pub) with context pal3-prekey-v1; prekey_id = SHA-384(pub)[0..8]. A verifier checks in this order: size (at most 16 KiB) and form (E_PAL3_PREKEY_INVALID, tag 0x0001 and a wrong-sized ek included), the FIPS 203 modulus check of the ek (E_PAL3_KEM_INVALID_KEY), the signature (E_PAL3_PREKEY_AUTH_FAILED), the lifetime of at most 14 days and created_at not more than 5 minutes ahead (E_PAL3_PREKEY_INVALID), then expiry (E_PAL3_PREKEY_EXPIRED, expired at expires_at_ms).',
  deviceDsaPublicKeyHex: hex(device.publicKey),
  signedPrekey: [
    positive('validAtCreation', createdAtMs + 1000),
    positive('validFiveMinutesBeforeCreation', createdAtMs - 5 * 60 * 1000),
    positive('validOneMillisecondBeforeExpiry', createdAtMs + 14 * DAY - 1),
  ],
  rejected: [
    reject('tag0001Present', 'The retired tag 0x0001 is present (correctly signed)', signed(publicTlv({ extra: [[0x0001, Buffer.alloc(32, 0x07)]] })), createdAtMs + 1000, 'E_PAL3_PREKEY_INVALID'),
    reject('lifetimeOverFourteenDays', 'expires_at_ms - created_at_ms is 14 days + 1 ms (correctly signed)', signed(publicTlv({ expires: createdAtMs + 14 * DAY + 1 })), createdAtMs + 1000, 'E_PAL3_PREKEY_INVALID'),
    reject('badSignature', 'One bit of the signature flipped', signed(mainPub, device, true), createdAtMs + 1000, 'E_PAL3_PREKEY_AUTH_FAILED'),
    reject('signedByAnotherDevice', 'Signed by a device key that is not the device key of the session', signed(mainPub, otherDevice), createdAtMs + 1000, 'E_PAL3_PREKEY_AUTH_FAILED'),
    reject('ekFailsTheModulusCheck', 'The first 12-bit coefficient of the encapsulation key is 4095, not below q = 3329 (correctly signed)', signed(publicTlv({ ek: badEk })), createdAtMs + 1000, 'E_PAL3_KEM_INVALID_KEY'),
    reject('ekOfWrongLength', 'An encapsulation key of 1567 bytes (correctly signed)', signed(publicTlv({ ek: kem.publicKey.subarray(0, 1567) })), createdAtMs + 1000, 'E_PAL3_PREKEY_INVALID'),
    reject('createdMoreThanFiveMinutesAhead', 'The verifier clock is 5 minutes and 1 ms before created_at_ms', mainSigned, createdAtMs - 5 * 60 * 1000 - 1, 'E_PAL3_PREKEY_INVALID'),
    reject('expiredAtExpiry', 'The verifier clock equals expires_at_ms: a prekey is expired then', mainSigned, createdAtMs + 14 * DAY, 'E_PAL3_PREKEY_EXPIRED'),
    reject('notAValue', 'Bytes that are not a PAL-CBOR map', Buffer.from('not a signed prekey'), createdAtMs + 1000, 'E_PAL3_PREKEY_INVALID'),
  ],
};
writeFileSync(out, `${JSON.stringify(doc, null, 2)}\n`);
console.log(`wrote ${out}`);

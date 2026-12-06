// Generates test-vectors/v3/pal3-v0.6-grant-vectors.json (spec section 9, A.5 item 3) for Draft 0.7.0: one ML-DSA-87 signature, issuerPk.
// Run: node bin/generate-v0.6-grant-vectors.mjs --pal-core <path to the hn2/pal-core checkout with dependencies> [--out <file>]
// Identities come from fixed seeds and ML-DSA-87 is signed in the deterministic mode (bin/cnsa2-reference.mjs), so two runs are byte-identical.
import { init, flipAt, NOW } from './objects-support.mjs';

const g = await init('node bin/generate-v0.6-grant-vectors.mjs --pal-core <path> [--out <file>]', import.meta.url, 'pal3-v0.6-grant-vectors.json');
const { hex, person, signedEntry, fill, encodeValue: enc, decodeValue: dec } = g;

const issuer = person('grant-issuer');
const subject = person('grant-subject');
const other = person('grant-other');
const DOMAIN = 'pal3-grant-v1';

const bodyOf = (o = {}) => ({
  v: 1, grantId: fill('grant-a', 16), issuerPk: issuer.pk, subjectType: 'identity', subjectId: subject.digest, resource: 'share:docs', operations: ['list', 'read'],
  issuedAtMs: BigInt(NOW), notBeforeMs: 0n, expiresAtMs: BigInt(NOW + 3_600_000), maxReads: 0, maxBytes: 0n, bandwidthBps: 0, devicesMax: 0, requirePq: true, watermark: false, timeWindowUtc: [], ...o,
});
const entry = (name, description, body, extra = {}, signer = issuer) => signedEntry({ name, description, domain: DOMAIN, body: enc(body), signer, ...extra });

const positives = [
  entry('baselineIdentityGrant', 'Read and list of one share for an identity digest, expires one hour after issue', bodyOf()),
  entry('deviceGrantWithAllConstraints', 'Device grant (identity digest followed by the 16-byte device_id) over a folder prefix with every constraint and one UTC time window', bodyOf({
    grantId: fill('grant-b', 16), subjectType: 'device', subjectId: Buffer.concat([subject.digest, Buffer.alloc(16, 0x77)]), resource: 'share:photos/2026/', operations: ['read'],
    notBeforeMs: BigInt(NOW), expiresAtMs: BigInt(NOW + 86_400_000), maxReads: 5, maxBytes: 1048576n, bandwidthBps: 65536, devicesMax: 2,
    timeWindowUtc: [{ days: [1, 2, 3, 4, 5], endMinute: 1020, startMinute: 480 }],
  })),
  entry('anonymousListGrant', 'Anonymous list of everything, no expiry (expiresAtMs = 0 means no limit)', bodyOf({ grantId: fill('grant-c', 16), subjectType: 'anonymous', subjectId: Buffer.alloc(0), resource: '*', operations: ['list'], expiresAtMs: 0n })),
  entry('unknownKeyIsIgnored', 'A grant body with an extra map key outside A.5 item 3: the signature covers it, the verifier accepts the grant and ignores the key', bodyOf({ futureField: 'ignored by this version' })),
];

const negatives = [];
const reject = (e, expectedError, extra = {}) => negatives.push({ ...e, ...extra, expectedError });
const base = positives[0];

reject({ ...base, name: 'signatureCoversAnotherResource', description: 'The body names share:secret but the signature was made over the body of share:docs', bodyHex: hex(enc(bodyOf({ resource: 'share:secret' }))) }, 'E_PAL3_GRANT_AUTH_FAILED');
reject({ ...base, name: 'flippedSignatureBit', description: 'One bit of the ML-DSA-87 signature is flipped', sigMldsa87Hex: hex(flipAt(Buffer.from(base.sigMldsa87Hex, 'hex'), 0)) }, 'E_PAL3_GRANT_AUTH_FAILED');
reject({ ...base, name: 'emptySignature', description: 'sigMldsa87 is empty: a grant without its one signature is not a signed object', sigMldsa87Hex: '' }, 'E_PAL3_GRANT_AUTH_FAILED');
reject({ ...entry('signedUnderAnotherContext', 'The signature was made with the ML-DSA context pal3-share-ticket-v1 instead of pal3-grant-v1', bodyOf(), { dsaContext: 'pal3-share-ticket-v1' }), dsaContext: DOMAIN }, 'E_PAL3_GRANT_AUTH_FAILED');
reject(entry('signedByAnotherKeyThanTheNamedIssuer', 'The body names issuerPk of the issuer but another key signed it', bodyOf(), {}, other), 'E_PAL3_GRANT_ISSUER_MISMATCH');
reject(entry('watermarkIsRefused', 'A signed grant with watermark = true: the constraint cannot be enforced, so the verifier refuses the whole grant (section 9)', bodyOf({ watermark: true })), 'E_PAL3_GRANT_UNSUPPORTED_CONSTRAINT');
reject(entry('requirePqFalse', 'requirePq is false: not a grant of this draft', bodyOf({ requirePq: false })), 'E_PAL3_GRANT_INVALID');
reject(entry('unknownVersion', 'Grant body version 2', bodyOf({ v: 2 })), 'E_PAL3_GRANT_INVALID');
const { issuerPk, ...withoutKey } = bodyOf();
reject(entry('draft06IssuerKeys', 'issuerEdPk and issuerDsaPk of Draft 0.6.x in place of the single issuerPk, signed with ML-DSA-87: not a signed grant of this draft', { ...withoutKey, issuerEdPk: Buffer.alloc(32, 0x61), issuerDsaPk: Buffer.alloc(1952, 0x62) }), 'E_PAL3_GRANT_INVALID');
reject(entry('issuerKeyOfWrongLength', 'issuerPk of 2591 bytes', bodyOf({ issuerPk: issuer.pk.subarray(0, 2591) })), 'E_PAL3_GRANT_INVALID');
// Expiry is a decision on the decoded body, not a signature property: grant.issue answers E_PAL3_ACCESS_EXPIRED (section 7.1).
reject({ ...base, name: 'expiredGrant', description: 'A correctly signed grant whose expiresAtMs is not after the receiver clock (nowMs): grant.issue refuses it with E_PAL3_ACCESS_EXPIRED', nowMs: NOW + 3_600_000 }, 'E_PAL3_ACCESS_EXPIRED');
for (const p of positives) if (dec(Buffer.from(p.bodyHex, 'hex')) === null) throw new Error('body');

g.writeJson({
  specVersion: '0.7.0',
  section: '9, A.5 items 3 and 4',
  rule: 'Grant = PAL-CBOR map { body, sigMldsa87 }; msg = ascii("pal3-grant-v1") || SHA-384(body); the one ML-DSA-87 signature (4627 bytes) MUST verify with context "pal3-grant-v1" under issuerPk (2592 bytes). Rules checked on the decoded body: v = 1, requirePq = true, watermark = false (E_PAL3_GRANT_UNSUPPORTED_CONSTRAINT otherwise), issuerPk of 2592 bytes (a Draft 0.6.x issuerEdPk / issuerDsaPk pair is E_PAL3_GRANT_INVALID) and equal to the signer (E_PAL3_GRANT_ISSUER_MISMATCH), and a grant with expiresAtMs > 0 and expiresAtMs <= now is expired (E_PAL3_ACCESS_EXPIRED in grant.issue). Unknown map keys are ignored. All signatures are made in the deterministic ML-DSA mode.',
  identity: { issuerPkHex: hex(issuer.pk), issuerDigestHex: hex(issuer.digest), subjectDigestHex: hex(subject.digest) },
  objects: positives,
  rejected: negatives,
});

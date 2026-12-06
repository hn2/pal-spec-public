// Generates test-vectors/v3/pal3-v0.6-extension-signing-vectors.json (spec section 12.2, A.5 item 7) for Draft 0.7.0 (v: 4, ML-DSA-87, signerPk).
// Run: node bin/generate-v0.6-extension-signing-vectors.mjs --pal-core <path to the hn2/pal-core checkout with dependencies> [--out <file>]
// Identities come from fixed seeds and ML-DSA-87 is signed in the deterministic mode (bin/cnsa2-reference.mjs), so two runs are byte-identical.
import { init, flipAt } from './objects-support.mjs';

const g = await init('node bin/generate-v0.6-extension-signing-vectors.mjs --pal-core <path> [--out <file>]', import.meta.url, 'pal3-v0.6-extension-signing-vectors.json');
const { hex, person, signedEntry, envelope, encodeValue: enc } = g;

const root = person('ext-root');
const publisher = person('ext-publisher');
const stranger = person('ext-stranger');
const ISSUED = 1762560000000;
const NOW = ISSUED + 1000;
const BUNDLE = { domain: 'pal3-ext-bundle-v1', dsaContext: 'pal3-ext-sig-v1' };
const CERT = { domain: 'pal3-ext-publisher-cert-v1', dsaContext: 'pal3-ext-cert-v1' };
const digest = Buffer.alloc(48, 0x42);

const policy = (id) => ({ authenticatedOnly: false, capability: id, channelId: 0, permissionVerb: 'read', requireCapability: true });
const bundleBody = (id, ops, signer, o = {}) => ({
  v: 4, id, name: id, version: '1.0.0', capability: id, supportedTlvTags: [0x8001], operations: ops, streamHandlers: [],
  operationPolicies: Object.fromEntries(ops.map((op) => [op, policy(id)])), streamPolicies: {}, permissionVerbs: Object.fromEntries(ops.map((op) => [op, 'read'])),
  permissions: ['read:share'], contentDigest: digest, issuedAtMs: BigInt(ISSUED), signerPk: signer.pk, ...o,
});
const certBody = (o = {}) => ({
  v: 4, publisherId: 'vector-publisher', issuerPk: root.pk, publisherPk: publisher.pk, allowedExtensions: ['com.vector.*'], allowedPermissions: ['read:*'],
  issuedAtMs: BigInt(ISSUED), expiresAtMs: BigInt(ISSUED + 86_400_000), ...o,
});
const bundle = (name, description, body, signer, extra = {}, labels = BUNDLE) => signedEntry({ name, description, ...labels, body: enc(body), signer, ...extra });
const certEntry = (name, description, body, signer = root, extra = {}) => signedEntry({ name, description, ...CERT, body: enc(body), signer, ...extra });
const wrap = (e) => envelope(Buffer.from(e.bodyHex, 'hex'), Buffer.from(e.sigMldsa87Hex, 'hex'));

const cert = certEntry('publisherCertificate', 'The certificate of vector-publisher: the issuer is the trusted root, the subject is the publisher key of publisherDelegatedBundle', certBody(), root, { trust: 'root' });
const withCert = (e) => ({ publisherCert: wrap(e) });

const bundles = [
  bundle('rootSignedBundle', 'A bundle signed directly by a trusted root', bundleBody('com.vector.alpha', ['alpha.ping'], root), root, { trust: 'root' }),
  bundle('publisherDelegatedBundle', 'A bundle signed by a publisher whose certificate (publisherCert in the body) was issued by the trusted root and covers com.vector.*', bundleBody('com.vector.beta', ['beta.ping', 'beta.stat'], publisher, withCert(cert)), publisher, { trust: 'publisherCert' }),
  bundle('bundleWithEmptyOperations', 'A root-signed bundle that declares no operation and no TLV tag', bundleBody('com.vector.gamma', [], root, { supportedTlvTags: [], contentDigest: Buffer.alloc(48, 0) }), root, { trust: 'root' }),
];

const rejected = [];
const reject = (e, expectedError) => rejected.push({ ...e, expectedError });
const rootBundle = bundles[0];

reject({ ...rootBundle, name: 'emptySignature', description: 'The ML-DSA-87 signature of a root-signed bundle is removed: a bundle without its one signature is refused', sigMldsa87Hex: '', trust: undefined }, 'E_PAL3_EXT_AUTH_FAILED');
reject({ ...rootBundle, name: 'flippedSignatureBit', description: 'One bit of the ML-DSA-87 signature is flipped', sigMldsa87Hex: hex(flipAt(Buffer.from(rootBundle.sigMldsa87Hex, 'hex'), 5)), trust: undefined }, 'E_PAL3_EXT_AUTH_FAILED');
reject({ ...rootBundle, name: 'tamperedBody', description: 'The bundle name is changed after signing', bodyHex: hex(enc({ ...bundleBody('com.vector.alpha', ['alpha.ping'], root), name: 'com.vector.evil' })), trust: undefined }, 'E_PAL3_EXT_AUTH_FAILED');
reject(bundle('selfSignedBundle', 'A valid signature by a key that is neither a trusted root nor backed by a publisher certificate', bundleBody('com.vector.alpha', ['alpha.ping'], stranger), stranger), 'E_PAL3_EXT_UNTRUSTED_SIGNER');
reject(bundle('certificateOfAnotherKey', 'The bundle signer presents the publisher certificate of another key', bundleBody('com.vector.beta', ['beta.ping'], stranger, withCert(cert)), stranger), 'E_PAL3_EXT_CERT_MISMATCH');
reject({ ...bundle('bundleSignedUnderTheCertificateLabel', 'A bundle body signed with the publisher-certificate message prefix instead of the bundle prefix', bundleBody('com.vector.alpha', ['alpha.ping'], root), root, {}, { domain: CERT.domain, dsaContext: BUNDLE.dsaContext }), ...BUNDLE }, 'E_PAL3_EXT_AUTH_FAILED');
reject({ ...bundle('bundleSignedUnderTheCertificateContext', 'A bundle signed with the bundle prefix but the ML-DSA context of a publisher certificate', bundleBody('com.vector.alpha', ['alpha.ping'], root), root, {}, { domain: BUNDLE.domain, dsaContext: CERT.dsaContext }), ...BUNDLE }, 'E_PAL3_EXT_AUTH_FAILED');
const strangerCert = certEntry('x', 'x', certBody(), stranger);
reject(bundle('certificateNotIssuedByATrustedRoot', 'The publisher certificate is signed by a key that is not a trusted root', bundleBody('com.vector.beta', ['beta.ping'], publisher, withCert(strangerCert)), publisher), 'E_PAL3_EXT_CERT_INVALID');
const expiredCert = certEntry('x', 'x', certBody({ expiresAtMs: BigInt(ISSUED + 500) }));
reject(bundle('expiredPublisherCertificate', 'The certificate expired before the verifier clock', bundleBody('com.vector.beta', ['beta.ping'], publisher, withCert(expiredCert)), publisher), 'E_PAL3_EXT_CERT_INVALID');
const narrow = certEntry('x', 'x', certBody({ allowedExtensions: ['com.other.*'] }));
reject(bundle('bundleOutsideTheCertificateScope', 'The bundle id and name are not covered by allowedExtensions of the certificate', bundleBody('com.vector.beta', ['beta.ping'], publisher, withCert(narrow)), publisher), 'E_PAL3_EXT_SCOPE_VIOLATION');
const narrowPerm = certEntry('x', 'x', certBody({ allowedPermissions: ['list:*'] }));
reject(bundle('permissionOutsideTheCertificateScope', 'The bundle asks for read:share but the certificate allows only list:*', bundleBody('com.vector.beta', ['beta.ping'], publisher, withCert(narrowPerm)), publisher), 'E_PAL3_EXT_PERMISSION_VIOLATION');
const wildcardCert = certEntry('x', 'x', certBody({ allowedPermissions: ['*'] }));
reject(bundle('bareWildcardPermissionMatchesNothing', 'A certificate with allowedPermissions ["*"]: a bare * never matches a permission (12.2)', bundleBody('com.vector.beta', ['beta.ping'], publisher, withCert(wildcardCert)), publisher), 'E_PAL3_EXT_PERMISSION_VIOLATION');
const { signerPk, ...noSigner } = bundleBody('com.vector.alpha', ['alpha.ping'], root);
reject(bundle('draft06SignerKeys', 'signerEdPk and signerDsaPk of Draft 0.6.x (v: 3) in place of signerPk, signed with ML-DSA-87', { ...noSigner, v: 3, signerEdPk: Buffer.alloc(32, 1), signerDsaPk: Buffer.alloc(1952, 2) }, root), 'E_PAL3_EXT_BUNDLE_INVALID');
reject(bundle('bundleVersionThree', 'A bundle body with v: 3', bundleBody('com.vector.alpha', ['alpha.ping'], root, { v: 3 }), root), 'E_PAL3_EXT_BUNDLE_INVALID');
for (const r of rejected) if (r.trust === undefined) delete r.trust;

g.writeJson({
  specVersion: '0.7.0',
  section: '12.2, A.5 item 7',
  rule: 'A signed bundle is a PAL-CBOR map { body, sigMldsa87 }. msg = ascii(prefix) || SHA-384(body), ML-DSA-87 with a context. Bundle: prefix "pal3-ext-bundle-v1", ML-DSA context "pal3-ext-sig-v1", signed by signerPk of the body (v: 4). Publisher certificate: prefix "pal3-ext-publisher-cert-v1", ML-DSA context "pal3-ext-cert-v1", signed by the issuing trusted root (issuerPk). The signer is accepted when it equals a trusted root, or when body.publisherCert is a certificate issued by a trusted root, unexpired, whose publisherPk equals the signer and whose allowedExtensions and allowedPermissions cover the bundle (a bare * never matches a permission). All signatures are made in the deterministic ML-DSA mode.',
  trustedRoots: [{ id: 'vector-root', pkHex: hex(root.pk), identityDigestHex: hex(root.digest) }],
  verifierNowMs: NOW,
  bundles,
  publisherCertificates: [cert],
  rejected,
});

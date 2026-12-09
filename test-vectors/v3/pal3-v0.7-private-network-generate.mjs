// Generates pal3-v0.7-private-network-vectors.json (section 13.1-13.3, Draft 0.7.0): profile v5 and handover v3 signed with ML-DSA-87.
// Run: node test-vectors/v3/pal3-v0.7-private-network-generate.mjs --pal-core <pal-core checkout> [--out <file>]
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadCnsa2, palCoreArg } from '../../bin/cnsa2-reference.mjs';

const { palCore, out: outArg } = palCoreArg('node pal3-v0.7-private-network-generate.mjs --pal-core <checkout> [--out <file>]');
const out = outArg || resolve(dirname(fileURLToPath(import.meta.url)), 'pal3-v0.7-private-network-vectors.json');
const { sign, identity, seed, hex } = await loadCnsa2(palCore);

const PROFILE_CONTEXT = 'palexplorer-private-network-v5';
const HANDOVER_CONTEXT = 'palexplorer-private-network-handover-v3';

const person = (label) => {
  const id = identity(label);
  return { seedHex: hex(seed(`identity-${label}`)), dsaSeed: id.signing.secretKey, publicKey: hex(id.signing.publicKey), identityDigest: hex(id.identityDigest) };
};
const admin = person('pn-admin');
const memberOne = person('pn-member-one');
const memberTwo = person('pn-member-two');
const outsider = person('pn-outsider');

const flipLastByte = (h) => { const b = Buffer.from(h, 'hex'); b[b.length - 1] ^= 1; return b.toString('hex'); };
const iso = (ms) => new Date(ms).toISOString();

const profileJson = (p) => JSON.stringify({
  name: p.name, admin: p.admin, discoveryServers: p.discoveryServers, relays: p.relays,
  members: p.members.map((m) => ({ publicKey: m.publicKey, name: m.name ?? null, revoked: m.revoked })),
  privacyMode: p.privacyMode, issuedAt: p.issuedAt, version: p.version, expiresAt: p.expiresAt,
  networkId: p.networkId ?? null, networkCreator: p.networkCreator ?? null, networkNonce: p.networkNonce ?? null, networkCreatedAtMs: p.networkCreatedAtMs ?? null,
});
const profileBytes = (p, prefix = PROFILE_CONTEXT) => Buffer.from(`${prefix}\n${profileJson(p)}`, 'utf8');
const signProfile = (p, signer = admin, prefix = PROFILE_CONTEXT) => ({ ...p, signature: hex(sign(profileBytes(p, prefix), signer.dsaSeed, prefix)) });

const handoverBytes = (h, prefix = HANDOVER_CONTEXT) => Buffer.from(`${prefix}\n${JSON.stringify({ name: h.name, from: h.from, to: h.to, issuedAt: h.issuedAt, expiresAt: h.expiresAt })}`, 'utf8');
const signHandover = (h, signer = admin, prefix = HANDOVER_CONTEXT) => ({ ...h, signature: hex(sign(handoverBytes(h, prefix), signer.dsaSeed, prefix)) });

const networkNonce = '07'.repeat(32);
const networkCreatedAtMs = Date.UTC(2026, 10, 1);
const at = Buffer.alloc(8); at.writeBigUInt64BE(BigInt(networkCreatedAtMs));
const networkId = createHash('sha384').update('pal3-id-network-v2\0', 'latin1').update(Buffer.from(admin.identityDigest, 'hex')).update(Buffer.from(networkNonce, 'hex')).update(at).digest('hex');
const networkFields = { networkId, networkCreator: admin.identityDigest, networkNonce, networkCreatedAtMs };

const base = (over = {}) => ({
  name: 'Example Network', admin: admin.publicKey, discoveryServers: ['https://discovery.example.org'], relays: ['relay.example.org:3478'],
  members: [
    { publicKey: memberOne.publicKey, name: 'Alice', revoked: false },
    { publicKey: memberTwo.publicKey, name: null, revoked: true },
  ],
  privacyMode: 'normal', issuedAt: '2026-11-15T10:00:00.000Z', version: 5, expiresAt: '2026-12-15T10:00:00.000Z', ...networkFields, ...over,
});
const profile = signProfile(base());
const profileMinimal = signProfile({ ...base({ version: 6 }), networkId: undefined, networkCreator: undefined, networkNonce: undefined, networkCreatedAtMs: undefined });
const drop = (o, ...keys) => Object.fromEntries(Object.entries(o).filter(([k]) => !keys.includes(k)));

const handoverBase = { name: 'Example Network', from: admin.publicKey, to: memberOne.publicKey, issuedAt: '2026-11-15T10:00:00.000Z', expiresAt: '2026-12-15T10:00:00.000Z' };
const handover = signHandover(handoverBase);

const pcase = (name, object, expectedError, description, extra = {}) => ({ name, kind: 'profile', object, expectedError, description, ...extra });
const hcase = (name, object, expectedError, description, extra = {}) => ({ name, kind: 'handover', object, expectedError, description, ...extra });

const rejected = [
  pcase('profileWithoutSignature', drop(profile, 'signature'), 'E_PRIVATE_NETWORK_UNSIGNED', 'A profile without signature is rejected (13.1).'),
  pcase('profileWithLegacyAdminDsaPublicKey', { ...profile, adminDsaPublicKey: admin.publicKey }, 'E_PRIVATE_NETWORK_UNSIGNED', 'A field of profile version 4, adminDsaPublicKey, is present (13.1).'),
  pcase('profileWithLegacyMldsa65Signature', { ...profile, signatureMldsa65: profile.signature }, 'E_PRIVATE_NETWORK_UNSIGNED', 'A field of profile version 4, signatureMldsa65, is present (13.1).'),
  pcase('profileWithLegacyMemberDsaPublicKey', { ...profile, members: profile.members.map((m, i) => (i === 0 ? { ...m, dsaPublicKey: m.publicKey } : m)) }, 'E_PRIVATE_NETWORK_UNSIGNED', 'A member carries the field dsaPublicKey of profile version 4 (13.1).'),
  pcase('profileTamperedSignature', { ...profile, signature: flipLastByte(profile.signature) }, 'E_PRIVATE_NETWORK_BAD_SIGNATURE', 'One bit of the ML-DSA-87 signature is flipped (13.2).'),
  pcase('profileExpiryExtendedAfterSigning', { ...profile, expiresAt: '2026-12-16T10:00:00.000Z' }, 'E_PRIVATE_NETWORK_BAD_SIGNATURE', 'expiresAt changed after signing invalidates the signature (13.2).'),
  pcase('profileMemberAddedAfterSigning', { ...profile, members: [...profile.members, { publicKey: outsider.publicKey, name: null, revoked: false }] }, 'E_PRIVATE_NETWORK_BAD_SIGNATURE', 'A member added after signing invalidates the signature (13.2).'),
  pcase('profileSignedByAnotherKey', signProfile(base(), outsider), 'E_PRIVATE_NETWORK_BAD_SIGNATURE', 'Signed by a key that is not the admin key of the profile (13.2).'),
  pcase('profileSignedWithV4Context', signProfile(base(), admin, 'palexplorer-private-network-v4'), 'E_PRIVATE_NETWORK_BAD_SIGNATURE', 'Signed bytes and ML-DSA context of Draft 0.6.x profile version 4 (13.2).'),
  pcase('profileSignedWithV3Context', signProfile(base(), admin, 'palexplorer-private-network-v3'), 'E_PRIVATE_NETWORK_BAD_SIGNATURE', 'Signed bytes and ML-DSA context of Draft 0.6.x profile version 3 (13.2).'),
  pcase('profileSignedBytesWithoutSignatureContext', { ...profile, signature: hex(sign(profileBytes(base()), admin.dsaSeed, 'palexplorer-private-network-v4')) }, 'E_PRIVATE_NETWORK_BAD_SIGNATURE', 'Right signed bytes, ML-DSA context of another version (13.2).'),
  pcase('profileAdminKeyOfClassicalLength', signProfile(base({ admin: admin.publicKey.slice(0, 64) })), 'E_PRIVATE_NETWORK_INVALID', 'admin is 64 hexadecimal characters, not 5,184 (13.1).'),
  pcase('profileMemberKeyOfClassicalLength', signProfile(base({ members: [{ publicKey: memberOne.publicKey.slice(0, 64), name: 'Alice', revoked: false }] })), 'E_PRIVATE_NETWORK_INVALID', 'A member publicKey is 64 hexadecimal characters, not 5,184 (13.1).'),
  pcase('profileSignatureOfClassicalLength', { ...profile, signature: profile.signature.slice(0, 128) }, 'E_PRIVATE_NETWORK_INVALID', 'signature is 128 hexadecimal characters, not 9,254 (13.1).'),
  pcase('profileNetworkCreatorOfClassicalLength', signProfile(base({ networkCreator: admin.identityDigest.slice(0, 64) })), 'E_PRIVATE_NETWORK_INVALID', 'networkCreator is 64 hexadecimal characters, not an identity digest of 96 (13.1).'),
  pcase('profileWithoutDiscoveryServer', signProfile(base({ discoveryServers: [] })), 'E_PRIVATE_NETWORK_INVALID', 'discoveryServers needs 1 to 64 entries (13.1).'),
  pcase('profileDiscoveryServerNotHttps', signProfile(base({ discoveryServers: ['http://discovery.example.org'] })), 'E_PRIVATE_NETWORK_INVALID', 'discoveryServers entries are https:// URLs (13.1).'),
  pcase('profilePrivacyModeUnknown', signProfile(base({ privacyMode: 'paranoid' })), 'E_PRIVATE_NETWORK_INVALID', 'privacyMode is normal, enhanced or maximum (13.1).'),
  pcase('profileNetworkIdNotDerived', signProfile(base({ networkId: flipLastByte(networkId) })), 'E_PRIVATE_NETWORK_BAD_NETWORK_ID', 'networkId is not the identifier of creator, nonce and time, whatever the signature (13.1, 14.5).'),
  pcase('profileNetworkIdOfClassicalDerivation', signProfile(base({ networkId: createHash('sha384').update('pal3-id-network-v1\0', 'latin1').update(Buffer.from(admin.identityDigest, 'hex')).update(Buffer.from(networkNonce, 'hex')).update(at).digest('hex') })), 'E_PRIVATE_NETWORK_BAD_NETWORK_ID', 'networkId computed with the label pal3-id-network-v1 of Draft 0.6.x (14.5).'),
  pcase('profileIssuedAtNotUtc', signProfile(base({ issuedAt: '2026-11-15 10:00:00' })), 'E_PRIVATE_NETWORK_BAD_DATE', 'issuedAt is not a UTC time in the form of 13.1.'),
  pcase('profileValidityOf367Days', signProfile(base({ expiresAt: iso(Date.parse('2026-11-15T10:00:00.000Z') + 367 * 86400000) })), 'E_PRIVATE_NETWORK_BAD_DATE', 'expiresAt is 367 days after issuedAt, above 366 (13.1).'),
  pcase('profileExpiresBeforeIssued', signProfile(base({ expiresAt: '2026-11-14T10:00:00.000Z' })), 'E_PRIVATE_NETWORK_BAD_DATE', 'expiresAt is earlier than issuedAt (13.1).'),
  pcase('profileFileAboveOneMebibyte', profile, 'E_PRIVATE_NETWORK_TOO_LARGE', 'A valid profile in a file of 1 MiB + 1 byte (13.1).', { fileSizeBytes: 1048577 }),
  hcase('handoverTamperedSignature', { ...handover, signature: flipLastByte(handover.signature) }, 'E_PRIVATE_NETWORK_BAD_SIGNATURE', 'One bit of the ML-DSA-87 signature is flipped (13.3).'),
  hcase('handoverChangedAfterSigning', { ...handover, expiresAt: '2026-12-14T10:00:00.000Z' }, 'E_PRIVATE_NETWORK_BAD_SIGNATURE', 'expiresAt changed after signing (13.3).'),
  hcase('handoverSignedByAnotherKey', signHandover(handoverBase, outsider), 'E_PRIVATE_NETWORK_BAD_SIGNATURE', 'Not signed by the key in from (13.3).'),
  hcase('handoverSignedWithV1Context', signHandover(handoverBase, admin, 'palexplorer-private-network-handover-v1'), 'E_PRIVATE_NETWORK_HANDOVER', 'Context string of the Draft 0.6.x handover version 1 (13.3).'),
  hcase('handoverSignedWithV2Context', signHandover(handoverBase, admin, 'palexplorer-private-network-handover-v2'), 'E_PRIVATE_NETWORK_HANDOVER', 'Context string of the Draft 0.6.x handover version 2 (13.3).'),
  hcase('handoverSignedWithProfileContext', signHandover(handoverBase, admin, PROFILE_CONTEXT), 'E_PRIVATE_NETWORK_BAD_SIGNATURE', 'Signed under the profile context, not the handover context (13.3).'),
  hcase('handoverLifetimeOf31Days', signHandover({ ...handoverBase, expiresAt: '2026-12-16T10:00:00.000Z' }), 'E_PRIVATE_NETWORK_BAD_VALIDITY', 'The lifetime is 31 days, above 30 (13.3).'),
  hcase('handoverToSameKey', signHandover({ ...handoverBase, to: admin.publicKey }), 'E_PRIVATE_NETWORK_HANDOVER', 'to equals from (13.3).'),
  hcase('handoverToKeyThatIsNoMember', signHandover({ ...handoverBase, to: outsider.publicKey }), 'E_PRIVATE_NETWORK_NOT_MEMBER', 'to is not a member of the active profile (13.3).'),
  hcase('handoverToRevokedMember', signHandover({ ...handoverBase, to: memberTwo.publicKey }), 'E_PRIVATE_NETWORK_NOT_MEMBER', 'to is a revoked member of the active profile (13.3).'),
  hcase('handoverFromNotTheCurrentAdministrator', signHandover({ ...handoverBase, from: memberOne.publicKey, to: memberTwo.publicKey }, memberOne), 'E_PRIVATE_NETWORK_ADMIN_MISMATCH', 'from is not the administrator of the active profile (13.3).'),
  hcase('handoverKeyOfClassicalLength', signHandover({ ...handoverBase, to: memberOne.publicKey.slice(0, 64) }), 'E_PRIVATE_NETWORK_INVALID', 'to is 64 hexadecimal characters, not 5,184 (13.3).'),
  hcase('handoverWithLegacyFields', { ...handover, fromDsaPublicKey: admin.publicKey, toDsaPublicKey: memberOne.publicKey }, 'E_PRIVATE_NETWORK_INVALID', 'The fields of handover version 2 are present (13.3).'),
  hcase('handoverWithoutSignature', drop(handover, 'signature'), 'E_PRIVATE_NETWORK_INVALID', 'A handover without signature (13.3).'),
  hcase('handoverFileAboveOneMebibyte', handover, 'E_PRIVATE_NETWORK_TOO_LARGE', 'A valid handover in a file of 1 MiB + 1 byte (13.6).', { fileSizeBytes: 1048577 }),
];

const keyEntry = (k) => ({ seedHex: k.seedHex, publicKey: k.publicKey, identityDigest: k.identityDigest });
const withBytes = (object, bytes, extra = {}) => ({ object, signedBytesUtf8: bytes.toString('utf8'), signedBytesHex: bytes.toString('hex'), ...extra });

const doc = {
  specVersion: '0.7.0',
  description: 'Private network profile version 5 and handover version 3 (section 13.1-13.3): ML-DSA-87 signatures over the context line and the compact JSON, exact signed bytes, and rejections.',
  generatedBy: 'test-vectors/v3/pal3-v0.7-private-network-generate.mjs',
  keys: { admin: keyEntry(admin), memberOne: keyEntry(memberOne), memberTwo: keyEntry(memberTwo), outsider: keyEntry(outsider) },
  profile: withBytes(profile, profileBytes(profile), { context: PROFILE_CONTEXT, adminIdentityPinHex: admin.identityDigest }),
  profileWithoutNetworkId: withBytes(profileMinimal, profileBytes(profileMinimal), { context: PROFILE_CONTEXT, adminIdentityPinHex: admin.identityDigest }),
  handover: withBytes(handover, handoverBytes(handover), { context: HANDOVER_CONTEXT }),
  rejected,
};
writeFileSync(out, `${JSON.stringify(doc, null, 2)}\n`);
console.log(`wrote ${out}: ${rejected.length} rejected cases`);

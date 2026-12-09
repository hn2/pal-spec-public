// Generates test-vectors/v3/pal3-v0.7-private-network-accept-vectors.json (spec sections 13.2 network fields, 13.4, 13.5, 13.6), Draft 0.7.0.
// Run: node bin/generate-v0.6-private-network-accept-vectors.mjs --pal-core <pal-core checkout> [--out <file>]
// Profiles and handovers are signed with ML-DSA-87 (context palexplorer-private-network-v5 and ...-handover-v3, deterministic mode). The expected
// decision of every case is written here by hand from the specification text and the desktop implementation (hn2/palexplorer lib/core/privateNetwork.js,
// read at ad22d936); validators/network.mjs recomputes them.
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadCnsa2, palCoreArg } from './cnsa2-reference.mjs';

const { palCore, out: outArg } = palCoreArg('node bin/generate-v0.6-private-network-accept-vectors.mjs --pal-core <checkout> [--out <file>]');
const out = outArg || resolve(dirname(fileURLToPath(import.meta.url)), '../test-vectors/v3/pal3-v0.7-private-network-accept-vectors.json');
const { sign, identity, seed, hex } = await loadCnsa2(palCore);

const PROFILE_CONTEXT = 'palexplorer-private-network-v5';
const HANDOVER_CONTEXT = 'palexplorer-private-network-handover-v3';
const key = (label) => {
  const id = identity(label);
  return { seedHex: hex(seed(`identity-${label}`)), dsaSeed: id.signing.secretKey, publicKey: hex(id.signing.publicKey), identityDigest: hex(id.identityDigest) };
};
const admin = key('pn-accept-admin');
const alice = key('pn-accept-alice');
const bob = key('pn-accept-bob');
const otherAdmin = key('pn-accept-other-admin');
const newAdmin = key('pn-accept-new-admin');

const NOW = Date.UTC(2026, 10, 24, 12, 0, 0);
const DAY = 24 * 3600 * 1000;
const iso = (ms) => new Date(ms).toISOString();
const networkIdOf = (creatorDigestHex, nonceHex, createdMs) => {
  const created = Buffer.alloc(8);
  created.writeBigUInt64BE(BigInt(createdMs));
  return createHash('sha384').update(Buffer.from('pal3-id-network-v2\0', 'latin1')).update(Buffer.from(creatorDigestHex, 'hex')).update(Buffer.from(nonceHex, 'hex')).update(created).digest('hex');
};
const signedBytes = (p) => `${PROFILE_CONTEXT}
` + JSON.stringify({
  name: p.name, admin: p.admin, discoveryServers: p.discoveryServers, relays: p.relays,
  members: p.members.map((m) => ({ publicKey: m.publicKey, name: m.name ?? null, revoked: Boolean(m.revoked) })),
  privacyMode: p.privacyMode, issuedAt: p.issuedAt, version: p.version, expiresAt: p.expiresAt,
  networkId: p.networkId ?? null, networkCreator: p.networkCreator ?? null, networkNonce: p.networkNonce ?? null, networkCreatedAtMs: p.networkCreatedAtMs ?? null,
});
const base = (over = {}) => ({
  name: 'Example Network', admin: admin.publicKey, discoveryServers: ['https://discovery.example.org'], relays: ['relay.example.org:3478'],
  members: [{ publicKey: alice.publicKey, name: 'Alice', revoked: false }, { publicKey: bob.publicKey, name: null, revoked: true }],
  privacyMode: 'normal', issuedAt: iso(NOW - DAY), version: 3, expiresAt: iso(NOW + 29 * DAY), ...over,
});
const signed = (p, signer = admin) => ({ ...p, signature: hex(sign(Buffer.from(signedBytes(p), 'utf8'), signer.dsaSeed, PROFILE_CONTEXT)) });
const handoverBytes = (h) => `${HANDOVER_CONTEXT}
` + JSON.stringify({ name: h.name, from: h.from, to: h.to, issuedAt: h.issuedAt, expiresAt: h.expiresAt });
const signedHandover = (h, signer = admin) => ({ ...h, signature: hex(sign(Buffer.from(handoverBytes(h), 'utf8'), signer.dsaSeed, HANDOVER_CONTEXT)) });

const nonce = '07'.repeat(32);
const createdMs = Date.UTC(2026, 10, 1);
const networkFields = { networkCreator: admin.identityDigest, networkNonce: nonce, networkCreatedAtMs: createdMs, networkId: networkIdOf(admin.identityDigest, nonce, createdMs) };

const state = (over = {}) => ({ nowMs: NOW, currentAdmin: null, floor: {}, storedSignature: null, handover: null, retired: [], ...over });
const accept = (name, description, st, incoming, options, expected) => ({ name, description, state: st, incoming, options: { replace: false, expectAdmin: null, fileBytes: 4096, ...options }, expected });
const v5 = signed(base({ version: 5 }));
const accepted = { decision: 'accepted' };
const accepts = [
  accept('firstJoinWithConfirmedAdminKey', 'No network yet; the user confirmed the administrator key', state(), signed(base()), { expectAdmin: admin.publicKey }, accepted),
  accept('firstJoinWithoutConfirmation', 'No network yet and no out-of-band confirmation', state(), signed(base()), {}, { error: 'E_PRIVATE_NETWORK_CONFIRM_ADMIN' }),
  accept('firstJoinNamingAnotherAdministrator', 'The user named a different key than the file is signed by', state(), signed(base()), { expectAdmin: otherAdmin.publicKey }, { error: 'E_PRIVATE_NETWORK_ADMIN_MISMATCH' }),
  accept('currentAdministratorNewerVersion', 'Same administrator, version above the floor, no confirmation needed', state({ currentAdmin: admin.publicKey, floor: { [admin.publicKey]: 3 }, storedSignature: 'aa' }), signed(base({ version: 4 })), {}, accepted),
  accept('olderVersionIsRefused', 'Version 2 after the floor 3: replaying a file from before a revocation', state({ currentAdmin: admin.publicKey, floor: { [admin.publicKey]: 3 } }), signed(base({ version: 2 })), {}, { error: 'E_PRIVATE_NETWORK_OLDER' }),
  accept('sameVersionSameSignatureIsOlder', 'The stored profile imported again is not newer', state({ currentAdmin: admin.publicKey, floor: { [admin.publicKey]: 3 }, storedSignature: signed(base()).signature }), signed(base()), {}, { error: 'E_PRIVATE_NETWORK_OLDER' }),
  accept('sameVersionDifferentSignatureIsAConflict', 'Same version, other bytes (other members): the administrator must sign a new version', state({ currentAdmin: admin.publicKey, floor: { [admin.publicKey]: 3 }, storedSignature: 'bb'.repeat(64) }), signed(base({ members: [] })), {}, { error: 'E_PRIVATE_NETWORK_CONFLICT' }),
  accept('versionFloorSurvivesLeavingTheNetwork', 'The client left the network (no current administrator) but keeps the floor 5', state({ floor: { [admin.publicKey]: 5 } }), signed(base({ version: 4 })), { expectAdmin: admin.publicKey }, { error: 'E_PRIVATE_NETWORK_OLDER' }),
  accept('expiredProfileIsRefused', 'expiresAt one millisecond in the past, no clock-skew allowance', state({ currentAdmin: admin.publicKey }), signed(base({ issuedAt: iso(NOW - 3 * DAY), expiresAt: iso(NOW - 1) })), {}, { error: 'E_PRIVATE_NETWORK_EXPIRED' }),
  accept('expiryExactlyNowIsRefused', 'expiresAt equal to now is not in the future', state({ currentAdmin: admin.publicKey }), signed(base({ issuedAt: iso(NOW - 3 * DAY), expiresAt: iso(NOW) })), {}, { error: 'E_PRIVATE_NETWORK_EXPIRED' }),
  accept('issuedMoreThan24HoursAheadIsRefused', 'issuedAt 24 hours and one millisecond in the future', state({ currentAdmin: admin.publicKey }), signed(base({ issuedAt: iso(NOW + DAY + 1), expiresAt: iso(NOW + 30 * DAY) })), {}, { error: 'E_PRIVATE_NETWORK_BAD_DATE' }),
  accept('issuedExactly24HoursAheadIsAccepted', 'issuedAt exactly 24 hours in the future', state({ currentAdmin: admin.publicKey }), signed(base({ issuedAt: iso(NOW + DAY), expiresAt: iso(NOW + 30 * DAY) })), {}, accepted),
  accept('changedFieldBreaksTheSignature', 'A member added after signing', state({ currentAdmin: admin.publicKey }), { ...signed(base()), members: [...base().members, { publicKey: 'cc'.repeat(2592), name: null, revoked: false }] }, {}, { error: 'E_PRIVATE_NETWORK_BAD_SIGNATURE' }),
  accept('extendedExpiryBreaksTheSignature', 'expiresAt moved one day later after signing', state({ currentAdmin: admin.publicKey }), { ...signed(base()), expiresAt: iso(NOW + 30 * DAY) }, {}, { error: 'E_PRIVATE_NETWORK_BAD_SIGNATURE' }),
  accept('unsignedProfileIsRefused', 'No signature', state({ currentAdmin: admin.publicKey }), base(), {}, { error: 'E_PRIVATE_NETWORK_UNSIGNED' }),
  accept('versionZeroIsRefused', 'version must be at least 1', state({ currentAdmin: admin.publicKey }), signed(base({ version: 0 })), {}, { error: 'E_PRIVATE_NETWORK_UNSIGNED' }),
  accept('validityOverThreeHundredSixtySixDaysIsRefused', 'expiresAt 367 days after issuedAt', state({ currentAdmin: admin.publicKey }), signed(base({ issuedAt: iso(NOW - DAY), expiresAt: iso(NOW + 366 * DAY) })), {}, { error: 'E_PRIVATE_NETWORK_BAD_DATE' }),
  accept('validityOfThreeHundredSixtySixDaysIsAccepted', 'expiresAt exactly 366 days after issuedAt', state({ currentAdmin: admin.publicKey }), signed(base({ issuedAt: iso(NOW - DAY), expiresAt: iso(NOW + 365 * DAY) })), {}, accepted),
  accept('expiryBeforeIssueIsRefused', 'expiresAt earlier than issuedAt', state({ currentAdmin: admin.publicKey }), signed(base({ issuedAt: iso(NOW - DAY), expiresAt: iso(NOW - 2 * DAY) })), {}, { error: 'E_PRIVATE_NETWORK_BAD_DATE' }),
  accept('fileAboveOneMebibyteIsRefused', 'A file of 1 MiB + 1 byte', state({ currentAdmin: admin.publicKey }), signed(base()), { fileBytes: 1048577 }, { error: 'E_PRIVATE_NETWORK_TOO_LARGE' }),
  accept('fileOfOneMebibyteIsAccepted', 'A file of exactly 1 MiB', state({ currentAdmin: admin.publicKey }), signed(base({ version: 4 })), { fileBytes: 1048576 }, accepted),
  accept('otherAdministratorWithoutSwitchIsRefused', 'A file from another administrator than the current one', state({ currentAdmin: admin.publicKey }), signed(base({ admin: otherAdmin.publicKey }), otherAdmin), { expectAdmin: otherAdmin.publicKey }, { error: 'E_PRIVATE_NETWORK_OTHER_ADMIN' }),
  accept('otherAdministratorWithExplicitSwitch', 'The user explicitly chose to switch networks and confirmed the key', state({ currentAdmin: admin.publicKey }), signed(base({ admin: otherAdmin.publicKey }), otherAdmin), { replace: true, expectAdmin: otherAdmin.publicKey }, accepted),
  accept('handoverNamesTheNewAdministrator', 'A valid unexpired handover from the current administrator names the signer: no confirmation needed',
    state({ currentAdmin: admin.publicKey, handover: { from: admin.publicKey, to: newAdmin.publicKey, expiresAt: iso(NOW + 10 * DAY) } }), signed(base({ admin: newAdmin.publicKey }), newAdmin), {}, accepted),
  accept('expiredHandoverDoesNotCount', 'The handover has expired', state({ currentAdmin: admin.publicKey, handover: { from: admin.publicKey, to: newAdmin.publicKey, expiresAt: iso(NOW - 1) } }), signed(base({ admin: newAdmin.publicKey }), newAdmin), {}, { error: 'E_PRIVATE_NETWORK_OTHER_ADMIN' }),
  accept('handoverToAnotherKeyDoesNotCount', 'The handover names a different new administrator than the signer', state({ currentAdmin: admin.publicKey, handover: { from: admin.publicKey, to: bob.publicKey, expiresAt: iso(NOW + 10 * DAY) } }), signed(base({ admin: newAdmin.publicKey }), newAdmin), {}, { error: 'E_PRIVATE_NETWORK_OTHER_ADMIN' }),
  accept('retiredAdministratorCannotSignAgain', 'The old key was replaced by a handover', state({ currentAdmin: newAdmin.publicKey, retired: [admin.publicKey] }), signed(base({ version: 9 })), { replace: true, expectAdmin: admin.publicKey }, { error: 'E_PRIVATE_NETWORK_RETIRED_ADMIN' }),
  accept('expiredStoredProfileEndsWithNewerProfileFromTheSameAdministrator', 'The stored profile expired (lockdown); a newer profile from the same administrator ends it without confirmation', state({ currentAdmin: admin.publicKey, floor: { [admin.publicKey]: 3 }, storedSignature: 'aa' }), signed(base({ version: 4 })), {}, accepted),
  accept('networkFieldsAreSigned', 'networkId, creator, nonce and creation time are part of the signed bytes', state({ currentAdmin: admin.publicKey }), signed(base({ version: 4, ...networkFields })), {}, accepted),
  accept('networkIdentityReplacedAfterSigningBreaksTheSignature', 'creator, nonce, creation time and the identifier derived from them replaced after signing: consistent, but not what the administrator signed', state({ currentAdmin: admin.publicKey }), { ...signed(base({ version: 4, ...networkFields })), networkCreator: otherAdmin.identityDigest, networkNonce: '08'.repeat(32), networkCreatedAtMs: createdMs + 1, networkId: networkIdOf(otherAdmin.identityDigest, '08'.repeat(32), createdMs + 1) }, {}, { error: 'E_PRIVATE_NETWORK_BAD_SIGNATURE' }),
  accept('networkIdNotDerivedFromItsFieldsIsRefused', 'networkId replaced after signing by a value that is not the identifier of creator, nonce and creation time', state({ currentAdmin: admin.publicKey }), { ...signed(base({ version: 4, ...networkFields })), networkId: 'dd'.repeat(48) }, {}, { error: 'E_PRIVATE_NETWORK_BAD_NETWORK_ID' }),
];

// 13.5: what a client does with a stored profile, and with hosts and keys while a profile is active.
const localKey = (hex) => hex;
const stored = (p, over = {}) => ({ profile: p, localPublicKey: localKey('ee'.repeat(2592)), nowMs: NOW, ...over });
const stateCases = [
  { name: 'validStoredProfileIsActive', ...stored(signed(base())), expected: { mode: 'active' } },
  { name: 'tamperedStoredProfileIsLockdown', ...stored({ ...signed(base()), members: [...base().members, { publicKey: 'cc'.repeat(2592), name: null, revoked: false }] }), expected: { mode: 'lockdown' } },
  { name: 'unsignedStoredProfileIsLockdown', ...stored(base()), expected: { mode: 'lockdown' } },
  { name: 'expiredStoredProfileIsLockdown', ...stored(signed(base({ issuedAt: iso(NOW - 40 * DAY), expiresAt: iso(NOW - DAY) }))), expected: { mode: 'lockdown' } },
  { name: 'storedProfileExpiringExactlyNowIsLockdown', ...stored(signed(base({ issuedAt: iso(NOW - 40 * DAY), expiresAt: iso(NOW) }))), expected: { mode: 'lockdown' } },
  { name: 'expiredProfileOnTheAdministratorDeviceStaysUsableToSign', ...stored(signed(base({ issuedAt: iso(NOW - 40 * DAY), expiresAt: iso(NOW - DAY) })), { localPublicKey: admin.publicKey }), expected: { mode: 'active' } },
  { name: 'unsignedProfileOnTheAdministratorDeviceIsAccepted', ...stored(base(), { localPublicKey: admin.publicKey }), expected: { mode: 'active' } },
];
const net = signed(base());
const memberCases = [
  ['activeMemberMayConnect', alice.publicKey, true],
  ['revokedMemberIsRefused', bob.publicKey, false],
  ['unknownKeyIsRefused', 'cc'.repeat(2592), false],
  ['upperCaseKeyIsTheSameKey', alice.publicKey.toUpperCase(), true],
  ['administratorThatIsNoMemberIsRefused', admin.publicKey, false],
  ['emptyKeyIsRefused', '', false],
].map(([name, publicKey, allowed]) => ({ name, publicKey, allowed }));
const hostCases = [
  ['listedDiscoveryServer', 'https://discovery.example.org/api/v1/shares', true],
  ['listedRelayHostAndPort', 'relay.example.org:3478', true],
  ['relayHostCoversHttpsToThatHost', 'https://relay.example.org/health', true],
  ['otherHostIsRefused', 'https://example.com/', false],
  ['subdomainOfAListedHostIsRefused', 'https://evil.discovery.example.org/', false],
  ['listedHostAsSubstringIsRefused', 'https://discovery.example.org.evil.test/', false],
  ['ipAddressIsRefused', 'https://203.0.113.9/', false],
  ['unreadableAddressIsRefused', 'https://[::1', false],
].map(([name, url, allowed]) => ({ name, url, allowed }));

// 13.5: what a client does while a profile is active, beyond hosts and members. `profile` names the stored profile state.
const behaviors = [
  { name: 'publicDhtIsRefused', requirement: 'MUST NOT use a public DHT', operation: 'startPublicDht', profile: 'active', expected: { decision: 'refused' } },
  { name: 'publicDhtIsRefusedInLockdown', requirement: 'MUST NOT use a public DHT', operation: 'startPublicDht', profile: 'lockdown', expected: { decision: 'refused' } },
  { name: 'publicBootstrapListIsNotUsed', requirement: 'MUST NOT use a public bootstrap list: the discovery servers are those of the profile and nothing else', operation: 'discoveryServers', profile: 'active', expected: { servers: net.discoveryServers } },
  { name: 'lockdownHasNoDiscoveryServers', requirement: 'Lockdown: no discovery servers, so the client refuses instead of falling back to the public network', operation: 'discoveryServers', profile: 'lockdown', expected: { servers: [] } },
  { name: 'handEditedStoredProfileIsVerifiedAgainWithin60Seconds', requirement: 'A hand-edited stored profile MUST NOT widen access (verified again at least every 60 seconds)', operation: 'isMemberAllowed', profile: 'active', edit: { addMember: 'cc'.repeat(2592), resigned: false }, afterMs: 60000, publicKey: 'cc'.repeat(2592), expected: { allowed: false } },
];

const doc = {
  specVersion: '0.7.0',
  section: '13.2, 13.4, 13.5, 13.6',
  description: 'Private network profile acceptance (13.4, 13.6), stored-profile verification and lockdown, member and host decisions (13.5), and the network fields of the signed bytes (13.2).',
  generatedBy: 'bin/generate-v0.6-private-network-accept-vectors.mjs',
  nowMs: NOW,
  keys: { admin: { seedHex: admin.seedHex, publicKey: admin.publicKey, identityDigest: admin.identityDigest }, alice: { seedHex: alice.seedHex, publicKey: alice.publicKey, identityDigest: alice.identityDigest }, bob: { seedHex: bob.seedHex, publicKey: bob.publicKey, identityDigest: bob.identityDigest }, otherAdmin: { seedHex: otherAdmin.seedHex, publicKey: otherAdmin.publicKey, identityDigest: otherAdmin.identityDigest }, newAdmin: { seedHex: newAdmin.seedHex, publicKey: newAdmin.publicKey, identityDigest: newAdmin.identityDigest } },
  limits: { fileBytes: 1048576, issuedAheadMs: DAY, maxValidityMs: 366 * DAY },
  networkId: { nonceHex: nonce, createdAtMs: createdMs, creator: admin.identityDigest, expectedHex: networkFields.networkId },
  handoverExample: signedHandover({ name: 'Example Network', from: admin.publicKey, to: alice.publicKey, issuedAt: iso(NOW - DAY), expiresAt: iso(NOW + 29 * DAY) }),
  accept: accepts,
  state: stateCases,
  activeProfile: net,
  members: memberCases,
  hosts: hostCases,
  behaviors,
};
writeFileSync(out, `${JSON.stringify(doc, null, 2)}\n`);
console.log(`wrote ${out}: ${accepts.length} accept, ${stateCases.length} state, ${memberCases.length} member, ${hostCases.length} host cases, ${behaviors.length} behaviors`);

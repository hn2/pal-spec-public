// Draft 0.7.0 validators for the network group: private network (13), mailbox (14.6), sealed relay (14.10), NAT traversal (4.1),
// peer exchange (14.3), transport and local policy, plaintext records (6.2) and chunk outboards (8.1.1).
// Independent of pal-core: node:crypto through cnsa2.mjs only.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import crypto from 'node:crypto';
import * as c2 from '../cnsa2.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
export const vectorFile = (name) => JSON.parse(readFileSync(join(root, 'test-vectors', 'v3', name), 'utf8'));
const unhex = (h) => Buffer.from(h, 'hex');
const hexOf = (b) => Buffer.from(b).toString('hex');
const isLowerHex = (s, len) => typeof s === 'string' && s.length === len && /^[0-9a-f]+$/.test(s);
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const requireSpec = (v, fail) => { if (v.specVersion !== '0.7.0') fail(`specVersion must be 0.7.0, got ${v.specVersion}`); };
const MIB = 1048576;
const DAY = 86400000;

// Keys are derived from the root seed of the vector (spec 4.4) and compared with the published values.
function checkPerson(name, k, fail) {
  const id = c2.identityFromSeed(unhex(k.seedHex));
  if (hexOf(id.dsaPk) !== k.publicKey) fail(`key ${name}: public key does not derive from the seed`);
  if (hexOf(id.identityDigest) !== k.identityDigest) fail(`key ${name}: identity digest mismatch`);
  return id;
}

const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{3})?Z$/;
const isoOk = (s) => typeof s === 'string' && ISO_RE.test(s) && !Number.isNaN(Date.parse(s));
const relayOk = (r) => typeof r === 'string' && (/^https:\/\/[^\s/]+/.test(r) || /^[A-Za-z0-9.-]+:\d{1,5}$/.test(r));
const networkIdOf = (creatorDigestHex, nonceHex, createdMs) => hexOf(c2.sha384('pal3-id-network-v2\0', unhex(creatorDigestHex), unhex(nonceHex), u64(createdMs)));

export const PROFILE_CONTEXT = 'palexplorer-private-network-v5';
export const HANDOVER_CONTEXT = 'palexplorer-private-network-handover-v3';
const LEGACY_HANDOVER_CONTEXTS = ['palexplorer-private-network-handover-v1', 'palexplorer-private-network-handover-v2'];

export const profileSignedBytes = (o, prefix = PROFILE_CONTEXT) => Buffer.from(`${prefix}\n${JSON.stringify({
  name: o.name, admin: o.admin, discoveryServers: o.discoveryServers, relays: o.relays,
  members: o.members.map((m) => ({ publicKey: m.publicKey, name: m.name ?? null, revoked: m.revoked })),
  privacyMode: o.privacyMode, issuedAt: o.issuedAt, version: o.version, expiresAt: o.expiresAt,
  networkId: o.networkId ?? null, networkCreator: o.networkCreator ?? null, networkNonce: o.networkNonce ?? null, networkCreatedAtMs: o.networkCreatedAtMs ?? null,
})}`, 'utf8');
export const handoverSignedBytes = (o, prefix = HANDOVER_CONTEXT) => Buffer.from(`${prefix}\n${JSON.stringify({ name: o.name, from: o.from, to: o.to, issuedAt: o.issuedAt, expiresAt: o.expiresAt })}`, 'utf8');

const dsaOk = (sigHex, bytes, pkHex, context) => c2.dsaVerify(unhex(sigHex), bytes, unhex(pkHex), context);

// 13.1, 13.2: the profile model. Returns 'accepted' or the error identifier.
export function verifyProfile(o, { fileSizeBytes = 0 } = {}) {
  if (fileSizeBytes > MIB) return 'E_PRIVATE_NETWORK_TOO_LARGE';
  const legacy = o.adminDsaPublicKey !== undefined || o.signatureMldsa65 !== undefined || (Array.isArray(o.members) && o.members.some((m) => m.dsaPublicKey !== undefined));
  if (o.signature === undefined || legacy) return 'E_PRIVATE_NETWORK_UNSIGNED';
  const net = [o.networkId, o.networkCreator, o.networkNonce, o.networkCreatedAtMs];
  const netCount = net.filter((x) => x !== undefined && x !== null).length;
  const shapeOk = typeof o.name === 'string' && o.name.length <= 128 && isLowerHex(o.admin, 5184)
    && Array.isArray(o.discoveryServers) && o.discoveryServers.length >= 1 && o.discoveryServers.length <= 64 && o.discoveryServers.every((s) => typeof s === 'string' && s.startsWith('https://'))
    && Array.isArray(o.relays) && o.relays.length <= 64 && o.relays.every(relayOk)
    && Array.isArray(o.members) && o.members.length <= 10000 && o.members.every((m) => isLowerHex(m.publicKey, 5184) && (m.name === null || m.name === undefined || (typeof m.name === 'string' && m.name.length <= 128)) && typeof m.revoked === 'boolean')
    && ['normal', 'enhanced', 'maximum'].includes(o.privacyMode) && Number.isInteger(o.version) && o.version >= 1
    && (netCount === 0 || (netCount === 4 && isLowerHex(o.networkId, 96) && isLowerHex(o.networkCreator, 96) && isLowerHex(o.networkNonce, 64) && Number.isInteger(o.networkCreatedAtMs) && o.networkCreatedAtMs >= 0))
    && isLowerHex(o.signature, 9254);
  if (!shapeOk) return 'E_PRIVATE_NETWORK_INVALID';
  if (!isoOk(o.issuedAt) || !isoOk(o.expiresAt)) return 'E_PRIVATE_NETWORK_BAD_DATE';
  if (netCount === 4 && networkIdOf(o.networkCreator, o.networkNonce, o.networkCreatedAtMs) !== o.networkId) return 'E_PRIVATE_NETWORK_BAD_NETWORK_ID';
  const span = Date.parse(o.expiresAt) - Date.parse(o.issuedAt);
  if (span <= 0 || span > 366 * DAY) return 'E_PRIVATE_NETWORK_BAD_DATE';
  return dsaOk(o.signature, profileSignedBytes(o), o.admin, PROFILE_CONTEXT) ? 'accepted' : 'E_PRIVATE_NETWORK_BAD_SIGNATURE';
}

// 13.3: the handover model against the active profile.
export function verifyHandover(o, profile, { fileSizeBytes = 0 } = {}) {
  if (fileSizeBytes > MIB) return 'E_PRIVATE_NETWORK_TOO_LARGE';
  const keys = Object.keys(o).sort().join(',');
  if (keys !== 'expiresAt,from,issuedAt,name,signature,to' || !isLowerHex(o.from, 5184) || !isLowerHex(o.to, 5184) || !isLowerHex(o.signature, 9254) || typeof o.name !== 'string') return 'E_PRIVATE_NETWORK_INVALID';
  if (!isoOk(o.issuedAt) || !isoOk(o.expiresAt)) return 'E_PRIVATE_NETWORK_BAD_DATE';
  const span = Date.parse(o.expiresAt) - Date.parse(o.issuedAt);
  if (span <= 0 || span > 30 * DAY) return 'E_PRIVATE_NETWORK_BAD_VALIDITY';
  if (!dsaOk(o.signature, handoverSignedBytes(o), o.from, HANDOVER_CONTEXT)) {
    if (LEGACY_HANDOVER_CONTEXTS.some((p) => dsaOk(o.signature, handoverSignedBytes(o, p), o.from, p))) return 'E_PRIVATE_NETWORK_HANDOVER';
    return 'E_PRIVATE_NETWORK_BAD_SIGNATURE';
  }
  if (o.from !== profile.admin) return 'E_PRIVATE_NETWORK_ADMIN_MISMATCH';
  if (o.to === o.from) return 'E_PRIVATE_NETWORK_HANDOVER';
  if (!profile.members.some((m) => m.publicKey === o.to && !m.revoked)) return 'E_PRIVATE_NETWORK_NOT_MEMBER';
  return 'accepted';
}

// 13.1-13.3
export function runPrivateNetworkValidation(v = vectorFile('pal3-v0.6-private-network-vectors.json')) {
  const fail = (m) => { throw new Error(`private-network vector: ${m}`); };
  requireSpec(v, fail);
  const ids = {};
  for (const [name, k] of Object.entries(v.keys)) ids[name] = checkPerson(name, k, fail);

  for (const key of ['profile', 'profileWithoutNetworkId']) {
    const p = v[key];
    const bytes = profileSignedBytes(p.object);
    if (bytes.toString('utf8') !== p.signedBytesUtf8 || bytes.toString('hex') !== p.signedBytesHex) fail(`${key} signed bytes mismatch`);
    if (p.context !== PROFILE_CONTEXT || !p.signedBytesUtf8.startsWith(`${PROFILE_CONTEXT}\n`)) fail(`${key} context`);
    if (p.object.admin !== v.keys.admin.publicKey) fail(`${key} admin key`);
    if (hexOf(c2.identityDigest(unhex(p.object.admin))) !== p.adminIdentityPinHex) fail(`${key} admin identity pin mismatch`);
    if (verifyProfile(p.object) !== 'accepted') fail(`${key} failed verification`);
    const order = Object.keys(JSON.parse(p.signedBytesUtf8.split('\n')[1]));
    if (order.join(',') !== 'name,admin,discoveryServers,relays,members,privacyMode,issuedAt,version,expiresAt,networkId,networkCreator,networkNonce,networkCreatedAtMs') fail(`${key} key order`);
  }
  if (v.profile.object.networkCreator !== v.keys.admin.identityDigest) fail('networkCreator must be the administrator identity digest');
  if (v.profileWithoutNetworkId.object.networkId !== undefined) fail('profileWithoutNetworkId must carry no network fields');
  if (!v.profileWithoutNetworkId.signedBytesUtf8.endsWith('"networkId":null,"networkCreator":null,"networkNonce":null,"networkCreatedAtMs":null}')) fail('absent network fields must be signed as null');

  const h = v.handover;
  const hb = handoverSignedBytes(h.object);
  if (hb.toString('utf8') !== h.signedBytesUtf8 || hb.toString('hex') !== h.signedBytesHex) fail('handover signed bytes mismatch');
  if (h.context !== HANDOVER_CONTEXT) fail('handover context');
  if (verifyHandover(h.object, v.profile.object) !== 'accepted') fail('handover failed verification');
  if (h.object.from !== v.profile.object.admin) fail('handover from must be the administrator');

  if (!Array.isArray(v.rejected) || v.rejected.length < 30) fail('fewer than 30 rejected cases');
  const seen = new Set();
  for (const c of v.rejected) {
    if (seen.has(c.name)) fail(`duplicate case ${c.name}`);
    seen.add(c.name);
    const got = c.kind === 'handover'
      ? verifyHandover(c.object, v.profile.object, { fileSizeBytes: c.fileSizeBytes })
      : verifyProfile(c.object, { fileSizeBytes: c.fileSizeBytes });
    if (got !== c.expectedError) fail(`rejected ${c.name}: expected ${c.expectedError}, got ${got}`);
  }
  for (const needed of ['profileWithoutSignature', 'profileTamperedSignature', 'profileSignedWithV4Context', 'profileSignedWithV3Context', 'handoverSignedWithV1Context', 'handoverSignedWithV2Context', 'handoverLifetimeOf31Days', 'handoverToKeyThatIsNoMember']) {
    if (!seen.has(needed)) fail(`missing case ${needed}`);
  }
  return { ok: true, version: v.specVersion, rejected: v.rejected.length, keys: Object.keys(v.keys).length };
}
export const runPrivateNetworkHybridValidation = runPrivateNetworkValidation;

// 13.2, 13.4-13.6
export function runPrivateNetworkAcceptValidation(v = vectorFile('pal3-v0.6-private-network-accept-vectors.json')) {
  const fail = (m) => { throw new Error(`private network vectors (13.2, 13.4-13.6): ${m}`); };
  requireSpec(v, fail);
  const KEY_RE = /^[0-9a-f]{5184}$/i;
  const L = v.limits;
  for (const [name, k] of Object.entries(v.keys)) checkPerson(name, k, fail);
  const verifySig = (p) => dsaOk(p.signature, profileSignedBytes(p), p.admin, PROFILE_CONTEXT);
  // 13.4 items 1 and 4 and 13.1: the profile itself.
  const verifyProfileState = (p, now) => {
    if (p.networkId && p.networkNonce && p.networkCreatedAtMs != null && p.networkCreator) {
      if (networkIdOf(p.networkCreator, p.networkNonce, p.networkCreatedAtMs) !== String(p.networkId).toLowerCase()) return 'E_PRIVATE_NETWORK_BAD_NETWORK_ID';
    }
    if (!p.admin || !KEY_RE.test(p.admin) || !p.signature || !p.issuedAt) return 'E_PRIVATE_NETWORK_UNSIGNED';
    if (!isoOk(String(p.expiresAt))) return 'E_PRIVATE_NETWORK_BAD_DATE';
    if (!(isLowerHex(p.signature, 9254) && verifySig(p))) return 'E_PRIVATE_NETWORK_BAD_SIGNATURE';
    if (!isoOk(p.issuedAt) || Date.parse(p.issuedAt) > now + L.issuedAheadMs) return 'E_PRIVATE_NETWORK_BAD_DATE';
    const issued = Date.parse(p.issuedAt); const expires = Date.parse(p.expiresAt);
    if (expires <= issued || expires - issued > L.maxValidityMs) return 'E_PRIVATE_NETWORK_BAD_DATE';
    if (!(p.version >= 1)) return 'E_PRIVATE_NETWORK_UNSIGNED';
    return null;
  };
  // 13.4 and 13.6.
  const decide = (c) => {
    const st = c.state;
    if (c.options.fileBytes > L.fileBytes) return 'E_PRIVATE_NETWORK_TOO_LARGE';
    const bad = verifyProfileState(c.incoming, st.nowMs);
    if (bad) return bad;
    if (Date.parse(c.incoming.expiresAt) <= st.nowMs) return 'E_PRIVATE_NETWORK_EXPIRED';
    const admin = c.incoming.admin;
    const handedOver = Boolean(st.handover && st.currentAdmin === st.handover.from && admin === st.handover.to && Date.parse(st.handover.expiresAt) > st.nowMs);
    if (!handedOver && st.currentAdmin && st.currentAdmin !== admin && !c.options.replace) return 'E_PRIVATE_NETWORK_OTHER_ADMIN';
    if (!handedOver && (!st.currentAdmin || st.currentAdmin !== admin)) {
      const want = String(c.options.expectAdmin || '').toLowerCase();
      if (!want) return 'E_PRIVATE_NETWORK_CONFIRM_ADMIN';
      if (want !== admin) return 'E_PRIVATE_NETWORK_ADMIN_MISMATCH';
    }
    if (st.retired.includes(admin)) return 'E_PRIVATE_NETWORK_RETIRED_ADMIN';
    const floor = Number(st.floor[admin]) || 0;
    if (c.incoming.version === floor && st.currentAdmin === admin && st.storedSignature !== c.incoming.signature) return 'E_PRIVATE_NETWORK_CONFLICT';
    if (c.incoming.version <= floor) return 'E_PRIVATE_NETWORK_OLDER';
    return 'accepted';
  };
  if (v.accept.length < 25) fail('fewer than 25 acceptance cases');
  for (const c of v.accept) {
    const got = decide(c);
    const want = c.expected.error || c.expected.decision;
    if (got !== want) fail(`${c.name}: expected ${want}, got ${got}`);
  }
  for (const needed of ['olderVersionIsRefused', 'sameVersionDifferentSignatureIsAConflict', 'versionFloorSurvivesLeavingTheNetwork', 'expiredProfileIsRefused', 'issuedMoreThan24HoursAheadIsRefused', 'fileAboveOneMebibyteIsRefused', 'retiredAdministratorCannotSignAgain']) {
    if (!v.accept.some((c) => c.name === needed && c.expected.error)) fail(`${needed} must be refused`);
  }
  // 13.2: the network identifier of 14.5 over the administrator identity digest.
  if (v.networkId.creator !== v.keys.admin.identityDigest) fail('the network creator must be the administrator identity digest');
  if (networkIdOf(v.networkId.creator, v.networkId.nonceHex, v.networkId.createdAtMs) !== v.networkId.expectedHex) fail('networkId');
  const h = v.handoverExample;
  if (!dsaOk(h.signature, handoverSignedBytes(h), h.from, HANDOVER_CONTEXT)) fail('handover signature');
  if (Date.parse(h.expiresAt) - Date.parse(h.issuedAt) > 30 * DAY) fail('handover lifetime above 30 days');
  // 13.5: stored profile, members, hosts.
  const stateOf = (c) => {
    const p = c.profile;
    const isAdminDevice = Boolean(p.admin) && p.admin === c.localPublicKey.toLowerCase();
    if (p.signature) { if (verifyProfileState(p, c.nowMs)) return 'lockdown'; } else if (!isAdminDevice) return 'lockdown';
    if (p.expiresAt && Date.parse(p.expiresAt) <= c.nowMs && !isAdminDevice) return 'lockdown';
    return 'active';
  };
  for (const c of v.state) if (stateOf(c) !== c.expected.mode) fail(`state ${c.name}: expected ${c.expected.mode}, got ${stateOf(c)}`);
  const profile = v.activeProfile;
  if (verifyProfileState(profile, v.nowMs)) fail('the active profile must verify');
  for (const m of v.members) {
    const got = Boolean(profile.members.find((x) => x.publicKey === String(m.publicKey).toLowerCase() && !x.revoked));
    if (got !== m.allowed) fail(`member ${m.name}`);
  }
  const hostOf = (url) => { try { return new URL(/^[a-z]+:\/\//i.test(url) ? url : `https://${url}`); } catch { return null; } };
  const listed = new Set([...profile.discoveryServers, ...profile.relays].map((x) => hostOf(x)).filter(Boolean).map((u) => u.host.toLowerCase()));
  const names = new Set([...listed].map((x) => x.replace(/:\d+$/, '')));
  for (const c of v.hosts) {
    const u = hostOf(c.url);
    const got = Boolean(u && (listed.has(u.host.toLowerCase()) || names.has(u.hostname.toLowerCase().replace(/^\[|\]$/g, ''))));
    if (got !== c.allowed) fail(`host ${c.name}`);
  }
  // 13.5: no public DHT and no public bootstrap list while a profile is active (or in lockdown); an edited stored profile does not widen access.
  if (v.behaviors.length < 5) fail('fewer than 5 behavior cases');
  for (const b of v.behaviors) {
    let want;
    if (b.operation === 'startPublicDht') want = { decision: 'refused' };
    else if (b.operation === 'discoveryServers') want = { servers: b.profile === 'lockdown' ? [] : profile.discoveryServers };
    else if (b.operation === 'isMemberAllowed') want = { allowed: false };
    else fail(`behavior ${b.name}: unknown operation`);
    if (JSON.stringify(want) !== JSON.stringify(b.expected)) fail(`behavior ${b.name}: expected ${JSON.stringify(want)}, got ${JSON.stringify(b.expected)}`);
    if (b.edit && (b.edit.resigned !== false || b.afterMs > 60000 || profile.members.some((m) => m.publicKey === b.publicKey))) fail(`behavior ${b.name}: the edit must be unsigned, checked within 60 s, adding a key that is no member`);
  }
  return { ok: true, version: v.specVersion, accept: v.accept.length, state: v.state.length, members: v.members.length, hosts: v.hosts.length, behaviors: v.behaviors.length };
}

// 14.6: mailbox location key v2 and mailbox blob v3.
const MAILBOX_CONTEXT = 'palexplorer-mailbox-v3';
const MAILBOX_MAX = 24576;
const locationKeyOf = (digestHex, dayIndex) => hexOf(c2.sha384(`palexplorer-mailbox-v2\n${digestHex}\n${dayIndex}`));
export const mailboxSignedBytes = (o) => Buffer.from(`${MAILBOX_CONTEXT}\n${JSON.stringify({ v: o.v, from: o.from, timestamp: o.timestamp, payload: o.payload })}`, 'utf8');

export function verifyMailboxBlob(o, expectedSenderPinHex) {
  if (o.v !== 3) return 'E_MAILBOX_BAD_SIGNATURE';
  if (Buffer.byteLength(JSON.stringify(o), 'utf8') > MAILBOX_MAX) return 'E_MESSAGE_TOO_LARGE';
  if (Object.keys(o).sort().join(',') !== 'from,payload,signature,timestamp,v' || !isLowerHex(o.from, 5184) || !isLowerHex(o.signature, 9254) || !Number.isInteger(o.timestamp) || typeof o.payload !== 'object' || o.payload === null) return 'E_MAILBOX_BAD_SIGNATURE';
  if (!dsaOk(o.signature, mailboxSignedBytes(o), o.from, MAILBOX_CONTEXT)) return 'E_MAILBOX_BAD_SIGNATURE';
  if (hexOf(c2.identityDigest(unhex(o.from))) !== expectedSenderPinHex) return 'E_MAILBOX_IDENTITY_MISMATCH';
  return 'accepted';
}

export function runMailboxValidation(v = vectorFile('pal3-v0.6-transport-vectors.json')) {
  const fail = (m) => { throw new Error(`mailbox-v3 vector: ${m}`); };
  requireSpec(v, fail);
  const loc = v.mailboxLocationKey;
  if (!isLowerHex(loc.recipientIdentityDigest, 96)) fail('recipientIdentityDigest must be 96 lowercase hex');
  if (loc.dayIndex !== Math.floor(loc.unixSeconds / 86400)) fail('mailbox location dayIndex mismatch');
  if (loc.inputUtf8 !== `palexplorer-mailbox-v2\n${loc.recipientIdentityDigest}\n${loc.dayIndex}`) fail('mailbox location input mismatch');
  if (locationKeyOf(loc.recipientIdentityDigest, loc.dayIndex) !== loc.locationKeyHex) fail('mailbox location SHA-384 mismatch');
  if (loc.recipientIdentityDigest === 'ab'.repeat(48) && (loc.dayIndex !== 20772 || loc.locationKeyHex !== 'ab4ed60bddcd6dd5cab70bcfacc28dbafe52a2fe6e02d536ecc0f27f3c008b83e636988ca4914158f02dba84d1f21ced')) fail('specification test vector of 14.6');
  for (const d of loc.otherDays) {
    if (d.dayIndex !== Math.floor(d.unixSeconds / 86400) || locationKeyOf(loc.recipientIdentityDigest, d.dayIndex) !== d.locationKeyHex) fail(`otherDays ${d.unixSeconds}`);
  }
  const [before, startOfDay] = loc.otherDays;
  if (before.dayIndex !== loc.dayIndex - 1 || before.locationKeyHex === startOfDay.locationKeyHex) fail('the second before midnight must fall on the previous day with another key');
  if (startOfDay.dayIndex !== loc.dayIndex || startOfDay.locationKeyHex !== loc.locationKeyHex) fail('midnight must give the location key of the day');

  const b = v.mailboxBlobV3;
  checkPerson('sender', b.sender, fail);
  checkPerson('impostor', b.impostor, fail);
  const bytes = mailboxSignedBytes(b.object);
  if (bytes.toString('utf8') !== b.signedBytesUtf8 || bytes.toString('hex') !== b.signedBytesHex) fail('mailboxBlobV3 signed bytes mismatch');
  if (b.context !== MAILBOX_CONTEXT || !b.signedBytesUtf8.startsWith(`${MAILBOX_CONTEXT}\n`)) fail('mailboxBlobV3 context');
  if (b.maxBytes !== MAILBOX_MAX) fail('maxBytes');
  if (Buffer.byteLength(JSON.stringify(b.object), 'utf8') !== b.serializedBytes || b.serializedBytes > MAILBOX_MAX) fail('mailboxBlobV3 serialized size mismatch');
  if (b.object.from !== b.sender.publicKey) fail('blob from must be the sender key');
  if (verifyMailboxBlob(b.object, b.sender.identityDigest) !== 'accepted') fail('mailboxBlobV3 failed verification');
  const lim = v.mailboxBlobV3AtLimit;
  if (Buffer.byteLength(JSON.stringify(lim.object), 'utf8') !== MAILBOX_MAX || lim.serializedBytes !== MAILBOX_MAX) fail('at-limit blob must have exactly 24,576 bytes');
  if (verifyMailboxBlob(lim.object, lim.expectedSenderPinHex) !== 'accepted') fail('the blob of exactly 24 KiB must be accepted');

  if (!Array.isArray(v.mailboxBlobV3Rejected) || v.mailboxBlobV3Rejected.length < 9) fail('fewer than 9 mailboxBlobV3Rejected cases');
  for (const c of v.mailboxBlobV3Rejected) {
    const got = verifyMailboxBlob(c.object, c.expectedSenderPinHex);
    if (got !== c.expectedError) fail(`mailboxBlobV3Rejected ${c.name}: expected ${c.expectedError}, got ${got}`);
  }
  return { ok: true, version: v.specVersion, rejected: v.mailboxBlobV3Rejected.length };
}
export const runMailboxV2Validation = runMailboxValidation;

// Value codec of A.3 (types 0x00-0x04, 0x06-0x09), written from the specification for the checks below.
function cborEncode(value) {
  const parts = [];
  const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
  const walk = (x) => {
    if (x === null) parts.push(Buffer.from([0x00]));
    else if (x === false || x === true) parts.push(Buffer.from([x ? 0x02 : 0x01]));
    else if (typeof x === 'bigint') { const b = Buffer.alloc(9); b[0] = 0x04; b.writeBigUInt64BE(x, 1); parts.push(b); }
    else if (typeof x === 'number' && Number.isSafeInteger(x)) { const b = Buffer.alloc(9); b[0] = 0x03; b.writeBigInt64BE(BigInt(x), 1); parts.push(b); }
    else if (Buffer.isBuffer(x)) parts.push(Buffer.from([0x06]), u32(x.length), x);
    else if (typeof x === 'string') { const b = Buffer.from(x, 'utf8'); parts.push(Buffer.from([0x07]), u32(b.length), b); }
    else if (Array.isArray(x)) { parts.push(Buffer.from([0x08]), u32(x.length)); x.forEach(walk); }
    else if (x && typeof x === 'object') {
      const keys = Object.keys(x).sort();
      parts.push(Buffer.from([0x09]), u32(keys.length));
      for (const k of keys) { const kb = Buffer.from(k, 'utf8'); const l = Buffer.alloc(2); l.writeUInt16BE(kb.length); parts.push(l, kb); walk(x[k]); }
    } else throw new Error('E_PAL3_MALFORMED_BODY: unsupported value');
  };
  walk(value);
  return Buffer.concat(parts);
}
function cborDecode(buf) {
  let off = 0;
  const need = (n) => { if (off + n > buf.length) throw new Error('E_PAL3_MALFORMED_BODY: truncated value'); };
  const walk = (depth) => {
    if (depth > 16) throw new Error('E_PAL3_MALFORMED_BODY: nesting too deep');
    need(1);
    const t = buf[off++];
    switch (t) {
      case 0x00: return null;
      case 0x01: return false;
      case 0x02: return true;
      case 0x03: { need(8); const x = Number(buf.readBigInt64BE(off)); off += 8; return x; }
      case 0x04: { need(8); const x = buf.readBigUInt64BE(off); off += 8; return x; }
      case 0x06: { need(4); const n = buf.readUInt32BE(off); off += 4; need(n); const x = Buffer.from(buf.subarray(off, off + n)); off += n; return x; }
      case 0x07: { need(4); const n = buf.readUInt32BE(off); off += 4; need(n); const x = buf.subarray(off, off + n).toString('utf8'); off += n; return x; }
      case 0x08: { need(4); const n = buf.readUInt32BE(off); off += 4; const a = []; for (let i = 0; i < n; i++) a.push(walk(depth + 1)); return a; }
      case 0x09: {
        need(4); const n = buf.readUInt32BE(off); off += 4;
        const m = {}; let prev = null;
        for (let i = 0; i < n; i++) {
          need(2); const kl = buf.readUInt16BE(off); off += 2; need(kl);
          const k = buf.subarray(off, off + kl).toString('utf8'); off += kl;
          if (prev !== null && !(prev < k)) throw new Error('E_PAL3_MALFORMED_BODY: map keys are not strictly ascending');
          prev = k; m[k] = walk(depth + 1);
        }
        return m;
      }
      default: throw new Error(`E_PAL3_MALFORMED_BODY: unsupported type 0x${t.toString(16)}`);
    }
  };
  const x = walk(0);
  if (off !== buf.length) throw new Error('E_PAL3_MALFORMED_BODY: trailing bytes');
  return x;
}

// 14.10: sealed relay reservations (relay-seal.v1) and multi-hop carried sessions (relay-multihop.v1).
export function runSealedRelayValidation(v = vectorFile('pal3-v0.6-sealed-relay-vectors.json')) {
  const fail = (m) => { throw new Error(`sealed-relay vector: ${m}`); };
  requireSpec(v, fail);
  const L = v.limits;
  for (const [name, k] of Object.entries(v.identities)) {
    const id = c2.identityFromSeed(unhex(k.seedHex));
    if (hexOf(id.dsaPk) !== k.dsaPkHex || hexOf(id.identityDigest) !== k.identityDigestHex) fail(`identity ${name} does not derive from its seed`);
  }
  const SEALED = 'pal3-relay-sealed-v2';
  const blindOf = (rClient, clientDigest, sessionId) => c2.hmac384(rClient, 'pal3-relay-blind-v1', Buffer.from([0]), clientDigest, sessionId);

  const verifyPalEnvelope = (c) => {
    const bodyBytes = unhex(c.bodyHex);
    const body = cborDecode(bodyBytes);
    if (!cborEncode(body).equals(bodyBytes)) return 'E_PAL3_MALFORMED_BODY';
    if (body.v !== 2 || !Buffer.isBuffer(body.sessionId) || body.sessionId.length !== L.sessionIdBytes) return 'E_PAL3_RELAY_INVALID';
    if (!Buffer.isBuffer(body.relayPk) || hexOf(c2.identityDigest(body.relayPk)) !== c.expectedRelayPinHex) return 'E_PAL3_RELAY_ISSUER_MISMATCH';
    const expectedBlind = blindOf(unhex(c.rClientHex), unhex(c.clientIdentityDigestHex), body.sessionId);
    if (!Buffer.isBuffer(body.blindClientId) || body.blindClientId.length !== expectedBlind.length || !crypto.timingSafeEqual(body.blindClientId, expectedBlind)) return 'E_PAL3_RELAY_BLIND_MISMATCH';
    if (c.clientIdentityDigestHex !== c.expectedClientPinHex) return 'E_PAL3_RELAY_BLIND_MISMATCH';
    if (body.issuedAtMs > BigInt(c.nowMs + L.clockSkewMs)) return 'E_PAL3_RELAY_INVALID';
    if (body.expiresAtMs <= BigInt(c.nowMs)) return 'E_PAL3_RELAY_EXPIRED';
    const msg = c2.signedObjectMessage(SEALED, bodyBytes);
    if (hexOf(msg) !== c.signedMessageHex) return 'E_PAL3_RELAY_AUTH_FAILED';
    return c2.dsaVerify(unhex(c.sigMldsa87Hex), msg, body.relayPk, SEALED) ? 'accepted' : 'E_PAL3_RELAY_AUTH_FAILED';
  };

  const verifyRelayToken = (c) => {
    const tok = unhex(c.relayTokenHex);
    if (tok.length !== L.relayTokenBytes) return 'E_PAL3_RELAY_INVALID';
    const sessionId = unhex(c.presentedSessionIdHex || c.sessionIdHex);
    const blindClientId = unhex(c.presentedBlindClientIdHex || c.blindClientIdHex);
    const aad = Buffer.concat([Buffer.from('pal3-relay-token-v1', 'ascii'), Buffer.from([0]), sessionId, blindClientId]);
    const plain = c2.aesGcmOpen(unhex(c.relayKeyHex), tok.subarray(0, 12), tok.subarray(12), aad);
    if (!plain) return 'E_PAL3_RELAY_INVALID';
    if (plain.readBigUInt64BE(8) <= BigInt(c.nowMs)) return 'E_PAL3_RELAY_EXPIRED';
    if (c.tokenPlainHex && hexOf(plain) !== c.tokenPlainHex) return 'E_PAL3_RELAY_INVALID';
    if (plain.readBigUInt64BE(0) !== BigInt(c.issuedAtMs) || plain.readBigUInt64BE(16) !== BigInt(c.byteQuota) || plain.readBigUInt64BE(24) !== BigInt(c.bandwidthBps)) return 'E_PAL3_RELAY_INVALID';
    return 'accepted';
  };

  if (!Array.isArray(v.relaySeal) || v.relaySeal.length < 3) fail('fewer than 3 relaySeal cases');
  for (const c of v.relaySeal) {
    if (verifyPalEnvelope(c) !== 'accepted') fail(`relaySeal ${c.name}: pal verification failed`);
    if (verifyRelayToken(c) !== 'accepted') fail(`relaySeal ${c.name}: relay token verification failed`);
    const aad = Buffer.concat([Buffer.from('pal3-relay-token-v1', 'ascii'), Buffer.from([0]), unhex(c.sessionIdHex), unhex(c.blindClientIdHex)]);
    if (hexOf(aad) !== c.tokenAadHex) fail(`relaySeal ${c.name}: token aad`);
    const resealed = c2.aesGcmSeal(unhex(c.relayKeyHex), unhex(c.tokenNonceHex), unhex(c.tokenPlainHex), aad);
    if (hexOf(Buffer.concat([unhex(c.tokenNonceHex), resealed])) !== c.relayTokenHex) fail(`relaySeal ${c.name}: relay token bytes`);
    const plain = unhex(c.tokenPlainHex);
    if (plain.length !== 32 || plain.readBigUInt64BE(0) !== BigInt(c.issuedAtMs) || plain.readBigUInt64BE(8) !== BigInt(c.expiresAtMs)) fail(`relaySeal ${c.name}: token plaintext`);
  }
  if (!Array.isArray(v.relaySealRejected) || v.relaySealRejected.length < 10) fail('fewer than 10 relaySealRejected cases');
  for (const c of v.relaySealRejected) {
    const got = c.checkSide === 'relay' ? verifyRelayToken(c) : verifyPalEnvelope(c);
    if (got !== c.expectedError) fail(`relaySealRejected ${c.name}: expected ${c.expectedError}, got ${got}`);
  }

  const parseMultihopFrame = (buf, optedIn = true) => {
    if (!optedIn) return { error: 'E_PAL3_RELAY_NOT_ENABLED' };
    if (buf.length < 27 || buf.length > L.multihopMaxFrameBytes) return { error: 'E_PAL3_RELAY_INVALID' };
    if (buf.readUInt8(0) !== L.multihopFrameType) return { error: 'E_PAL3_RELAY_INVALID' };
    const payloadLen = buf.readUInt16BE(25);
    if (payloadLen < L.multihopMinPayloadBytes || payloadLen > L.multihopMaxPayloadBytes || buf.length !== 27 + payloadLen) return { error: 'E_PAL3_RELAY_INVALID' };
    return { ok: true, sessionId: buf.subarray(1, 17), seq: buf.readBigUInt64BE(17), payload: buf.subarray(27) };
  };
  const createReplayFilter = (windowSize = L.replayWindowSize) => {
    let highest = -1n;
    const seen = new Set();
    return (seqNum) => {
      const seq = BigInt(seqNum);
      if (highest >= 0n && seq + BigInt(windowSize) <= highest) return 'E_PAL3_RELAY_REPLAY';
      if (seen.has(seq)) return 'E_PAL3_RELAY_REPLAY';
      seen.add(seq);
      if (seq > highest) highest = seq;
      return 'accepted';
    };
  };
  for (const bf of v.relayMultihop.bridgeFrames) {
    const inP = parseMultihopFrame(unhex(bf.inboundFrameHex), bf.optedIn);
    const outP = parseMultihopFrame(unhex(bf.outboundFrameHex), bf.optedIn);
    if (!inP.ok || !outP.ok) fail(`bridgeFrame ${bf.name}: failed frame parse`);
    if (hexOf(inP.sessionId) !== v.relayMultihop.sessionId1Hex || hexOf(outP.sessionId) !== v.relayMultihop.sessionId2Hex) fail(`bridgeFrame ${bf.name}: session rewrite mismatch`);
    if (inP.seq !== BigInt(bf.inboundSeq) || outP.seq !== BigInt(bf.outboundSeq)) fail(`bridgeFrame ${bf.name}: seq mismatch`);
    if (hexOf(inP.payload) !== bf.opaqueRecordHex || hexOf(outP.payload) !== bf.opaqueRecordHex) fail(`bridgeFrame ${bf.name}: opaque_record was altered`);
  }
  const checkSeq = createReplayFilter(v.relayMultihop.replayWindowSequence.windowSize);
  for (const st of v.relayMultihop.replayWindowSequence.steps) {
    const got = checkSeq(st.seq);
    if (got !== st.expected) fail(`replayWindowSequence seq ${st.seq}: expected ${st.expected}, got ${got}`);
  }
  if (!Array.isArray(v.relayMultihopRejected) || v.relayMultihopRejected.length < 6) fail('fewer than 6 relayMultihopRejected cases');
  for (const c of v.relayMultihopRejected) {
    let got;
    if (c.kind === 'replay') {
      const f = createReplayFilter();
      for (const s of c.priorAcceptedSeqs) if (f(s) !== 'accepted') fail(`relayMultihopRejected ${c.name}: prior seq ${s} failed`);
      got = f(c.seq);
    } else {
      const res = parseMultihopFrame(unhex(c.frameHex), c.optedIn);
      got = res.ok ? 'accepted' : res.error;
    }
    if (got !== c.expectedError) fail(`relayMultihopRejected ${c.name}: expected ${c.expectedError}, got ${got}`);
  }
  return { ok: true, version: v.specVersion, relaySeal: v.relaySeal.length, relaySealRejected: v.relaySealRejected.length, multihopBridges: v.relayMultihop.bridgeFrames.length, multihopRejected: v.relayMultihopRejected.length };
}

// 4.1: N1 global unicast, N3 observations, N4 pacing, N5 ports, buddy.intro start times, N6 relay reservation.
export function runNatTraversalValidation(v = vectorFile('pal3-v0.6-nat-traversal-vectors.json')) {
  const fail = (m) => { throw new Error(`nat traversal vectors (4.1): ${m}`); };
  requireSpec(v, fail);
  const L = v.limits;
  const L_DHT = v.dhtLimits;
  // IP classification.
  const parseIp = (raw) => {
    let s = String(raw).trim().toLowerCase();
    if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);
    if (s.startsWith('::ffff:') && s.includes('.')) s = s.slice(7);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) {
      const o = s.split('.').map(Number);
      return o.every((x) => x <= 255) ? { family: 4, o } : null;
    }
    if (!s.includes(':') || /[^0-9a-f:]/.test(s) || s.split('::').length > 2) return null;
    let groups;
    if (s.includes('::')) {
      const [a, b] = s.split('::');
      const head = a ? a.split(':') : [];
      const tail = b ? b.split(':') : [];
      if (head.length + tail.length > 7) return null;
      groups = [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail];
    } else groups = s.split(':');
    if (groups.length !== 8 || groups.some((g) => g.length < 1 || g.length > 4)) return null;
    return { family: 6, g: groups.map((x) => parseInt(x, 16)) };
  };
  const globalUnicast = (raw) => {
    const p = parseIp(raw);
    if (!p) return false;
    if (p.family === 4) {
      const [a, b] = p.o;
      return !(a === 0 || a === 10 || a === 127 || a >= 224 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127));
    }
    const g = p.g;
    if (g.every((x) => x === 0) || (g.slice(0, 7).every((x) => x === 0) && g[7] === 1)) return false;
    if (g[0] === 0x2001 && g[1] === 0x0db8) return false;
    if (g[0] === 0x3fff && (g[1] & 0xf000) === 0) return false;
    if ((g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xfe00) === 0xfc00 || (g[0] & 0xff00) === 0xff00) return false;
    return (g[0] & 0xe000) === 0x2000;
  };
  if (v.addresses.length < 25) fail('fewer than 25 addresses');
  for (const a of v.addresses) if (globalUnicast(a.ip) !== a.globalUnicast) fail(`address ${a.name} (${a.ip}): expected ${a.globalUnicast}`);
  for (const n of ['ipv6Documentation2001Db8', 'ipv6Documentation3fff', 'ipv4CgnatLow', 'ipv4Private192']) if (v.addresses.find((a) => a.name === n)?.globalUnicast !== false) fail(`${n} must not be global unicast`);

  // N3.
  const prefixOf = (raw) => {
    const p = parseIp(raw);
    return p.family === 4 ? p.o.slice(0, 3).join('.') : p.g.slice(0, 3).join(':');
  };
  const runTracker = (sc) => {
    const obs = new Map();
    return sc.steps.map((s) => {
      for (const [k, e] of obs) if (s.atMs - e.ts >= L.observerTtlMs) obs.delete(k);
      if (!globalUnicast(s.observedIp)) return { accepted: false, reason: 'non-global-ip' };
      if (!Number.isInteger(s.observedPort) || s.observedPort < 1 || s.observedPort > 65535) return { accepted: false, reason: 'invalid-port' };
      const id = String(s.observer);
      const prefix = prefixOf(s.observerIp);
      for (const [k, e] of obs) if (e.prefix === prefix && k !== id) obs.delete(k);
      obs.delete(id);
      if (obs.size >= (sc.options.maxObservers ?? L.maxObservers)) obs.delete(obs.keys().next().value);
      obs.set(id, { prefix, ip: s.observedIp, port: s.observedPort, ts: s.atMs });
      const entries = [...obs.values()].sort((x, y) => x.ts - y.ts);
      let quorum = false; let ip = null; let port = null;
      if (entries.length === 1) { ip = entries[0].ip; port = entries[0].port; } else {
        const counts = new Map();
        for (const e of entries) counts.set(e.ip, (counts.get(e.ip) || 0) + 1);
        let best = null; let n = 0;
        for (const [k, c] of counts) if (c > n) { best = k; n = c; }
        if (n >= 2) { quorum = true; ip = best; port = entries.filter((e) => e.ip === best).map((e) => e.port).at(-1); }
      }
      return { accepted: true, quorumMet: quorum, verifiedIp: ip, verifiedPort: port, observers: obs.size };
    });
  };
  if (v.observations.length < 10) fail('fewer than 10 observation scenarios');
  for (const sc of v.observations) {
    const got = runTracker(sc);
    sc.steps.forEach((s, i) => { if (JSON.stringify(got[i]) !== JSON.stringify(s.expected)) fail(`observations ${sc.name}, step ${i}: expected ${JSON.stringify(s.expected)}, got ${JSON.stringify(got[i])}`); });
  }
  if (v.observations.find((s) => s.name === 'singleObservationIsNeverConfirmed')?.steps[0].expected.quorumMet !== false) fail('a single observation never meets the quorum');

  // buddy.intro.
  const clamp = (r) => Math.min(Math.max(r, 0), L.rttClampMs);
  for (const p of v.punchPlans) {
    const ri = clamp(p.initiatorRttMs); const rt = clamp(p.targetRttMs);
    const lead = Math.max(ri, rt) / 2 + L.punchMarginMs;
    if (Math.round(lead - ri / 2) !== p.initiatorStartInMs || Math.round(lead - rt / 2) !== p.targetStartInMs) fail(`punch plan ${p.initiatorRttMs}/${p.targetRttMs}`);
  }
  if (v.punchWithoutRtt.hasStartInMs !== false) fail('without a measured round trip the plan carries only punchAtMs');

  // N6 (Draft 0.7.0): PAL-CBOR { body, sigMldsa87 }, ML-DSA-87, context pal3-relay-v2, identity digests over ML-DSA-87 keys.
  const R = v.relay;
  if (R.domain !== 'pal3-relay-v2' || R.dsaContext !== 'pal3-relay-v2') fail('relay context must be pal3-relay-v2');
  const ids = { relay: R.identities.relayPk, client: R.identities.clientPk, thief: R.identities.thiefPk };
  for (const k of Object.keys(ids)) {
    const id = c2.identityFromSeed(unhex(R.identities[`${k}SeedHex`]));
    if (hexOf(id.dsaPk) !== ids[k] || hexOf(id.identityDigest) !== R.identities[`${k}Pin`]) fail(`${k} identity does not derive from its seed`);
  }
  const verifyToken = (c) => {
    const session = c.sessionIdHex ? unhex(c.sessionIdHex) : null;
    if (!session || session.length !== 16) return 'E_PAL3_RELAY_INVALID';
    const env = cborDecode(unhex(c.tokenHex));
    const body = cborDecode(env.body);
    if (body.v !== 2 || !Buffer.isBuffer(body.relayPk) || body.relayPk.length !== 2592 || !Buffer.isBuffer(body.clientDigest) || body.clientDigest.length !== 48 || !Buffer.isBuffer(env.sigMldsa87)) return 'E_PAL3_RELAY_INVALID';
    if (hexOf(c2.identityDigest(body.relayPk)) !== R.identities[`${c.expectedRelayIdentity}Pin`]) return 'E_PAL3_RELAY_ISSUER_MISMATCH';
    if (hexOf(body.clientDigest) !== R.identities[`${c.presenter}Pin`]) return 'E_PAL3_RELAY_CLIENT_MISMATCH';
    if (!body.sessionId.equals(session)) return 'E_PAL3_RELAY_SESSION_MISMATCH';
    if (BigInt(c.nowMs) >= body.expiresAtMs) return 'E_PAL3_RELAY_EXPIRED';
    if (body.issuedAtMs > BigInt(c.nowMs + L.clockSkewMs)) return 'E_PAL3_RELAY_INVALID';
    return c2.verifySignedObject({ body: env.body, sig: env.sigMldsa87, publicKey: body.relayPk, prefix: R.domain, context: R.dsaContext }) ? 'accepted' : 'E_PAL3_RELAY_AUTH_FAILED';
  };
  if (R.reservations.length < 12) fail('fewer than 12 reservation cases');
  for (const c of R.reservations) {
    const got = verifyToken(c);
    const want = c.expected.error || 'accepted';
    if (got !== want) fail(`reservation ${c.name}: expected ${want}, got ${got}`);
  }
  for (const n of ['wrongPresentingClient', 'wrongRelayPin', 'wrongSession', 'sessionNotGiven', 'signatureChanged', 'signedWithContextOfDraft06']) if (!R.reservations.find((c) => c.name === n)?.expected.error) fail(`${n} must be refused`);
  const first = R.reservations.find((c) => c.name === 'valid');
  const reservation = cborDecode(cborDecode(unhex(first.tokenHex)).body);
  if (Number(reservation.maxBytes) !== L.reservationDefaults.maxBytes || reservation.maxBandwidthBps !== L.reservationDefaults.maxBandwidthBps || Number(reservation.expiresAtMs - reservation.issuedAtMs) !== L.reservationDefaults.durationMs) fail('reservation defaults of 15 min, 256 MiB and 2 MiB/s');
  let used = 0; let tokens = R.quota.maxBandwidthBps; let last = 0;
  for (const s of R.quota.steps) {
    let got;
    if (s.atMs >= L.reservationDefaults.durationMs) got = { error: 'E_PAL3_RELAY_EXPIRED' };
    else if (used + s.bytes > R.quota.maxBytes) got = { error: 'E_PAL3_RELAY_QUOTA' };
    else {
      tokens = Math.min(R.quota.maxBandwidthBps, tokens + ((s.atMs - last) / 1000) * R.quota.maxBandwidthBps);
      last = s.atMs;
      if (s.bytes > tokens) got = { forwarded: false }; else { tokens -= s.bytes; used += s.bytes; got = { forwarded: true }; }
    }
    if (JSON.stringify(got) !== JSON.stringify(s.expected)) fail(`quota at ${s.atMs} ms for ${s.bytes} bytes: expected ${JSON.stringify(s.expected)}, got ${JSON.stringify(got)}`);
  }
  // N4: probes are paced at 20 ms or slower, which is at most 50 probes per second.
  if (v.punchPacing.length < 6) fail('fewer than 6 pacing cases');
  for (const c of v.punchPacing) {
    const n = Number(c.requestedMs === 'NaN' ? Number.NaN : c.requestedMs);
    const want = Number.isFinite(n) ? Math.max(L_DHT.minPunchIntervalMs, n) : L_DHT.minPunchIntervalMs;
    if (c.effectiveMs !== want || c.probesPerSecondAtMost > 50 || c.probesPerSecondAtMost !== 1000 / c.effectiveMs) fail(`pacing of ${c.requestedMs}: expected ${want} ms`);
  }
  // N5: at most 64 ports, each one a usable unprivileged port, none twice.
  if (v.portPrediction.length < 6) fail('fewer than 6 port prediction cases');
  for (const c of v.portPrediction) {
    const cap = Math.max(1, Math.min(L_DHT.maxPorts, c.maxPorts ?? L_DHT.maxPorts));
    if (c.ports.length < 1 || c.ports.length > cap || new Set(c.ports).size !== c.ports.length || c.ports.some((p) => !Number.isInteger(p) || p < 1024 || p > 65535)) fail(`port prediction ${c.name}: ${c.ports.length} ports, bound ${cap}`);
  }
  // N3, PAL-DHT: the node leaves read-only mode when 3 distinct reporter prefixes report the same address.
  if (v.dhtExternalAddress.length < 12) fail('fewer than 12 DHT scenarios');
  const dhtPrefix = (raw) => { const p = parseIp(raw); return p.family === 4 ? p.o.slice(0, 2).join('.') : `v6:${p.g.slice(0, 3).join(':')}`; };
  const canonical = (raw) => JSON.stringify(parseIp(raw));
  for (const sc of v.dhtExternalAddress) {
    const table = new Map();
    let confirmed = null;
    for (const st of sc.steps) {
      if (!confirmed) {
        table.delete(dhtPrefix(st.reporterIp));
        if (table.size >= L_DHT.maxEntries) table.delete(table.keys().next().value);
        table.set(dhtPrefix(st.reporterIp), { address: canonical(st.reportedIp), raw: st.reportedIp, at: st.atMs });
        const votes = new Map();
        for (const [k, e] of table) {
          if (st.atMs - e.at >= L_DHT.ttlMs) continue;
          if (!votes.has(e.address)) votes.set(e.address, { raw: e.raw, prefixes: new Set() });
          votes.get(e.address).prefixes.add(k);
        }
        const exempt = !globalUnicast(st.reportedIp) && !globalUnicast(st.reporterIp);
        for (const [, vote] of votes) {
          if (vote.prefixes.size >= L_DHT.quorumPrefixes || exempt) { confirmed = vote.raw; break; }
        }
      }
      const want = { readOnly: !confirmed, externalIp: confirmed };
      const same = want.readOnly === st.readOnly && (want.externalIp === null ? st.externalIp === null : st.externalIp !== null && canonical(st.externalIp) === canonical(want.externalIp));
      if (!same) fail(`DHT scenario ${sc.name} at ${st.atMs} ms: expected ${JSON.stringify(want)}, got readOnly ${st.readOnly} externalIp ${st.externalIp}`);
    }
  }
  return { ok: true, version: v.specVersion, addresses: v.addresses.length, scenarios: v.observations.length, punch: v.punchPlans.length, reservations: R.reservations.length, dht: v.dhtExternalAddress.length, pacing: v.punchPacing.length, ports: v.portPrediction.length };
}


// 14.3: peer exchange without addresses, a model written from the specification text.
export function runPexValidation(v = vectorFile('pal3-v0.6-pex-vectors.json')) {
  const fail = (m) => { throw new Error(`pex vectors (14.3): ${m}`); };
  requireSpec(v, fail);
  const L = v.limits;
  if (L.peerIdHexLength !== 96 || L.rootHashHexLength !== 96) fail('identifiers are 96 hexadecimal characters');
  const PK = /^[0-9a-f]{96}$/;
  const ADDRESS_FIELDS = ['host', 'port', 'ip', 'address', 'addr', 'endpoint'];
  const run = (c) => {
    const table = new Map();
    const register = (pk, reporter) => {
      const verified = reporter === pk;
      const existing = table.get(pk);
      if (existing && !verified) return existing;
      if (!verified) {
        let mine = 0;
        for (const [k, e] of table) if (k !== pk && !e.verified && e.reporter === reporter) mine++;
        if (mine >= L.maxUnverifiedPerReporter) return null;
      }
      const entry = { peerId: pk, verified, reporter };
      table.delete(pk);
      table.set(pk, entry);
      return entry;
    };
    for (const b of c.before) register(b.peerId, b.reporterId);
    const learned = [];
    const peers = Array.isArray(c.response?.peers) ? c.response.peers.slice(0, L.maxEntries) : [];
    for (const p of peers) {
      const pk = String(p?.peerId || '').toLowerCase();
      if (!PK.test(pk)) continue;
      const e = register(pk, c.reporterId);
      if (e) learned.push({ peerId: e.peerId, verified: e.verified, reporter: e.reporter });
    }
    return { learned, stored: [...table.keys()].sort() };
  };
  if (v.receive.length < 8) fail('fewer than 8 receive cases');
  for (const c of v.receive) {
    const got = run(c);
    if (JSON.stringify(got.learned) !== JSON.stringify(c.expected.learned)) fail(`${c.name}: learned entries`);
    if (JSON.stringify(got.stored) !== JSON.stringify(c.expected.storedPeerIds)) fail(`${c.name}: stored peers`);
    for (const f of c.expected.storedFieldNames) if (ADDRESS_FIELDS.includes(f)) fail(`${c.name}: a stored entry carries ${f}`);
  }
  const hostEntry = v.receive.find((c) => c.name === 'addressFieldsAreIgnored');
  if (!hostEntry?.response.peers.some((p) => 'host' in p && 'port' in p)) fail('a case with host and port in the response is required');
  const r = v.respond;
  if (r.response.peers.length > L.maxEntries || r.expected.peerCount !== r.response.peers.length) fail('a response holds at most 32 entries');
  for (const p of r.response.peers) {
    if (Object.keys(p).join() !== 'peerId' || !PK.test(p.peerId)) fail('a response entry carries a peerId only');
  }
  if (!r.response.peers.every((p) => r.registeredIds.includes(p.peerId)) || new Set(r.response.peers.map((p) => p.peerId)).size !== r.response.peers.length) fail('a response entry names a registered peer once');
  if (JSON.stringify(r.expected.entryFieldNames) !== '["peerId"]' || r.expected.otherOperation !== 'not handled') fail('responder expectations');
  if (r.expected.invalidRootHashError !== 'E_PAL3_PEX_INVALID') fail('a root hash that is not 96 hexadecimal characters is refused');
  return { ok: true, version: v.specVersion, receive: v.receive.length, responded: r.response.peers.length };
}


// 5.2 / 6.1 / 6.2: plaintext bulk records. Keys are derived from the PRK, the sealed record is opened with AES-256-GCM.
export function runPlaintextRecordValidation(v = vectorFile('pal3-v0.6-plaintext-record-vectors.json')) {
  const fail = (m) => { throw new Error(`plaintext record vectors (6.2): ${m}`); };
  if (v.specVersion !== '0.7.0') fail('specVersion');
  if (v.flagPlaintext !== 0x80 || v.recordTypeData !== 0x13 || v.bulkChannelIds.join() !== '2,3') fail('flag, DATA type or bulk channel ids');
  const prk = unhex(v.prkHex);
  if (prk.length !== 48) fail('prk is 48 bytes');
  const info = (label, ch) => Buffer.concat([Buffer.from(label, 'ascii'), Buffer.from([v.epoch >> 8, v.epoch & 255, ch]), Buffer.from(v.direction, 'ascii')]);
  const parse = (wire) => ({
    type: wire.readUInt8(0), flags: wire.readUInt8(1), epoch: wire.readUInt16BE(2), streamId: wire.readUInt32BE(4), seq: wire.readBigUInt64BE(8), length: wire.readUInt32BE(16),
  });
  const decideOpen = ({ wireHex, channelId, allow }) => {
    const wire = unhex(wireHex);
    if (wire.length < 20) return 'E_PAL3_RECORD_TOO_SHORT';
    const h = parse(wire);
    const plain = (h.flags & v.flagPlaintext) !== 0;
    if (plain && (!allow || !v.bulkChannelIds.includes(channelId) || h.type !== v.recordTypeData)) return 'E_PAL3_PLAINTEXT_FORBIDDEN';
    if (wire.length !== 20 + h.length + (plain ? 0 : 16)) return 'E_PAL3_LENGTH_MISMATCH';
    if (h.seq !== 0n) return 'E_PAL3_SEQ_MISMATCH';
    return 'accepted';
  };
  for (const r of v.records) {
    const key = c2.hkdfExpand384(prk, info('pal3-k-v1', r.channelId), 32);
    const salt = c2.hkdfExpand384(prk, info('pal3-s-v1', r.channelId), 4);
    if (r.keyHex !== key.toString('hex') || r.saltHex !== salt.toString('hex')) fail(`${r.name}: key or salt does not follow the 5.2 key schedule`);
    const wire = unhex(r.wireHex);
    const h = parse(wire);
    const payload = unhex(r.payloadHex);
    if (wire.length !== r.wireLength) fail(`${r.name}: wireLength`);
    if (r.plaintext) {
      if ((h.flags & 0x80) === 0 || wire.length !== 20 + payload.length || h.length !== payload.length || !wire.subarray(20).equals(payload)) fail(`${r.name}: plaintext wire form`);
    } else {
      if (h.flags !== 0 || wire.length !== 20 + payload.length + 16 || h.length !== payload.length) fail(`${r.name}: sealed wire form`);
      const nonce = Buffer.concat([salt, wire.subarray(8, 16)]);
      const opened = c2.aesGcmOpen(key, nonce, wire.subarray(20), wire.subarray(0, 20));
      if (!opened || !opened.equals(payload)) fail(`${r.name}: sealed record does not open`);
      const bad = Buffer.from(wire);
      bad[bad.length - 1] ^= 1;
      if (c2.aesGcmOpen(key, nonce, bad.subarray(20), bad.subarray(0, 20))) fail(`${r.name}: a flipped tag must not open`);
      const badHeader = Buffer.from(wire);
      badHeader[5] ^= 1;
      if (c2.aesGcmOpen(key, nonce, badHeader.subarray(20), badHeader.subarray(0, 20))) fail(`${r.name}: a changed header must not open (AAD)`);
    }
    if (decideOpen({ wireHex: r.wireHex, channelId: r.channelId, allow: true }) !== 'accepted') fail(`${r.name}: a receiver that allows plaintext must accept it`);
  }
  if (!v.records.some((r) => r.plaintext) || !v.records.some((r) => !r.plaintext)) fail('plaintext and sealed records are required');
  for (const c of v.rejected) {
    const got = decideOpen({ wireHex: c.wireHex, channelId: c.channelId, allow: c.receiverAllowsPlaintext });
    if (got !== c.expectedError) fail(`${c.name}: expected ${c.expectedError}, got ${got}`);
  }
  for (const c of v.sendSideRejected) {
    const got = !c.enabled || !v.bulkChannelIds.includes(c.channelId) || c.recordType !== v.recordTypeData ? 'E_PAL3_PLAINTEXT_FORBIDDEN' : 'accepted';
    if (got !== c.expectedError) fail(`${c.name}: expected ${c.expectedError}, got ${got}`);
  }
  const KEY = 'c2-key-update';
  const BULK = 'c2-bulk-plaintext-record';
  for (const g of v.gate) {
    const negotiated = g.capabilities.includes(BULK) && g.capabilities.includes(KEY) && g.carrier === 'c2';
    let path = g.initialPathKind;
    let recvUntil = 0;
    const direct = (k) => v.directPathKinds.includes(k);
    for (const s of g.samples) {
      for (const c of g.pathChanges.filter((x) => x.atMs === s.atMs)) {
        if (direct(path) && !direct(c.setPath)) recvUntil = s.atMs + g.drainWindowMs;
        else if (direct(c.setPath)) recvUntil = 0;
        path = c.setPath;
      }
      const send = negotiated && direct(path);
      const receive = negotiated && (direct(path) || s.atMs < recvUntil);
      if (send !== s.senderMayUsePlaintext || receive !== s.receiverAcceptsPlaintext) fail(`${g.name} at ${s.atMs} ms: expected send ${s.senderMayUsePlaintext} receive ${s.receiverAcceptsPlaintext}, got ${send} ${receive}`);
    }
  }
  for (const c of v.streamRule) {
    const accepting = !c.pathChange || c.arrivalMs < c.pathChange.atMs + c.drainWindowMs;
    const verified = c.stream === 'blockRead' || c.stream === 'batchRead';
    let want;
    if (!accepting) want = { outcome: 'closed', error: 'E_PAL3_PLAINTEXT_FORBIDDEN' };
    else if (verified && c.streamState === 'open') want = { outcome: 'delivered' };
    else if (verified) want = { outcome: 'discarded' };
    else want = { outcome: 'closed', error: 'E_PAL3_PLAINTEXT_FORBIDDEN' };
    if (JSON.stringify(want) !== JSON.stringify(c.expected)) fail(`stream rule ${c.name}: expected ${JSON.stringify(want)}, got ${JSON.stringify(c.expected)}`);
  }
  if (v.streamRule.length < 12) fail('fewer than 12 stream rule scenarios');
  if (v.gate.length < 8) fail('fewer than 8 gate scenarios');
  return { ok: true, version: v.specVersion, records: v.records.length, negative: v.rejected.length + v.sendSideRejected.length, gate: v.gate.length, streamRule: v.streamRule.length };
}

// 8.1.1: chunk-group verification. The vector holds hashes and a content pattern; everything is recomputed here from node:crypto.
const patternBytes = (p, total) => Buffer.from(Array.from({ length: total }, (_, i) => (p.multiplier * i + p.offset) % 251));
const sha384Parts = (...parts) => c2.sha384(...parts);
const u64be = u64;
const u32be = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
function promotedRoot(leaves, domain) {
  let level = leaves;
  let depth = 1;
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(i + 1 < level.length ? sha384Parts(Buffer.from([domain, depth]), level[i], level[i + 1]) : level[i]);
    level = next;
    depth++;
  }
  return level[0];
}
function promotedProof(width, index) {
  const steps = [];
  let idx = index;
  let w = width;
  while (w > 1) {
    if (idx % 2 === 1 || idx + 1 < w) steps.push(idx % 2 === 1);
    idx = Math.floor(idx / 2);
    w = Math.ceil(w / 2);
  }
  return steps;
}
export function runChunkOutboardValidation(v = vectorFile('pal3-v0.6-chunk-outboard-vectors.json')) {
  const fail = (m) => { throw new Error(`chunk outboard vectors (8.1.1): ${m}`); };
  if (v.specVersion !== '0.7.0') fail('specVersion');
  const CHUNK = v.chunkBytes;
  const BLOCK = v.blockBytes;
  if (CHUNK !== 16384 || BLOCK !== 262144) fail('chunk and block sizes');
  const chunkLeaf = (globalIndex, chunk) => sha384Parts(Buffer.from([0x10]), u64be(globalIndex), u32be(chunk.length), chunk);
  const layout = (total) => Array.from({ length: Math.ceil(total / BLOCK) }, (_, b) => {
    const blockLen = Math.min(BLOCK, total - b * BLOCK);
    return { blockLen, chunks: Math.ceil(blockLen / CHUNK) };
  });
  const emptyRoot = sha384Parts(Buffer.from([0x12, 0x00]), u64be(0));
  if (v.emptyFile.chunkRootHex !== hexOf(emptyRoot) || v.emptyFile.expectedHex !== hexOf(emptyRoot) || v.emptyFile.blockCount !== 0) fail('the empty-file chunkRoot is not SHA-384(0x12 || 0x00 || u64be(0))');
  for (const c of v.contents) {
    const data = patternBytes(v.contentPattern, c.totalBytes);
    const blocks = layout(c.totalBytes);
    if (c.blockCount !== blocks.length || c.blocks.length !== blocks.length) fail(`${c.totalBytes}: block count`);
    const leaves = blocks.map((b, bi) => Array.from({ length: b.chunks }, (_, ci) => {
      const at = bi * BLOCK + ci * CHUNK;
      return chunkLeaf(bi * 16 + ci, data.subarray(at, Math.min(at + CHUNK, c.totalBytes)));
    }));
    const blockRoots = leaves.map((l) => promotedRoot(l, 0x11));
    const root = promotedRoot(blockRoots, 0x12);
    if (hexOf(root) !== c.chunkRootHex) fail(`${c.totalBytes}: chunkRoot`);
    c.blocks.forEach((ob, bi) => {
      const proofLen = promotedProof(blocks.length, bi).length;
      if (ob.chunkCount !== blocks[bi].chunks || ob.proofLength !== proofLen) fail(`${c.totalBytes} block ${bi}: counts`);
      const outboard = unhex(ob.outboardHex);
      if (outboard.length !== (ob.chunkCount + proofLen) * 48) fail(`${c.totalBytes} block ${bi}: outboard length`);
      if (!Buffer.concat(leaves[bi]).equals(outboard.subarray(0, ob.chunkCount * 48))) fail(`${c.totalBytes} block ${bi}: chunk-leaf hashes`);
    });
  }
  const verifyOutboard = (c, blockIndex, outboard) => {
    const blocks = layout(c.totalBytes);
    const proofLen = promotedProof(blocks.length, blockIndex).length;
    const count = blocks[blockIndex].chunks;
    if (outboard.length !== (count + proofLen) * 48) return { error: 'E_PAL3_CHUNK_OUTBOARD_INVALID' };
    const hashes = Array.from({ length: count }, (_, i) => outboard.subarray(i * 48, (i + 1) * 48));
    const siblings = Array.from({ length: proofLen }, (_, i) => outboard.subarray((count + i) * 48, (count + i + 1) * 48));
    let cur = promotedRoot(hashes, 0x11);
    let idx = blockIndex;
    let w = blocks.length;
    let depth = 1;
    let used = 0;
    while (w > 1) {
      const right = idx % 2 === 1;
      if (right || idx + 1 < w) {
        const sib = siblings[used++];
        cur = right ? sha384Parts(Buffer.from([0x12, depth]), sib, cur) : sha384Parts(Buffer.from([0x12, depth]), cur, sib);
      }
      idx = Math.floor(idx / 2);
      w = Math.ceil(w / 2);
      depth++;
    }
    if (hexOf(cur) !== c.chunkRootHex) return { error: 'E_PAL3_CHUNK_OUTBOARD_INVALID' };
    return { hashes };
  };
  if (v.rejected.length < 6) fail('fewer than 6 rejections');
  for (const r of v.rejected) {
    const c = v.contents.find((x) => x.totalBytes === r.totalBytes);
    let got = 'accepted';
    if (r.stage === 'outboard') {
      got = verifyOutboard(c, r.blockIndex, unhex(r.outboardHex)).error || 'accepted';
    } else {
      const checked = verifyOutboard(c, r.blockIndex, unhex(c.blocks[r.blockIndex].outboardHex));
      if (checked.error) fail(`${r.name}: the honest outboard must authenticate`);
      const chunk = unhex(r.chunkHex);
      const blockLen = layout(c.totalBytes)[r.blockIndex].blockLen;
      const expectedLen = Math.min(CHUNK, blockLen - r.chunkIndex * CHUNK);
      const ok = chunk.length === expectedLen && chunkLeaf(r.blockIndex * 16 + r.chunkIndex, chunk).equals(checked.hashes[r.chunkIndex]);
      got = ok ? 'accepted' : 'E_PAL3_CORRUPT_CHUNK';
    }
    if (got !== r.expectedError) fail(`${r.name}: expected ${r.expectedError}, got ${got}`);
  }
  for (const needed of ['E_PAL3_CHUNK_OUTBOARD_INVALID', 'E_PAL3_CORRUPT_CHUNK']) if (!v.rejected.some((r) => r.expectedError === needed)) fail(`no rejection for ${needed}`);
  return { ok: true, version: v.specVersion, contents: v.contents.length, negative: v.rejected.length };
}

// 8.3: private encrypted shares (encrypt-then-Merkle). Recomputed from node:crypto only.

// 12.3 (a linter is not a boundary) and 12.4 (local limits refuse only with E_BUSY, never with a reason): written from the specification text.
export function runLocalPolicyValidation(v = vectorFile('pal3-v0.6-local-policy-vectors.json')) {
  const fail = (m) => { throw new Error(`local policy vectors (12.3, 12.4): ${m}`); };
  if (v.specVersion !== '0.7.0') fail('specVersion');
  const BLOCKED = ['child_process', 'cluster', 'vm', 'v8', 'inspector', 'worker_threads', 'module', 'wasi'];
  const unsafe = (src) => {
    const blockedModule = BLOCKED.some((m) => new RegExp(`['"\`](?:node:)?${m}['"\`]`).test(src));
    return blockedModule
      || /\beval\b/.test(src) || /\bFunction\s*\(/.test(src) || /constructor\s*\.\s*constructor/.test(src)
      || /\b(?:import|require)\s*\(\s*[^'"\s]/.test(src) || /\brequire\b(?!\s*\()/.test(src) || /\bcreateRequire\b/.test(src)
      || /\bprocess\s*(?:\.\s*(?:binding|dlopen)|\[)/.test(src) || /\bglobalThis\s*\[/.test(src) || /\bWebAssembly\b/.test(src);
  };
  if (v.analyzer.length < 12) fail('fewer than 12 linter cases');
  for (const c of v.analyzer) {
    if (c.isSecurityBoundary !== false) fail(`${c.name}: the linter is not a security boundary`);
    if (unsafe(c.source) === c.safe) fail(`${c.name}: expected ${unsafe(c.source) ? 'unsafe' : 'safe'}, vector says safe = ${c.safe}`);
    if (c.safe !== (c.criticalTypes.length === 0)) fail(`${c.name}: critical types and safe disagree`);
  }
  for (const needed of ['directEval', 'functionConstructor', 'computedImport', 'aliasedRequire', 'moduleLoaderInternals', 'staticImportOfChildProcess']) {
    if (v.analyzer.find((c) => c.name === needed)?.safe !== false) fail(`${needed} must be refused`);
  }
  if (v.analyzerBundled.safe !== true || !v.analyzerBundled.manifest.permissions.some((p) => p.startsWith('exec:'))) fail('a bundled extension that names exec: may import child_process');
  const allowed = (granted, required) => granted.includes(required);
  for (const p of v.permissions) if (allowed(p.granted, p.required) !== p.allowed) fail(`permission ${p.name}`);

  const L = v.limits;
  const clampRetry = (ms) => (Number.isFinite(ms) ? Math.min(L.busyMaxMs, Math.max(L.busyMinMs, Math.ceil(ms))) : L.busyMaxMs);
  const bucket = (rate, at) => {
    const cap = Math.max(rate * 4, 4 * 256 * 1024);
    return { rate, cap, tokens: cap, at };
  };
  const take = (b, bytes, now) => {
    if (!b.rate) return 0;
    b.tokens = Math.min(b.cap, b.tokens + ((now - b.at) / 1000) * b.rate);
    b.at = now;
    if (b.tokens >= Math.min(bytes, b.cap)) { b.tokens -= bytes; return 0; }
    return ((Math.min(bytes, b.cap) - b.tokens) / b.rate) * 1000;
  };
  const day = (ms) => new Date(ms).toISOString().slice(0, 10);
  const month = (ms) => new Date(ms).toISOString().slice(0, 7);
  let steps = 0;
  if (v.scenarios.length < 10) fail('fewer than 10 scenarios');
  for (const sc of v.scenarios) {
    const s = { privacy: false, uploadBps: 0, perPeerBps: 0, uploadSlots: 4, doNotShare: [], meteredServe: false, meteredDailyBytes: 0, meteredMonthlyBytes: 0, batteryMinPct: 20, onlyWhileCharging: false, ...sc.settings };
    let now = sc.startMs;
    let device = { metered: false, batteryPct: null, charging: null, online: true };
    let usage = { day: day(now), month: month(now), dayBytes: 0, monthBytes: 0 };
    const global = bucket(s.uploadBps, now);
    const perPeer = new Map();
    let active = 0;
    const leases = [];
    const roll = () => {
      if (usage.month !== month(now)) usage = { day: day(now), month: month(now), dayBytes: 0, monthBytes: 0 };
      else if (usage.day !== day(now)) usage = { ...usage, day: day(now), dayBytes: 0 };
    };
    const pause = (shareId) => {
      if (s.privacy) return 'privacy';
      if (shareId && s.doNotShare.includes(shareId)) return 'share-off';
      if (!device.online) return 'offline';
      if (s.uploadSlots === 0) return 'off';
      if (s.onlyWhileCharging && device.charging === false) return 'not-charging';
      if (device.batteryPct !== null && device.charging !== true && s.batteryMinPct > 0 && device.batteryPct < s.batteryMinPct) return 'low-battery';
      if (device.metered) {
        if (!s.meteredServe) return 'metered-off';
        roll();
        if (s.meteredDailyBytes && usage.dayBytes >= s.meteredDailyBytes) return 'daily-cap';
        if (s.meteredMonthlyBytes && usage.monthBytes >= s.meteredMonthlyBytes) return 'monthly-cap';
      }
      return null;
    };
    const record = (bytes) => { if (bytes > 0 && device.metered) { roll(); usage.dayBytes += bytes; usage.monthBytes += bytes; } };
    const busy = (ms) => ({ ok: false, error: 'E_BUSY', text: `E_BUSY: retry after ${clampRetry(ms)} ms`, retryAfterMs: clampRetry(ms) });
    const release = (lease, sent) => { if (lease.done) return; lease.done = true; active = Math.max(0, active - 1); record(sent ?? lease.bytes); };
    for (const st of sc.steps) {
      steps++;
      now = sc.startMs + st.atMs;
      if (st.device) device = { metered: st.device.metered === true, batteryPct: st.device.batteryPct ?? null, charging: typeof st.device.charging === 'boolean' ? st.device.charging : null, online: st.device.online !== false };
      if (st.op === 'release') { release(leases[st.lease], st.sentBytes); continue; }
      const serving = pause(st.shareId) === null;
      let got;
      const reason = pause(st.shareId);
      if (reason) got = busy(L.busyMaxMs);
      else if (active >= s.uploadSlots) got = busy(1000);
      else {
        let peerBucket = null;
        let wait = 0;
        if (s.perPeerBps) {
          const key = st.peer.toLowerCase();
          if (!perPeer.has(key)) perPeer.set(key, bucket(s.perPeerBps, now));
          peerBucket = perPeer.get(key);
          wait = take(peerBucket, st.bytes, now);
          if (wait > 0) got = busy(wait);
        }
        if (!got) {
          wait = take(global, st.bytes, now);
          if (wait > 0) { if (peerBucket) peerBucket.tokens = Math.min(peerBucket.cap, peerBucket.tokens + st.bytes); got = busy(wait); }
        }
        if (!got) {
          active += 1;
          const lease = { bytes: st.bytes, done: false };
          leases.push(lease);
          if (st.release !== undefined) release(lease, st.release);
          got = { ok: true };
        }
      }
      const want = st.expected;
      if (want.serving !== serving || want.ok !== got.ok) fail(`${sc.name} at ${st.atMs} ms: expected ${want.ok ? 'served' : 'E_BUSY'}, got ${got.ok ? 'served' : 'E_BUSY'}`);
      if (!got.ok) {
        if (want.error !== 'E_BUSY' || want.text !== got.text || want.retryAfterMs !== got.retryAfterMs) fail(`${sc.name} at ${st.atMs} ms: the refusal is ${want.text}, expected ${got.text}`);
        if (!/^E_BUSY: retry after \d+ ms$/.test(want.text)) fail(`${sc.name}: a refusal carries no reason`);
      }
    }
  }
  return { ok: true, version: v.specVersion, sources: v.analyzer.length, scenarios: v.scenarios.length, steps };
}


// 14.1, 14.2, 14.4, 14.11: path policy, address handling, address-free records and product boundaries, a model written from the specification text.
export function runTransportPolicyValidation(v = vectorFile('pal3-v0.6-transport-policy-vectors.json')) {
  const fail = (m) => { throw new Error(`transport policy vectors (14.1, 14.2, 14.4, 14.11): ${m}`); };
  if (v.specVersion !== '0.7.0') fail('specVersion');
  const sameList = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  const relayMayCarry = (c, everyDirectFailed) => c.relayOperatorEnabled && c.peerOptedIn && (everyDirectFailed || c.userChoseRelay);
  const decidePath = (c) => {
    const udp = c.transport === 'udp';
    const browser = c.browserLinkedToOwnDevice === true && c.transport === 'websocket';
    if (!udp && !browser) return { decision: 'E_TRANSPORT_NOT_PERMITTED', triedMethods: [] };
    if (c.userChoseRelay) return { decision: relayMayCarry(c, false) ? 'relayed' : 'E_PAL3_UNREACHABLE', triedMethods: [] };
    const tried = [];
    for (const m of c.methods) {
      tried.push(m.name);
      if (m.ok) return { decision: 'direct', triedMethods: tried };
    }
    return { decision: relayMayCarry(c, true) ? 'relayed' : 'E_PAL3_UNREACHABLE', triedMethods: tried };
  };
  if (v.pathPolicy.length < 12) fail('fewer than 12 path cases');
  for (const c of v.pathPolicy) {
    const got = decidePath(c.input);
    if (got.decision !== c.expected.decision || !sameList(got.triedMethods, c.expected.triedMethods)) fail(`path ${c.name}: expected ${c.expected.decision}, model gives ${got.decision}`);
  }
  for (const n of ['carryingIsNeverTheDefault', 'tcpIsNotACoreTransport', 'browserLinkedToOwnDeviceMayUseABrowserTransport', 'directBeatsEnabledRelay']) if (!v.pathPolicy.some((c) => c.name === n)) fail(`path case ${n} is required`);
  for (const c of v.relayRole) {
    const got = c.action === 'introduce' ? true : relayMayCarry(c, c.afterEveryDirectMethodFailed);
    if (got !== c.allowed) fail(`relay ${c.name}`);
  }

  const SINKS = { transportShortLivedState: true, introducedPeerWithinIntroduction: true };
  for (const c of v.addressHandling) {
    if ((SINKS[c.sink] === true) !== c.allowed) fail(`address handling ${c.name}`);
  }
  for (const c of v.introduction) {
    const receives = {};
    for (const p of [...c.introduced, ...c.bystanders]) receives[p] = [];
    for (const p of c.introduced) receives[p] = c.introduced.filter((q) => q !== p);
    if (JSON.stringify(receives) !== JSON.stringify(c.expected.receivesAddressOf)) fail(`introduction ${c.name}: who receives an address`);
    if (!sameList(c.introduced, c.expected.introducerLearns) || c.expected.introducerSeesTraffic !== false) fail(`introduction ${c.name}: what the introducer learns`);
  }

  const bannedField = new Set(['address', 'longTermPublicKey', 'handle', 'name']);
  for (const c of v.records) {
    const signed = c.kind === 'dhtRecord:m' || c.kind === 'dhtRecord:i';
    const ok = signed ? c.carries.every((f) => f === 'longTermPublicKey') && c.publicContent === true : !c.carries.some((f) => bannedField.has(f));
    if (ok !== c.allowed) fail(`record ${c.name}`);
  }
  const publicUses = new Set(['publicShareIndex']);
  for (const c of v.signedRecordUse) if ((publicUses.has(c.use) && c.ownerMadeItPublic) !== c.allowed) fail(`signed record use ${c.name}`);
  for (const c of v.rendezvous) if ((c.method === 'pairMailbox') !== c.allowed) fail(`rendezvous ${c.name}`);
  for (const c of v.unlinkability) {
    const links = c.pairs.some((p) => p.learns !== 'address');
    if (links !== c.linksAddressToIdentity || links === c.allowed) fail(`unlinkability ${c.name}`);
  }

  const internal = /^@hn2\/protocol(\/|$)/;
  for (const c of v.importPaths) {
    const ok = !internal.test(c.module) || c.importer === 'transportAdapter';
    if (ok !== c.allowed) fail(`import ${c.name}`);
  }
  const forbidden = new Set(v.limits.forbiddenFieldNames);
  if (forbidden.size !== 11) fail('eleven transient endpoint field names are listed');
  for (const c of v.productSurfaces) {
    const endpoint = c.fields.some((f) => forbidden.has(f));
    const keyOk = !c.fields.includes('identityKey') || c.verifiesSignature === true;
    const ok = c.surface === 'transportCarrier' ? true : !endpoint && keyOk;
    if (ok !== c.allowed) fail(`surface ${c.name}`);
  }
  const ID = /^[0-9a-f]{96}$/;
  for (const c of v.peerIdentifiers) if (ID.test(c.value) !== c.valid) fail(`peer identifier ${c.name}`);
  for (const c of v.nativeCarriers) {
    const ok = c.carrier === 'C2' || (c.carrier === 'C1' && c.enableIceTcp === false);
    if (ok !== c.allowed) fail(`carrier ${c.name}`);
  }
  for (const c of v.localControl) {
    const ok = (c.channel === 'unixDomainSocket' || c.channel === 'windowsNamedPipe') && c.framed === true;
    if (ok !== c.allowed) fail(`local control ${c.name}`);
  }
  return { ok: true, version: v.specVersion, path: v.pathPolicy.length, address: v.addressHandling.length, records: v.records.length, boundary: v.importPaths.length + v.productSurfaces.length + v.nativeCarriers.length + v.localControl.length };
}

// Generates test-vectors/v3/pal3-v0.7-device-revocation-vectors.json (spec section 11.3, A.1 device_cert and revocation_statement) for Draft 0.7.0
// (ML-DSA-87 only, identity_mldsa87_pk). The objects are built from the A.1 tables; the expected decisions are written from the specification text.
// Run: node bin/generate-v0.6-device-revocation-vectors.mjs --pal-core <path to the hn2/pal-core checkout> [--out <file>]
// Keys come from fixed seeds and ML-DSA-87 is signed in the deterministic mode (bin/cnsa2-reference.mjs), so two runs are byte-identical.
import { init, flipAt, NOW, DAY } from './objects-support.mjs';

const g = await init('node bin/generate-v0.6-device-revocation-vectors.mjs --pal-core <path> [--out <file>]', import.meta.url, 'pal3-v0.7-device-revocation-vectors.json');
const { hex, person, device, signBody, encodeTlv, u8Buf, u64Buf, fill } = g;

const owner = person('revocation-owner');
const other = person('revocation-other');
const deviceA = device('revocation-a');
const deviceB = device('revocation-b');
const ids = { A: Buffer.alloc(16, 0xa1), B: Buffer.alloc(16, 0xb2), C: Buffer.alloc(16, 0xc3) };
const id = (who) => ({ pkHex: hex(who.pk) });

// device_cert (A.1): the signature covers the TLV body of every tag except 0x000A, domain and context pal3-devcert-v1.
function cert({ flags = 0, deviceId, dev = null, issuedAtMs = NOW - 1000, expiresAtMs = issuedAtMs + 30 * DAY, extra = [], signer = owner, identity = owner, tamper = null, sigLength = null }) {
  const body = [[1, u8Buf(flags)], [3, identity.pk], [4, deviceId]];
  if (dev) body.push([6, dev.pk]);
  body.push([7, u64Buf(issuedAtMs)], [8, u64Buf(expiresAtMs)], ...extra);
  let sig = signBody(signer.seed, 'pal3-devcert-v1', encodeTlv(body));
  if (sigLength !== null) sig = sig.subarray(0, sigLength);
  const shown = tamper ? body.map(([t, v]) => (t === tamper.tag ? [t, tamper.value] : [t, v])) : body;
  return encodeTlv([...shown, [10, sig]]);
}
// revocation_statement (A.1): the signature covers the TLV body of tags 0x0002..0x0005, domain and context pal3-revocation-v1.
function statement({ identity = owner, version, revoked = [], issuedAtMs = NOW, signer = identity, packed = null, extra = [] }) {
  const body = [[2, identity.pk], [3, u64Buf(BigInt(version))], [4, u64Buf(BigInt(issuedAtMs))], [5, packed ?? Buffer.concat(revoked)]];
  const sig = signBody(signer.seed, 'pal3-revocation-v1', encodeTlv(body));
  return encodeTlv([...extra, ...body, [10, sig]]);
}

const certs = {
  delegatedA: cert({ deviceId: ids.A, dev: deviceA }),
  delegatedB: cert({ deviceId: ids.B, dev: deviceB }),
  selfCertified: cert({ flags: 1, deviceId: ids.C }),
  oneDay: cert({ deviceId: ids.B, dev: deviceB, expiresAtMs: NOW - 1000 + DAY }),
  withOptionalExtension: cert({ deviceId: ids.A, dev: deviceA, extra: [[0xc001, Buffer.from('ignored')]] }),
};
const positiveCerts = [
  ['delegatedDeviceCertificate', 'Delegated certificate (flags 0x00): the identity signs the device ML-DSA-87 key and a 16-byte device_id', 'delegatedA', deviceA, ids.A, 0],
  ['selfCertifiedCertificate', 'Self-certified certificate (flags 0x01): no device key tag, the identity key is the device key', 'selfCertified', owner, ids.C, 1],
  ['lifetimeExactlyThirtyDaysIsAccepted', 'expires_at_ms is exactly 30 days after issued_at_ms: the ceiling is inclusive', 'delegatedA', deviceA, ids.A, 0],
  ['lifetimeOneDayIsAccepted', 'A short lifetime (1 day) is accepted', 'oneDay', deviceB, ids.B, 0],
  ['optionalExtensionIsIgnored', 'A comprehension-optional extension tag (0xC001) is covered by the signature and ignored by a verifier that does not know it', 'withOptionalExtension', deviceA, ids.A, 0],
].map(([name, description, key, dev, deviceId, flags]) => ({
  name, description, certHex: hex(certs[key]), nowMs: NOW, flags, deviceIdHex: hex(deviceId), identity: id(owner), devicePkHex: hex(dev.pk), expectedError: null,
}));

const rejectedCerts = [];
function rejectCert(name, description, bytes, expectedError, nowMs = NOW) {
  rejectedCerts.push({ name, description, certHex: hex(bytes), nowMs, identity: id(owner), expectedError });
}
rejectCert('expiredCertificate', 'now is at expires_at_ms: a certificate is valid only before it', certs.delegatedA, 'E_PAL3_CERT_EXPIRED', NOW - 1000 + 30 * DAY);
rejectCert('lifetimeThirtyDaysAndOneMillisecond', 'expires_at_ms is 30 days and 1 ms after issued_at_ms: over the ceiling of 11.3 item 2', cert({ deviceId: ids.A, dev: deviceA, expiresAtMs: NOW - 1000 + 30 * DAY + 1 }), 'E_PAL3_CERT_LIFETIME_EXCEEDED');
rejectCert('selfCertifiedLifetimeOverThirtyDays', 'The ceiling holds for the self-certified form too: 365 days', cert({ flags: 1, deviceId: ids.C, expiresAtMs: NOW - 1000 + 365 * DAY }), 'E_PAL3_CERT_LIFETIME_EXCEEDED');
rejectCert('issuedMoreThanFiveMinutesAhead', 'issued_at_ms is 6 minutes after the verifier clock', cert({ deviceId: ids.A, dev: deviceA, issuedAtMs: NOW + 6 * 60_000 }), 'E_PAL3_CERT_FUTURE');
rejectCert('deviceKeySignsItsOwnCertificate', 'A malicious device signs a certificate for itself with its device key: the signature does not verify under the identity key', cert({ deviceId: ids.B, dev: deviceB, signer: deviceB }), 'E_PAL3_CERT_INVALID');
rejectCert('deviceIdChangedAfterSigning', 'The device_id is replaced after signing', cert({ deviceId: ids.A, dev: deviceA, tamper: { tag: 4, value: ids.B } }), 'E_PAL3_CERT_INVALID');
rejectCert('deviceKeySwappedAfterSigning', 'The device key is replaced by the key of another device after signing', cert({ deviceId: ids.A, dev: deviceA, tamper: { tag: 6, value: deviceB.pk } }), 'E_PAL3_CERT_INVALID');
rejectCert('unknownFlags', 'flags 0x02 is neither delegated nor self-certified', cert({ flags: 2, deviceId: ids.A, dev: deviceA }), 'E_PAL3_CERT_INVALID');
rejectCert('selfCertifiedWithDeviceKey', 'A self-certified certificate that also carries the device key tag', cert({ flags: 1, deviceId: ids.C, dev: deviceA }), 'E_PAL3_CERT_INVALID');
rejectCert('delegatedWithoutDeviceKey', 'A delegated certificate without the device key tag', cert({ deviceId: ids.A }), 'E_PAL3_CERT_INVALID');
rejectCert('signatureOfWrongLength', 'cert_sig_mldsa87 of 4626 bytes', cert({ deviceId: ids.A, dev: deviceA, sigLength: 4626 }), 'E_PAL3_CERT_INVALID');
rejectCert('classicalIdentityKeyTag0x0002', 'A certificate that still carries tag 0x0002 (the Ed25519 identity key of Draft 0.6.x), correctly signed: MUST be rejected', cert({ deviceId: ids.A, dev: deviceA, extra: [[2, fill('old-ed', 32)]] }), 'E_PAL3_CERT_INVALID');
rejectCert('classicalDeviceKeyTag0x0005', 'A certificate that still carries tag 0x0005 (the Ed25519 device key of Draft 0.6.x), correctly signed: MUST be rejected', cert({ deviceId: ids.A, dev: deviceA, extra: [[5, fill('old-ed-device', 32)]] }), 'E_PAL3_CERT_INVALID');
rejectCert('classicalSignatureTag0x0009', 'A certificate that still carries tag 0x0009 (the Ed25519 signature of Draft 0.6.x), correctly signed: MUST be rejected', cert({ deviceId: ids.A, dev: deviceA, extra: [[9, fill('old-sig', 64)]] }), 'E_PAL3_CERT_INVALID');
rejectCert('unknownCriticalExtension', 'A critical extension tag (0x8001) the verifier does not know: the certificate is refused', cert({ deviceId: ids.A, dev: deviceA, extra: [[0x8001, Buffer.from('x')]] }), 'E_PAL3_UNSUPPORTED_CRITICAL_EXTENSION');
rejectCert('unknownCoreTag', 'An unknown tag below 0x8000', cert({ deviceId: ids.A, dev: deviceA, extra: [[0x0042, Buffer.from('x')]] }), 'E_PAL3_UNKNOWN_CORE_TAG');

const st = {
  v1Empty: statement({ version: 1 }),
  v2RevokesA: statement({ version: 2, revoked: [ids.A] }),
  v3RevokesAAndB: statement({ version: 3, revoked: [ids.A, ids.B] }),
  v3SameVersionOtherSet: statement({ version: 3, revoked: [ids.C] }),
  v2Rollback: statement({ version: 2, revoked: [] }),
  forOtherIdentity: statement({ identity: other, version: 9, revoked: [ids.A] }),
  signedByDevice: statement({ version: 10, revoked: [ids.B], signer: deviceA }),
  ragged: statement({ version: 11, packed: Buffer.alloc(17, 1) }),
  classicalKeyTag0x0001: statement({ version: 12, revoked: [ids.B], extra: [[1, fill('old-ed', 32)]] }),
  classicalSignatureTag0x0009: statement({ version: 13, revoked: [ids.B], extra: [[9, fill('old-sig', 64)]] }),
};
const statements = Object.fromEntries(Object.entries(st).map(([k, b]) => [k, hex(b)]));

// A receiver sequence. `trustedIdentity` names the key the receiver already trusts for the sender.
const steps = [];
const importStep = (name, description, statementKey, expected, trustedIdentity = 'owner') => steps.push({ name, description, op: 'import', statement: statementKey, trustedIdentity, ...(typeof expected === 'string' ? { expectedError: expected } : { expected }) });
const peerStep = (name, description, cert, expectedError = null) => steps.push({ name, description, op: 'assertPeer', cert, expectedError });
peerStep('noStatementYet_delegatedAccepted', 'No statement is held: both certificate forms are accepted', 'delegatedA');
peerStep('noStatementYet_selfCertifiedAccepted', 'No statement is held: the self-certified form is accepted', 'selfCertified');
importStep('firstStatementIsApplied', 'Version 1 with an empty set is the first statement', 'v1Empty', { applied: true, version: '1' });
peerStep('afterAnyStatement_selfCertifiedRefused', 'Once any statement is held the identity self-certified certificates are refused: their device_id cannot be revoked', 'selfCertified', 'E_PAL3_DEVICE_REVOKED');
peerStep('emptySet_delegatedAccepted', 'A delegated certificate whose device_id is not in the set', 'delegatedA');
importStep('revocationVersion2Applies', 'Version 2 revokes device A', 'v2RevokesA', { applied: true, version: '2' });
peerStep('revokedDeviceRefused', 'Device A is in the revoked set', 'delegatedA', 'E_PAL3_DEVICE_REVOKED');
peerStep('otherDeviceStillAccepted', 'Device B is not revoked', 'delegatedB');
importStep('rollbackToOlderVersionIsNotApplied', 'A correctly signed older statement (version 1, stored is 2) must not roll the revocation back', 'v1Empty', { applied: false, version: '2' });
importStep('sameVersionIsNotApplied', 'The same version as the stored one (2, with an empty set) is not applied', 'v2Rollback', { applied: false, version: '2' });
importStep('version3Applies', 'Version 3 revokes A and B', 'v3RevokesAAndB', { applied: true, version: '3' });
importStep('sameVersionOtherSetIsNotApplied', 'Version 3 again with another set (an attempt to change the set at the same version) is not applied', 'v3SameVersionOtherSet', { applied: false, version: '3' });
peerStep('deviceBRevokedAfterVersion3', 'Device B is revoked by version 3 and stays revoked', 'delegatedB', 'E_PAL3_DEVICE_REVOKED');
importStep('statementForAnotherIdentityIsRefused', 'A valid statement whose issuer is not the identity the receiver trusts for the sender', 'forOtherIdentity', 'E_PAL3_REVOCATION_ISSUER_MISMATCH');
importStep('statementSignedByADeviceIsRefused', 'A malicious device signs a statement with its device key', 'signedByDevice', 'E_PAL3_REVOCATION_INVALID');
importStep('malformedDeviceIdListIsRefused', 'revoked_device_ids of 17 bytes is not a multiple of 16', 'ragged', 'E_PAL3_REVOCATION_INVALID');
importStep('classicalKeyTag0x0001IsRefused', 'A statement that carries tag 0x0001 (Ed25519 key of Draft 0.6.x) MUST be rejected', 'classicalKeyTag0x0001', 'E_PAL3_REVOCATION_INVALID');
importStep('classicalSignatureTag0x0009IsRefused', 'A statement that carries tag 0x0009 (Ed25519 signature of Draft 0.6.x) MUST be rejected', 'classicalSignatureTag0x0009', 'E_PAL3_REVOCATION_INVALID');

// 11.3 item 5: device.revocation.push and device.revocation.get (7.1); a handler model written from the text.
const b64 = (key) => st[key].toString('base64');
const operations = [];
function op({ name, description, op: operation, caller = 'owner', callerIsPal = true, trustedForCaller = 'caller', held = [], maxIdentities = null, ownStatement = null, storeConfigured = true, body, statementTextLength = null, expected }) {
  operations.push({ name, description, op: operation, caller, callerIsPal, trustedForCaller, held, maxIdentities, ownStatement, storeConfigured, body: statementTextLength ? { statement: null } : body, statementTextLength, expected });
}
const push = (key) => ({ statement: b64(key) });
const applied = (a, version) => ({ ok: true, applied: a, version });
const error = (e) => ({ error: e });
const P = 'device.revocation.push';
const G = 'device.revocation.get';
op({ name: 'pushFirstStatement', description: 'The identity pushes its first statement (version 2)', op: P, body: push('v2RevokesA'), expected: applied(true, '2') });
op({ name: 'pushOlderVersionIsNotApplied', description: 'Version 2 is stored; version 1 answers applied = false and the stored version', op: P, held: ['v2RevokesA'], body: push('v1Empty'), expected: applied(false, '2') });
op({ name: 'pushSameVersionIsNotApplied', description: 'The stored version again with another set is not applied', op: P, held: ['v3RevokesAAndB'], body: push('v3SameVersionOtherSet'), expected: applied(false, '3') });
op({ name: 'pushNewerVersionIsApplied', description: 'Version 3 over a stored 2', op: P, held: ['v2RevokesA'], body: push('v3RevokesAAndB'), expected: applied(true, '3') });
op({ name: 'pushStatementOfAnotherIdentity', description: 'The caller is the owner but the statement names another identity', op: P, body: push('forOtherIdentity'), expected: error('E_PAL3_REVOCATION_ISSUER_MISMATCH') });
op({ name: 'pushByAnotherIdentityOfOwnersStatement', description: 'The caller is another identity and pushes a statement of the owner: the issuer is not the identity of the session', op: P, caller: 'other', body: push('v2RevokesA'), expected: error('E_PAL3_REVOCATION_ISSUER_MISMATCH') });
op({ name: 'pushWhenTrustedIdentityDiffersFromTheSession', description: 'The identity trusted for the sender is not the identity of the session certificate', op: P, trustedForCaller: 'other', body: push('v2RevokesA'), expected: error('E_PAL3_ACCESS_DENIED') });
op({ name: 'pushByANonPal', description: 'Pals only', op: P, callerIsPal: false, body: push('v2RevokesA'), expected: error('E_PAL3_ACCESS_DENIED') });
op({ name: 'pushStatementSignedByADevice', description: 'A statement signed by a device key does not verify', op: P, body: push('signedByDevice'), expected: error('E_PAL3_REVOCATION_INVALID') });
op({ name: 'pushMalformedDeviceIdList', description: 'revoked_device_ids of 17 bytes', op: P, body: push('ragged'), expected: error('E_PAL3_REVOCATION_INVALID') });
op({ name: 'pushStatementWithAClassicalTag', description: 'A statement that carries tag 0x0001 of Draft 0.6.x', op: P, body: push('classicalKeyTag0x0001'), expected: error('E_PAL3_REVOCATION_INVALID') });
op({ name: 'pushStatementIsNotText', description: 'statement must be a base64 text', op: P, body: { statement: 5 }, expected: error('E_PAL3_INVALID_INPUT') });
op({ name: 'pushWithoutStatement', description: 'An empty body', op: P, body: {}, expected: error('E_PAL3_INVALID_INPUT') });
op({ name: 'pushEmptyText', description: 'An empty text', op: P, body: { statement: '' }, expected: error('E_PAL3_INVALID_INPUT') });
op({ name: 'pushTextOfExactlySixtyFourKiB', description: 'A text of 65536 characters passes the size check (and is no statement)', op: P, statementTextLength: 65536, body: null, expected: error('E_PAL3_MALFORMED_TLV') });
op({ name: 'pushTextAboveSixtyFourKiB', description: 'A text of 65537 characters is refused by size', op: P, statementTextLength: 65537, body: null, expected: error('E_PAL3_INVALID_INPUT') });
op({ name: 'pushNewIdentityWhenTheTableIsFull', description: 'The table holds one identity (the other one) and is full: a new identity answers E_BUSY and nothing is evicted', op: P, held: ['forOtherIdentity'], maxIdentities: 1, body: push('v2RevokesA'), expected: error('E_BUSY') });
op({ name: 'pushKnownIdentityWhenTheTableIsFull', description: 'A newer statement of an identity already in a full table is applied', op: P, held: ['v2RevokesA'], maxIdentities: 1, body: push('v3RevokesAAndB'), expected: applied(true, '3') });
op({ name: 'pushWithoutAStore', description: 'A node that keeps no statements fails closed', op: P, storeConfigured: false, body: push('v2RevokesA'), expected: error('E_PAL3_UNSUPPORTED_OP') });
op({ name: 'getOwnStatement', description: 'An empty body returns the responder\'s own statement', op: G, ownStatement: 'v2RevokesA', body: {}, expected: { ok: true, statement: 'v2RevokesA' } });
op({ name: 'getOwnStatementWhenNone', description: 'No own statement: null', op: G, body: {}, expected: { ok: true, statement: null } });
op({ name: 'getStatementOfAStoredIdentity', description: 'identity is the 96 lowercase hex characters of an identity digest', op: G, held: ['v3RevokesAAndB'], body: { identity: hex(owner.digest) }, expected: { ok: true, statement: 'v3RevokesAAndB' } });
op({ name: 'getStatementOfAnUnknownIdentity', description: 'No statement held for that identity: null', op: G, held: ['v3RevokesAAndB'], body: { identity: hex(other.digest) }, expected: { ok: true, statement: null } });
op({ name: 'getWithUpperCaseIdentity', description: 'Upper-case hexadecimal is not the specified form', op: G, held: ['v3RevokesAAndB'], body: { identity: hex(owner.digest).toUpperCase() }, expected: error('E_PAL3_INVALID_INPUT') });
op({ name: 'getWithSixtyFourHexIdentity', description: 'A 64-character value (the Draft 0.6.x identity form) is not an identity digest', op: G, body: { identity: 'ab'.repeat(32) }, expected: error('E_PAL3_INVALID_INPUT') });
op({ name: 'getWithShortIdentity', description: 'An identity of 94 hexadecimal characters', op: G, body: { identity: 'ab'.repeat(47) }, expected: error('E_PAL3_INVALID_INPUT') });
op({ name: 'getWithIdentityThatIsNotText', description: 'identity of the wrong type', op: G, body: { identity: 5 }, expected: error('E_PAL3_INVALID_INPUT') });
op({ name: 'getOwnStatementByANonPal', description: 'An empty body is answered to any authenticated peer', op: G, callerIsPal: false, ownStatement: 'v2RevokesA', body: {}, expected: { ok: true, statement: 'v2RevokesA' } });
op({ name: 'getStoredIdentityByANonPal', description: 'The identity form is for pals only', op: G, callerIsPal: false, held: ['v3RevokesAAndB'], body: { identity: hex(owner.digest) }, expected: error('E_PAL3_ACCESS_DENIED') });
op({ name: 'getWithoutAStore', description: 'A node that keeps no statements fails closed', op: G, storeConfigured: false, body: {}, expected: error('E_PAL3_UNSUPPORTED_OP') });

// 11.3 item 7: the advertised revocation_version of each side against the version the other side already holds for its identity.
const hv = (name, description, initiatorAdvertises, responderHolds, responderAdvertises, initiatorHolds, refusedBy) => ({
  name, description, initiatorAdvertises, responderHolds, responderAdvertises, initiatorHolds, expected: { refusedBy, error: refusedBy ? 'E_PAL3_STALE_REVOCATION' : null },
});
const handshakeRevocationVersion = [
  hv('bothZero', 'Nothing is known on either side', 0, 0, 0, 0, null),
  hv('responderEqualsWhatInitiatorHolds', 'The responder advertises 5 and the initiator holds 5', 0, 0, 5, 5, null),
  hv('responderAboveWhatInitiatorHolds', 'The responder advertises 6 and the initiator holds 5', 0, 0, 6, 5, null),
  hv('responderBelowWhatInitiatorHolds', 'The responder advertises 4 and the initiator holds 5: the initiator refuses before it sends FINISH', 0, 0, 4, 5, 'initiator'),
  hv('responderAdvertisesNothingButInitiatorHoldsOne', 'The responder advertises 0 and the initiator holds 1', 0, 0, 0, 1, 'initiator'),
  hv('initiatorEqualsWhatResponderHolds', 'The initiator advertises 7 and the responder holds 7', 7, 7, 0, 0, null),
  hv('initiatorBelowWhatResponderHolds', 'The initiator advertises 6 and the responder holds 7: the responder refuses before READY', 6, 7, 0, 0, 'responder'),
  hv('initiatorAdvertisesNothingButResponderHoldsOne', 'The initiator advertises 0 and the responder holds 1', 0, 1, 0, 0, 'responder'),
];

// 11.3 item 7: fetch device.revocation.get when the advertised version is higher than the held one (zero when none is held).
const fd = (name, description, advertised, held, fetch) => ({ name, description, advertised, held, fetch });
const fetchDecisions = [
  fd('nothingAdvertisedNothingHeld', 'Advertised 0, none held: nothing to fetch', 0, null, false),
  fd('advertisedOneNoneHeld', 'Advertised 1, none held: held counts as 0, fetch', 1, null, true),
  fd('equalVersion', 'Advertised 5, held 5: no fetch', 5, 5, false),
  fd('advertisedHigher', 'Advertised 6, held 5: fetch before any application request', 6, 5, true),
  fd('advertisedLower', 'Advertised 4, held 5: no fetch (the receiver MAY refuse, item 7)', 4, 5, false),
  fd('advertisedZeroHeldOne', 'Advertised 0, held 1: no fetch', 0, 1, false),
  fd('largeVersion', 'Advertised 2^53 + 1 as a decimal string, held 2^53: compared as u64, fetch', '9007199254740993', '9007199254740992', true),
];

g.writeJson({
  specVersion: '0.7.0',
  section: '11.3',
  description: 'Device certificates (A.1 device_cert, domain and ML-DSA-87 context pal3-devcert-v1), identity-signed revocation statements (pal3-revocation-v1) and the receiver rules of 11.3 items 3, 4 and 6. A certificate that carries tag 0x0002, 0x0005 or 0x0009 and a statement that carries tag 0x0001 or 0x0009 (Draft 0.6.x) are rejected.',
  generatedBy: 'bin/generate-v0.6-device-revocation-vectors.mjs',
  identity: { ...id(owner), digestHex: hex(owner.digest) },
  otherIdentity: { ...id(other), digestHex: hex(other.digest) },
  deviceIds: Object.fromEntries(Object.entries(ids).map(([k, v]) => [k, hex(v)])),
  certificates: positiveCerts,
  certificatesRejected: rejectedCerts,
  certificateHex: Object.fromEntries(Object.entries(certs).map(([k, v]) => [k, hex(v)])),
  statements,
  receiverSequence: steps,
  operations,
  handshakeRevocationVersion,
  fetchDecisions,
  finalStoredVersion: '3',
});

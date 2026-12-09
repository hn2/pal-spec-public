// Generates test-vectors/v3/pal3-v0.7-multi-seal-vectors.json (spec section 11.4, A.1 sealed_content, device_list, device_signed, device_cert 0xC010) for Draft 0.7.0.
// The objects are built from the A.1 tables with the primitives of @hn2/protocol/crypto (ML-KEM-1024, AES-256-GCM, HKDF-SHA-384) and ML-DSA-87; the expected decisions are written from the specification text.
// Run: node bin/generate-v0.6-multi-seal-vectors.mjs --pal-core <path to the hn2/pal-core checkout> [--out <file>]
// Keys come from fixed seeds, the random inputs of sealing come from a fixed SHA-384 stream and ML-DSA is signed in the deterministic mode, so two runs are byte-identical.
import { createHash } from 'node:crypto';
import { init, flipAt, NOW, DAY } from './objects-support.mjs';

const g = await init('node bin/generate-v0.6-multi-seal-vectors.mjs --pal-core <path> [--out <file>]', import.meta.url, 'pal3-v0.7-multi-seal-vectors.json');
const { c, ref, hex, person, device, kem, signBody, encodeTlv, decodeTlv, u8Buf, u64Buf } = g;

const sha384 = (...b) => createHash('sha384').update(Buffer.concat(b)).digest();
const stream = (label) => { let i = 0; return (n) => sha384(Buffer.from(`${label}/${i++}`)).subarray(0, n); };
const reTlv = (map) => encodeTlv([...map].map(([t, v]) => [t, v]));
const zero12 = Buffer.alloc(12);
const empty = Buffer.alloc(0);
const hkdf = (ikm, info, len) => c.hkdf(ikm, empty, info, len);
const keyIdOf = (ek) => sha384(Buffer.from('pal3-enckey-v2'), ek).subarray(0, 16);

const owner = person('seal-owner');
const stranger = person('seal-stranger');
const dev = (label, idByte) => ({ signing: device(`seal-${label}`), kem: kem(`seal-${label}`), deviceId: Buffer.alloc(16, idByte) });
const party = {
  identity: { kem: { pk: owner.kemPk, seed: owner.kemSeed } },
  deviceA: dev('a', 0xa1),
  deviceB: dev('b', 0xb2),
  deviceC: dev('c', 0xc3),
  stranger: { kem: kem('seal-stranger-kem') },
};
const holder = (name) => party[name].kem;
const keysDoc = Object.fromEntries(Object.entries(party).map(([name, p]) => [name, {
  mlkemSeedHex: hex(p.kem.seed), mlkemEncapsulationKeyHex: hex(p.kem.pk), keyIdHex: hex(keyIdOf(p.kem.pk)),
  ...(p.signing ? { dsaPkHex: hex(p.signing.pk) } : {}),
}]));

// ---- sealed_content (11.4 items 2 and 3)
const headerDigest = (ctx, commitment) => sha384(Buffer.from('pal3-seal-header-v1'), Buffer.from([2, ctx.length]), Buffer.from(ctx, 'ascii'), commitment);
function sealContent({ label, context, plaintext, to }) {
  const rnd = stream(label);
  const ck = rnd(32);
  const aeadKey = hkdf(ck, 'pal3-seal-key-v1', 32);
  const commitment = hkdf(ck, 'pal3-seal-commit-v1', 32);
  const header = headerDigest(context, commitment);
  const wraps = to.map((k, i) => {
    const ek = k.pk ?? k;
    const { ciphertext, sharedSecret } = ref.encapsulate(ek, `${label}/wrap-${i}`, k.seed ?? null);
    const km = hkdf(Buffer.concat([sharedSecret, sha384(ek), sha384(ciphertext)]), 'pal3-seal-wrap-v2', 44);
    return Buffer.concat([keyIdOf(ek), ciphertext, c.aeadEncrypt(km.subarray(0, 32), km.subarray(32, 44), ck, header)]);
  });
  return encodeTlv([[1, u8Buf(2)], [2, Buffer.from(context, 'ascii')], [3, commitment], [4, Buffer.concat(wraps)], [5, c.aeadEncrypt(aeadKey, zero12, plaintext, header)]]);
}

const sealedContent = [];
function seal(name, description, { context, plaintext, to }) {
  const sealed = sealContent({ label: name, context, plaintext, to: to.map(holder) });
  sealedContent.push({ name, description, context, plaintextHex: hex(plaintext), recipients: to, sealedHex: hex(sealed), wraps: to.length });
  return sealed;
}
const base = seal('identityAndTwoDevices', 'Identity key first, then devices A and B', { context: 'message', plaintext: Buffer.from('a direct message', 'utf8'), to: ['identity', 'deviceA', 'deviceB'] });
seal('identityOnly', 'An identity without devices: one wrap', { context: 'share-key', plaintext: Buffer.alloc(32, 0x5a), to: ['identity'] });
seal('emptyPlaintext', 'An empty plaintext still has a tag and a commitment', { context: 'message', plaintext: Buffer.alloc(0), to: ['identity', 'deviceC'] });
const fields = decodeTlv(base);
const withOptional = reTlv(new Map([...fields, [0xc001, Buffer.from('ignored')]]));
sealedContent.push({ name: 'unknownOptionalTagIsIgnored', description: 'An extension tag in the optional range (0xC001) is ignored by a reader that does not know it', context: 'message', plaintextHex: hex(Buffer.from('a direct message')), recipients: ['identity', 'deviceA', 'deviceB'], sealedHex: hex(withOptional), wraps: 3 });

const sealedRejected = [];
function rejectOpen(name, description, sealed, openAs, expectedError, context = 'message') {
  sealedRejected.push({ name, description, sealedHex: hex(sealed), openAs, context, expectedError });
}
const edit = (tag, fn) => reTlv(new Map([...fields].map(([t, v]) => [t, t === tag ? fn(Buffer.from(v)) : v])));
const flip = (i) => (b) => flipAt(b, i);
rejectOpen('keyThatHoldsNoWrap', 'A device that is not a recipient', base, 'stranger', 'E_PAL3_SEAL_NO_RECIPIENT');
rejectOpen('contextOfAnotherPurpose', 'The reader expects the label share-key', base, 'deviceA', 'E_PAL3_SEAL_CONTEXT_MISMATCH', 'share-key');
rejectOpen('ciphertextBitFlipped', 'One bit of the content ciphertext flipped', edit(5, flip(0)), 'deviceA', 'E_PAL3_SEAL_AUTH_FAILED');
rejectOpen('commitmentChanged', 'The key commitment replaced', edit(3, flip(0)), 'identity', 'E_PAL3_SEAL_AUTH_FAILED');
rejectOpen('mlkemCiphertextOfTheWrapFlipped', 'A bit of the ML-KEM ciphertext inside the first wrap flipped: implicit rejection gives another secret, the wrap does not open', edit(4, flip(16 + 5)), 'identity', 'E_PAL3_SEAL_AUTH_FAILED');
rejectOpen('wrappedKeyBitFlipped', 'A bit of wrapped_ck inside the first wrap flipped', edit(4, flip(16 + 1568 + 3)), 'identity', 'E_PAL3_SEAL_AUTH_FAILED');
// A sender that wraps another content key for device A: the header of the other object does not match the shared header.
const alt = decodeTlv(sealContent({ label: 'alt', context: 'message', plaintext: Buffer.from('another plaintext'), to: [holder('deviceA')] }));
const split = reTlv(new Map([...fields].map(([t, v]) => [t, t === 4 ? Buffer.concat([fields.get(4).subarray(0, 1632), alt.get(4)]) : v])));
rejectOpen('senderWrapsAnotherContentKeyForADevice', 'Equivocation: the identity wrap holds the real content key, the device wrap another one. The identity reads the message, the device refuses it (the validator also checks that the identity opens it)', split, 'deviceA', 'E_PAL3_SEAL_AUTH_FAILED');
rejectOpen('versionOne', 'The version of Draft 0.6.x is not supported', edit(1, () => Buffer.from([1])), 'identity', 'E_PAL3_SEAL_INVALID');
rejectOpen('versionThree', 'An unknown future version', edit(1, () => Buffer.from([3])), 'identity', 'E_PAL3_SEAL_INVALID');
rejectOpen('wrapsNotAMultipleOfTheWrapSize', 'wraps shortened by one byte', edit(4, (b) => b.subarray(0, b.length - 1)), 'identity', 'E_PAL3_SEAL_INVALID');
rejectOpen('noWraps', 'wraps empty', edit(4, () => Buffer.alloc(0)), 'identity', 'E_PAL3_SEAL_INVALID');
rejectOpen('seventeenWraps', 'More wraps than the limit of 16', edit(4, (b) => Buffer.concat(Array.from({ length: 17 }, () => b.subarray(0, 1632)))), 'identity', 'E_PAL3_SEAL_INVALID');
rejectOpen('undefinedCoreTag', 'A tag below 0x8000 that is not defined', reTlv(new Map([...fields, [0x0006, Buffer.from('x')]])), 'identity', 'E_PAL3_SEAL_INVALID');
rejectOpen('criticalUnknownTag', 'A critical extension tag (0x8001) the reader does not know', reTlv(new Map([...fields, [0x8001, Buffer.from('x')]])), 'identity', 'E_PAL3_UNSUPPORTED_CRITICAL_EXTENSION');
rejectOpen('contextUppercase', 'A context outside a-z, 0-9, dot, underscore, hyphen', edit(2, () => Buffer.from('Message')), 'identity', 'E_PAL3_SEAL_INVALID', 'Message');

const unreduced = Buffer.from(party.deviceA.kem.pk); unreduced[0] = 0xff; unreduced[1] = 0xff;
const sealRejected = [];
const rejectSeal = (name, description, params, expectedError) => sealRejected.push({ name, description, ...params, expectedError });
rejectSeal('seventeenRecipients', 'One more recipient than the limit of 16', { context: 'message', plaintextLength: 1, recipientCount: 17 }, 'E_PAL3_SEAL_TOO_MANY_RECIPIENTS');
rejectSeal('plaintextOneByteOverTheLimit', 'A plaintext of 32769 bytes', { context: 'message', plaintextLength: 32769, recipientCount: 1 }, 'E_PAL3_SEAL_INVALID');
rejectSeal('noRecipient', 'An empty recipient list', { context: 'message', plaintextLength: 1, recipientCount: 0 }, 'E_PAL3_SEAL_INVALID');
rejectSeal('sameKeyTwice', 'One key listed twice', { context: 'message', plaintextLength: 1, recipientCount: 2, duplicateKey: true }, 'E_PAL3_SEAL_INVALID');
rejectSeal('contextWithASpace', 'A context label with a space', { context: 'bad context', plaintextLength: 1, recipientCount: 1 }, 'E_PAL3_SEAL_INVALID');
rejectSeal('unreducedMlKemKey', 'A recipient ML-KEM-1024 key with a coefficient not reduced modulo q (FIPS 203 modulus check)', { context: 'message', plaintextLength: 1, recipientCount: 1, mlkemEncapsulationKeyHex: hex(unreduced) }, 'E_PAL3_SEAL_KEY_INVALID');
rejectSeal('encryptionKeyOfWrongLength', 'A recipient encryption key of 1567 bytes', { context: 'message', plaintextLength: 1, recipientCount: 1, mlkemEncapsulationKeyHex: hex(party.deviceA.kem.pk.subarray(0, 1567)) }, 'E_PAL3_SEAL_KEY_INVALID');

// ---- device certificates with the device encryption key extension (11.4 item 1)
function cert({ dev: d, deviceId, issuedAtMs = NOW - 1000, expiresAtMs = NOW + DAY, signer = owner, selfCertified = false }) {
  const body = [[1, u8Buf(selfCertified ? 1 : 0)], [3, owner.pk], [4, deviceId]];
  if (!selfCertified) body.push([6, d.signing.pk]);
  body.push([7, u64Buf(issuedAtMs)], [8, u64Buf(expiresAtMs)]);
  if (!selfCertified) body.push([0xc010, d.kem.pk]);
  return encodeTlv([...body, [10, signBody(signer.seed, 'pal3-devcert-v1', encodeTlv(body))]]);
}
const certA = cert({ dev: party.deviceA, deviceId: party.deviceA.deviceId });
const certB = cert({ dev: party.deviceB, deviceId: party.deviceB.deviceId });
const certificates = {
  deviceA: { certHex: hex(certA), nowMs: NOW, deviceIdHex: hex(party.deviceA.deviceId), extensionTag: 0xc010, extensionHex: hex(party.deviceA.kem.pk), verifiesWithoutKnowingTheTag: true },
  deviceB: { certHex: hex(certB), nowMs: NOW, deviceIdHex: hex(party.deviceB.deviceId), extensionTag: 0xc010, extensionHex: hex(party.deviceB.kem.pk) },
};

// ---- device_list (11.4 item 5)
const entry = (d, ek = d.kem.pk, certExpiresAtMs = NOW + DAY) => Buffer.concat([d.deviceId, ek, u64Buf(certExpiresAtMs)]);
function buildList({ signer = owner, revision = 1, revocationVersion = 0, issuedAtMs = NOW, expiresAtMs = NOW + 7 * DAY, caps = 'seal.v1', entries, extra = [] }) {
  const body = [...extra.filter(([t]) => t < 2), [2, owner.pk], [3, owner.kemPk], [4, u64Buf(revision)], [5, u64Buf(revocationVersion)], [6, u64Buf(issuedAtMs)], [7, u64Buf(expiresAtMs)], [8, Buffer.from(caps, 'ascii')], [0x0b, entries], ...extra.filter(([t]) => t >= 2)];
  return encodeTlv([...body, [10, signBody(signer.seed, 'pal3-devlist-v1', encodeTlv(body))]]);
}
const A = party.deviceA; const B = party.deviceB; const C = party.deviceC;
const lists = {
  r1Empty: buildList({ revision: 1, caps: '', entries: Buffer.alloc(0) }),
  r2AB: buildList({ revision: 2, entries: Buffer.concat([entry(A), entry(B)]) }),
  r3ABC: buildList({ revision: 3, revocationVersion: 1, caps: 'pad.v1,seal.v1', entries: Buffer.concat([entry(A), entry(B), entry(C)]) }),
};
const listDocs = [
  ['r1Empty', 1, 0, [], []], ['r2AB', 2, 0, ['seal.v1'], [A, B]], ['r3ABC', 3, 1, ['pad.v1', 'seal.v1'], [A, B, C]],
].map(([name, revision, revocationVersion, capabilities, ds]) => ({
  name, listHex: hex(lists[name]), nowMs: NOW, revision: String(revision), revocationVersion: String(revocationVersion), issuedAtMs: NOW, expiresAtMs: NOW + 7 * DAY, capabilities, deviceIds: ds.map((d) => hex(d.deviceId)),
}));

const listsRejected = [];
function rejectList(name, description, bytes, expectedError, { nowMs = NOW, trusted = 'owner', known = [] } = {}) {
  listsRejected.push({ name, description, listHex: hex(bytes), nowMs, trustedIdentity: trusted, knownCertificatesHex: known.map(hex), expectedError });
}
const ab = Buffer.concat([entry(A), entry(B)]);
const manyKeys = Array.from({ length: 16 }, (_, i) => kem(`seal-many-${i}`));
const old = (tag, len) => [tag, g.fill(`old-${tag}`, len)];
rejectList('listForAnotherTrustedIdentity', 'The list is valid but the receiver trusts another identity for this issuer', lists.r2AB, 'E_PAL3_DEVICE_LIST_ISSUER_MISMATCH', { trusted: 'stranger' });
rejectList('signedByADevice', 'A malicious paired device signs a list with its device key under the identity public key', buildList({ signer: A.signing, entries: ab }), 'E_PAL3_DEVICE_LIST_INVALID');
rejectList('entryChangedAfterSigning', 'A device encryption key swapped after signing (a lying server adds its own key)', reTlv(new Map([...decodeTlv(lists.r2AB)].map(([t, v]) => [t, t === 0x0b ? flipAt(v, 20) : v]))), 'E_PAL3_DEVICE_LIST_INVALID');
rejectList('expired', 'now is at expires_at_ms', lists.r2AB, 'E_PAL3_DEVICE_LIST_STALE', { nowMs: NOW + 7 * DAY });
rejectList('lifetimeOverSevenDays', 'expires_at_ms is 7 days and 1 ms after issued_at_ms', buildList({ expiresAtMs: NOW + 7 * DAY + 1, entries: ab }), 'E_PAL3_DEVICE_LIST_INVALID');
rejectList('issuedMoreThanFiveMinutesAhead', 'issued_at_ms 6 minutes after the verifier clock', buildList({ issuedAtMs: NOW + 6 * 60_000, expiresAtMs: NOW + 6 * 60_000 + DAY, entries: ab }), 'E_PAL3_DEVICE_LIST_INVALID');
rejectList('revisionZero', 'revision starts at 1', buildList({ revision: 0, entries: ab }), 'E_PAL3_DEVICE_LIST_INVALID');
rejectList('devicesNotAscending', 'Entries in descending device_id order', buildList({ entries: Buffer.concat([entry(B), entry(A)]) }), 'E_PAL3_DEVICE_LIST_INVALID');
rejectList('sameDeviceTwice', 'One device_id twice', buildList({ entries: Buffer.concat([entry(A), entry(A)]) }), 'E_PAL3_DEVICE_LIST_INVALID');
rejectList('sixteenDevices', 'More devices than the limit of 15', buildList({ entries: Buffer.concat(manyKeys.map((k, i) => entry({ deviceId: Buffer.alloc(16, i + 1) }, k.pk))) }), 'E_PAL3_DEVICE_LIST_INVALID');
rejectList('capabilitiesUnsorted', 'Capability tokens out of order', buildList({ caps: 'seal.v1,pad.v1', entries: ab }), 'E_PAL3_DEVICE_LIST_INVALID');
rejectList('trailingEntryByte', 'devices one byte too long', buildList({ entries: Buffer.concat([ab, Buffer.from([0])]) }), 'E_PAL3_DEVICE_LIST_INVALID');
rejectList('entryWithUnreducedKey', 'A device entry with an ML-KEM-1024 key that fails the modulus check', buildList({ entries: entry(A, unreduced) }), 'E_PAL3_SEAL_KEY_INVALID');
rejectList('classicalTag0x0001', 'A correctly signed list that carries tag 0x0001 (the Ed25519 key of Draft 0.6.x): MUST be rejected', buildList({ entries: ab, extra: [old(1, 32)] }), 'E_PAL3_DEVICE_LIST_INVALID');
rejectList('classicalTag0x0009', 'A correctly signed list that carries tag 0x0009 (the Ed25519 signature of Draft 0.6.x): MUST be rejected', buildList({ entries: ab, extra: [old(9, 64)] }), 'E_PAL3_DEVICE_LIST_INVALID');
rejectList('entryDiffersFromHeldCertificate', 'The receiver holds the certificate of device A and the entry of A carries another encryption key: the whole list is rejected', buildList({ entries: Buffer.concat([entry(A, B.kem.pk), entry(B)]) }), 'E_PAL3_DEVICE_LIST_INVALID', { known: [certA] });

// ---- receiver sequence (11.4 items 6 and 7)
function statement({ version, revoked }) {
  const body = [[2, owner.pk], [3, u64Buf(BigInt(version))], [4, u64Buf(BigInt(NOW))], [5, Buffer.concat(revoked)]];
  return encodeTlv([...body, [10, signBody(owner.seed, 'pal3-revocation-v1', encodeTlv(body))]]);
}
const statements = { v1RevokesB: statement({ version: 1, revoked: [B.deviceId] }) };
const sequence = [];
const state = { list: null, revoked: new Set() };
const listInfo = { r1Empty: { revision: 1, devices: [] }, r2AB: { revision: 2, devices: [A, B] }, r3ABC: { revision: 3, devices: [A, B, C] } };
function importList(name, description, key) {
  const next = listInfo[key];
  const applied = !state.list || next.revision > state.list.revision;
  if (applied) state.list = next;
  sequence.push({ name, description, op: 'importList', list: key, expected: { applied, revision: String(state.list.revision) } });
}
function select(name, description, nowMs) {
  const recipients = [{ kind: 'identity', keyIdHex: hex(keyIdOf(owner.kemPk)), deviceIdHex: null }];
  const skipped = [];
  for (const d of state.list.devices) {
    const reason = nowMs >= NOW + 7 * DAY ? 'list-expired' : nowMs >= NOW + DAY ? 'certificate-expired' : state.revoked.has(hex(d.deviceId)) ? 'revoked' : null;
    if (reason) skipped.push({ deviceIdHex: hex(d.deviceId), reason });
    else recipients.push({ kind: 'device', keyIdHex: hex(keyIdOf(d.kem.pk)), deviceIdHex: hex(d.deviceId) });
  }
  sequence.push({ name, description, op: 'select', nowMs, expectedRecipients: recipients, expectedSkipped: skipped });
}
importList('firstListIsApplied', 'Revision 1 with no devices', 'r1Empty');
select('onlyTheIdentityKeyWithoutDevices', 'No device is listed: the identity key is the only recipient', NOW);
importList('revisionTwoApplies', 'Revision 2 lists devices A and B in device_id order', 'r2AB');
importList('olderRevisionIsNotApplied', 'Revision 1 again: a lying server replays an older list', 'r1Empty');
importList('sameRevisionIsNotApplied', 'Revision 2 again', 'r2AB');
select('identityThenDevicesInOrder', 'Identity key, then A, then B', NOW);
sequence.push({ name: 'revocationStatementIsHeld', description: 'The receiver holds the identity statement of version 1 that revokes device B', op: 'importRevocation', statement: 'v1RevokesB' });
state.revoked.add(hex(B.deviceId));
select('revokedDeviceIsSkipped', 'Device B is revoked by the statement the receiver holds, although the list (revision 2) still names it', NOW);
select('expiredCertificateIsSkipped', 'One day later the certificates of A and B have expired', NOW + DAY);
select('staleListAddsNoDevice', 'At expires_at_ms the list adds no device', NOW + 7 * DAY);
importList('revisionThreeApplies', 'Revision 3 (A, B and C; it carries revocation_version 1 and still names B)', 'r3ABC');
select('revisionThreeStillHonoursTheStatement', 'Device B stays skipped because of the statement', NOW);
sequence.push({ name: 'pinnedEncryptionKeysDiffer', description: 'The receiver already trusts another identity encryption key for this identity: a list that carries a different one is refused', op: 'importList', list: 'r3ABC', pinnedEncKeysOf: 'stranger', expectedError: 'E_PAL3_DEVICE_LIST_ENCKEY_CHANGED' });

// ---- device_signed (11.4 item 8)
const body = Buffer.from('a device-signed body', 'utf8');
const selfCert = cert({ deviceId: Buffer.alloc(16, 0xd4), selfCertified: true });
function deviceSigned({ context = 'message', b = body, certBytes, key = A.signing.seed, attach = true, sigLength = null, omitSig = false, extra = [] }) {
  const signedBody = Buffer.concat([Buffer.from([context.length]), Buffer.from(context, 'ascii'), b]);
  let sig = signBody(key, 'pal3-devsig-v1', signedBody);
  if (sigLength !== null) sig = sig.subarray(0, sigLength);
  return encodeTlv([[1, sha384(certBytes)], ...(attach ? [[2, certBytes]] : []), ...extra, ...(omitSig ? [] : [[4, sig]])]);
}
const dsOk = deviceSigned({ certBytes: certA });
const dsDetached = deviceSigned({ certBytes: certA, attach: false });
const dsSelf = deviceSigned({ certBytes: selfCert, key: owner.seed });
const deviceSignedDocs = [
  { name: 'deviceSignsWithItsDeviceKey', description: 'Device A signs with its ML-DSA-87 device key and attaches its certificate', context: 'message', bodyHex: hex(body), signedHex: hex(dsOk), nowMs: NOW },
  { name: 'certificateKnownToTheVerifier', description: 'The certificate is not attached: the verifier holds it under its SHA-384 hash', context: 'message', bodyHex: hex(body), signedHex: hex(dsDetached), nowMs: NOW, knownCertificatesHex: [hex(certA)] },
  { name: 'selfCertifiedDeviceSignsWithTheIdentityKey', description: 'A self-certified certificate: the device key is the identity key', context: 'message', bodyHex: hex(body), signedHex: hex(dsSelf), nowMs: NOW },
];
const dsRejected = [];
function rejectSigned(name, description, signed, { context = 'message', bodyBuf = body, trusted = 'owner', known = [], nowMs = NOW, statementBytes = null } = {}, expectedError) {
  dsRejected.push({ name, description, context, bodyHex: hex(bodyBuf), signedHex: hex(signed), nowMs, trustedIdentity: trusted, knownCertificatesHex: known.map(hex), statementHex: statementBytes ? hex(statementBytes) : null, expectedError });
}
const parts = decodeTlv(dsOk);
rejectSigned('signatureMissing', 'Tag 0x0004 is missing: not a device signature', deviceSigned({ certBytes: certA, omitSig: true }), {}, 'E_PAL3_DEVICE_SIG_INVALID');
rejectSigned('signatureOfWrongLength', 'sig_mldsa87 of 4626 bytes', deviceSigned({ certBytes: certA, sigLength: 4626 }), {}, 'E_PAL3_DEVICE_SIG_INVALID');
rejectSigned('classicalTag0x0003', 'A signed object that still carries tag 0x0003 (the ML-DSA-65 signature of Draft 0.6.x): MUST be rejected', deviceSigned({ certBytes: certA, extra: [[3, g.fill('old-3', 64)]] }), {}, 'E_PAL3_DEVICE_SIG_INVALID');
rejectSigned('signatureOfAnotherDevice', 'Device B signs, the certificate is that of device A', deviceSigned({ certBytes: certA, key: B.signing.seed }), {}, 'E_PAL3_DEVICE_SIG_INVALID');
rejectSigned('contextChanged', 'The verifier expects another context', dsOk, { context: 'share-key' }, 'E_PAL3_DEVICE_SIG_INVALID');
rejectSigned('bodyChanged', 'The body differs from the signed one', dsOk, { bodyBuf: Buffer.from('another body') }, 'E_PAL3_DEVICE_SIG_INVALID');
rejectSigned('deviceOfAnotherIdentity', 'The certificate is issued by an identity the verifier does not trust for this signer', dsOk, { trusted: 'stranger' }, 'E_PAL3_DEVICE_SIG_ISSUER_MISMATCH');
rejectSigned('certificateExpired', 'The certificate expired at the verifier clock', dsOk, { nowMs: NOW + DAY }, 'E_PAL3_CERT_EXPIRED');
rejectSigned('certificateNotAvailable', 'No certificate attached and none known', dsDetached, {}, 'E_PAL3_DEVICE_CERT_UNKNOWN');
rejectSigned('certificateHashDoesNotMatch', 'The attached certificate is another device certificate than the hash names', encodeTlv([...parts].map(([t, v]) => [t, t === 2 ? certB : v])), {}, 'E_PAL3_DEVICE_SIG_INVALID');
rejectSigned('deviceIsRevoked', 'The verifier holds a revocation statement that revokes device A', dsOk, { statementBytes: statement({ version: 1, revoked: [A.deviceId] }) }, 'E_PAL3_DEVICE_REVOKED');
rejectSigned('selfCertifiedRefusedOnceAStatementIsHeld', 'A self-certified device after any statement is held', dsSelf, { statementBytes: statements.v1RevokesB }, 'E_PAL3_DEVICE_REVOKED');
rejectSigned('deviceIssuedItsOwnCertificate', 'A malicious device signs its own certificate with its device key: the chain to the identity does not verify', deviceSigned({ certBytes: cert({ dev: A, deviceId: A.deviceId, signer: { seed: A.signing.seed } }) }), {}, 'E_PAL3_CERT_INVALID');

g.writeJson({
  specVersion: '0.7.0',
  section: '11.4',
  description: 'Sealing to an identity and its devices: sealed_content v2 (ML-KEM-1024 wraps, AES-256-GCM), device encryption keys in the device certificate (tag 0xC010), the signed device_list with the receiver rules, and device_signed objects (ML-DSA-87).',
  generatedBy: 'bin/generate-v0.6-multi-seal-vectors.mjs',
  limits: { maxRecipients: 16, maxPlaintextBytes: 32768, maxContextBytes: 64, wrapBytes: 1632, deviceListMaxDevices: 15, deviceListEntryBytes: 1592, deviceListMaxLifetimeMs: 7 * DAY, maxClockSkewMs: 300000 },
  identity: { pkHex: hex(owner.pk), digestHex: hex(owner.digest) },
  strangerIdentity: { pkHex: hex(stranger.pk), digestHex: hex(stranger.digest) },
  keys: keysDoc,
  deviceIds: { deviceA: hex(A.deviceId), deviceB: hex(B.deviceId), deviceC: hex(C.deviceId) },
  sealedContent,
  sealedRejected,
  sealRejected,
  certificates,
  deviceLists: listDocs,
  deviceListsRejected: listsRejected,
  statements: Object.fromEntries(Object.entries(statements).map(([k, v]) => [k, hex(v)])),
  receiverSequence: sequence,
  deviceSigned: deviceSignedDocs,
  deviceSignedRejected: dsRejected,
});

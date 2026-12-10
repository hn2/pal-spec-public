// Generates test-vectors/v3/pal3-v0.8-groupkey-vectors.json (spec 19, groupkey.v1) for Draft 0.8.1.
// Commits, wraps, signatures and messages are built here from the section 19 text with node:crypto (cnsa2.mjs) and the deterministic ML-DSA-87 / ML-KEM-1024 helpers
// of bin/cnsa2-reference.mjs; the PAL-CBOR codec is the independent one of validators/objects.mjs. Every expected decision is written from the specification,
// then the receiver of @hn2/protocol/pal3 (Pal3GroupState) is run over the same bytes and the generator stops when it disagrees.
// Run: node bin/generate-v0.8-groupkey-vectors.mjs --pal-core <path to the hn2/pal-core checkout> [--out <file>]
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import * as cn from '../cnsa2.mjs';
import { encodePalCbor } from '../validators/objects.mjs';
import { init, NOW, DAY } from './objects-support.mjs';

const g = await init('node bin/generate-v0.8-groupkey-vectors.mjs --pal-core <path> [--out <file>]', import.meta.url, 'pal3-v0.8-groupkey-vectors.json');
const { ref, hex, person, device, kem, signBody, encodeTlv, u8Buf, u64Buf } = g;
const core = await import(pathToFileURL(resolve(process.argv[process.argv.indexOf('--pal-core') + 1] || process.env.PAL_CORE_PATH, 'packages/protocol/lib/pal3/index.js')).href);

const sha384 = (...b) => createHash('sha384').update(Buffer.concat(b.map((x) => Buffer.from(x)))).digest();
const ascii = (s) => Buffer.from(s, 'ascii');
const u64 = (n) => u64Buf(BigInt(n));
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const FIVE_MIN = 300_000;

// ---- principals: an identity, one device with its certificate (tag 0xC010 carries the device ML-KEM-1024 key), and a device ML-KEM key
function certificate(identity, deviceId, devicePk, deviceKemPk) {
  const body = [[1, u8Buf(0)], [3, identity.pk], [4, deviceId], [6, devicePk], [7, u64Buf(NOW - 1000)], [8, u64Buf(NOW + DAY)], [0xc010, deviceKemPk]];
  return encodeTlv([...body, [10, signBody(identity.seed, 'pal3-devcert-v1', encodeTlv(body))]]);
}
const P = {};
for (const [label, idByte] of [['A', 0xa1], ['B', 0xb2], ['C', 0xc3], ['D', 0xd4], ['E', 0xe5], ['S', 0x5a]]) {
  const id = person(`grp-${label}`); const dev = device(`grp-${label}`); const k = kem(`grp-${label}`);
  const deviceId = Buffer.alloc(16, idByte);
  const cert = certificate(id, deviceId, dev.pk, k.pk);
  P[label] = { label, id, dev, k, deviceId, cert, certHash: sha384(cert), member: Buffer.concat([id.digest, deviceId]) };
}
const principalsDoc = Object.fromEntries(Object.values(P).map((p) => [p.label, {
  identityPkHex: hex(p.id.pk), identityDigestHex: hex(p.id.digest), deviceIdHex: hex(p.deviceId), memberHex: hex(p.member), devicePkHex: hex(p.dev.pk),
  certHex: hex(p.cert), mlkemSeedHex: hex(p.k.seed), mlkemEncapsulationKeyHex: hex(p.k.pk),
}]));

// ---- device_signed (A.5 item 4) with the certificate left out, or attached
const signedBody = (context, body) => Buffer.concat([Buffer.from([context.length]), ascii(context), body]);
const deviceSigned = (context, body, p, attach = false) => encodeTlv([[1, p.certHash], ...(attach ? [[2, p.cert]] : []), [4, signBody(p.dev.seed, 'pal3-devsig-v1', signedBody(context, body))]]);

// ---- groups
const groups = {
  plain: { groupId: sha384(ascii('pal3-vector-groupkey-plain')), creationHash: sha384(ascii('pal3-vector-creation-plain')), admins: [P.A.member], sequencer: null },
  sequenced: { groupId: sha384(ascii('pal3-vector-groupkey-sequenced')), creationHash: sha384(ascii('pal3-vector-creation-sequenced')), admins: [P.A.member, P.B.member].sort(Buffer.compare), sequencer: P.S.id.digest },
};
const groupsDoc = Object.fromEntries(Object.entries(groups).map(([name, x]) => [name, {
  groupIdHex: hex(x.groupId), creationHashHex: hex(x.creationHash), creationAdminsHex: x.admins.map(hex), creationSequencerHex: x.sequencer ? hex(x.sequencer) : null,
}]));
const secret = (label) => ref.seed(`groupkey-secret-${label}`, 32);

// ---- Merkle trees (19.3): leaf SHA-384(0x00 || wrap), node SHA-384(0x01 || left || right), an odd node is promoted
const merkle = [1, 2, 3, 4, 5, 7, 8, 9].map((count) => {
  const leaves = Array.from({ length: count }, (_, i) => sha384(ascii(`merkle-leaf-${count}-${i}`)).subarray(0, 20 + i));
  return {
    name: `${count}Leaves`, wrapsHex: leaves.map(hex), rootHex: hex(core.wrapsMerkleRoot(leaves)),
    paths: leaves.map((_, i) => ({ index: i, pathHex: core.wrapInclusionPath(leaves, i).map(hex) })),
  };
});

// ---- commits
const commits = new Map();
const commitList = [];
function makeCommit(groupName, name, {
  epoch, prev, admins, sequencer = null, members, issuedAtMs = NOW, es, signers = [P.A], seqSigner = null, attach = false, sortMembers = true,
  wrapKeyOf = (p) => p, mutateWraps = null, flipWrapAfterRoot = false, seqSigHash = null, seqSigSigner = null,
}) {
  const grp = groups[groupName];
  const ordered = sortMembers ? [...members].sort((a, b) => Buffer.compare(a.member, b.member)) : members;
  let wraps = ordered.map((m, i) => ref.seal(wrapKeyOf(m).k.pk, es, core.wrapAad({ groupId: grp.groupId, epoch, prevCommit: prev, member: m.member }), `${groupName}/${name}/wrap-${i}`, wrapKeyOf(m).k.seed));
  if (mutateWraps) wraps = mutateWraps(wraps);
  const wrapsRoot = core.wrapsMerkleRoot(wraps);
  if (flipWrapAfterRoot) wraps = wraps.map((w, i) => (i === 0 ? Buffer.concat([w.subarray(0, 100), Buffer.from([w[100] ^ 1]), w.subarray(101)]) : w));
  const body = encodePalCbor({
    v: 1, groupId: grp.groupId, epoch: BigInt(epoch), prevCommit: prev, admins: (admins ?? grp.admins).map((a) => a), members: ordered.map((m) => m.member),
    ...(sequencer ? { sequencer } : {}), wrapsRoot, issuedAtMs: BigInt(issuedAtMs),
  });
  const commitHash = sha384(ascii('pal3-grp-commit-v1'), body);
  const adminSigs = signers.map((s, i) => deviceSigned('pal3-grp-commit-v1', body, s, attach && i === 0));
  const sequencerSig = seqSigner ? deviceSigned('pal3-grp-seq-v1', Buffer.concat([grp.groupId, u64(epoch), seqSigHash ?? commitHash]), seqSigner) : null;
  const rec = {
    name, group: groupName, epoch: String(epoch), prevCommitHex: hex(prev), membersHex: ordered.map((m) => hex(m.member)), bodyHex: hex(body), commitHashHex: hex(commitHash),
    wrapsRootHex: hex(wrapsRoot), wrapAadHex: ordered.map((m) => hex(core.wrapAad({ groupId: grp.groupId, epoch, prevCommit: prev, member: m.member }))),
    wrapsHex: wraps.map(hex), epochSecretHex: hex(es), adminSigsHex: adminSigs.map(hex), sequencerSigHex: sequencerSig ? hex(sequencerSig) : null,
  };
  commits.set(name, { ...rec, body, wraps, adminSigs, sequencerSig, commitHash, secret: es });
  commitList.push(rec);
  return commits.get(name);
}

const pl = groups.plain;
const es0 = secret('plain-0'); const es1 = secret('plain-1'); const es2 = secret('plain-2');
const c0 = makeCommit('plain', 'c0', { epoch: 0, prev: pl.creationHash, members: [P.A, P.B, P.C], es: es0, attach: true });
const c1 = makeCommit('plain', 'c1', { epoch: 1, prev: c0.commitHash, members: [P.A, P.B, P.C, P.D], es: es1 });
const c2 = makeCommit('plain', 'c2', { epoch: 2, prev: c1.commitHash, members: [P.A, P.C, P.D], es: es2 });
// A second, different commit for epoch 0: both are valid on their own, a receiver that holds one and sees the other has seen equivocation.
makeCommit('plain', 'c0Other', { epoch: 0, prev: pl.creationHash, members: [P.A, P.B, P.C, P.D], es: secret('plain-0-other') });

const small = { epoch: 0, prev: pl.creationHash, members: [P.A, P.B], es: secret('plain-small') };
makeCommit('plain', 'wrapsDoNotMatchRoot', { ...small, flipWrapAfterRoot: true });
makeCommit('plain', 'prevCommitIsNotTheCreationHash', { ...small, prev: sha384(ascii('some other record')) });
makeCommit('plain', 'signedByAMemberThatIsNotAnAdmin', { ...small, signers: [P.C] });
makeCommit('plain', 'issuedSixMinutesAhead', { ...small, issuedAtMs: NOW + 6 * 60_000 });
makeCommit('plain', 'issuedExactlyFiveMinutesAhead', { ...small, issuedAtMs: NOW + FIVE_MIN });
makeCommit('plain', 'membersNotSorted', { ...small, members: [P.A, P.B].sort((a, b) => Buffer.compare(b.member, a.member)), sortMembers: false });
makeCommit('plain', 'ownWrapIsForAnotherKey', { ...small, wrapKeyOf: (p) => (p === P.B ? P.C : p) });
makeCommit('plain', 'wrapOneByteShort', { ...small, mutateWraps: (w) => w.map((x, i) => (i === 1 ? x.subarray(0, x.length - 1) : x)) });
makeCommit('plain', 'twoAdminsWithoutSequencer', { ...small, admins: [P.A.member, P.B.member].sort(Buffer.compare) });
makeCommit('plain', 'noAdminSignature', { ...small, signers: [] });

const sq = groups.sequenced;
const q0 = makeCommit('sequenced', 'q0', { epoch: 0, prev: sq.creationHash, members: [P.A, P.B, P.C], sequencer: sq.sequencer, es: secret('seq-0'), signers: [P.A], seqSigner: P.S });
const qsmall = { epoch: 0, prev: sq.creationHash, members: [P.A, P.B], sequencer: sq.sequencer, es: secret('seq-small'), signers: [P.A] };
makeCommit('sequenced', 'q0NoSequencerSignature', { ...qsmall });
makeCommit('sequenced', 'q0SequencerSignatureByAnAdmin', { ...qsmall, seqSigner: P.A });
makeCommit('sequenced', 'q0SequencerSignatureOverAnotherCommit', { ...qsmall, seqSigner: P.S, seqSigHash: sha384(ascii('another commit')) });

// ---- messages (19.4, 19.5)
const messages = new Map();
const messageList = [];
const chainOf = (es, groupId, epoch, sender) => cn.hkdfExpand384(cn.hkdfExtract384(groupId, es), Buffer.concat([ascii('pal3-grp-sender-v1'), u64(epoch), sender]), 32);
function keyAt(chain0, n) {
  let chain = chain0;
  for (let i = 0; i < n; i++) chain = cn.hkdfExpand384(chain, ascii('pal3-grp-chain-v1'), 32);
  const kn = cn.hkdfExpand384(chain, ascii('pal3-grp-msg-v1'), 44);
  return { key: kn.subarray(0, 32), nonce: kn.subarray(32, 44) };
}
function makeMessage(name, {
  commit, sender, n, plaintext = `message ${n}`, signer = sender, epoch = commit.epoch, commitField = commit.commitHash, flipCt = false, sigFrom = null, attach = false,
}) {
  const grp = groups[commit.group];
  const chain0 = chainOf(commit.secret, grp.groupId, epoch, sender.member);
  const { key, nonce } = keyAt(chain0, n);
  const aad = sha384(ascii('pal3-grp-msg-v1'), grp.groupId, u64(epoch), commitField, sender.member, u32(n));
  const pt = Buffer.from(plaintext);
  let ct = cn.aesGcmSeal(key, nonce, pt, aad);
  if (flipCt) { ct = Buffer.from(ct); ct[0] ^= 1; }
  const body = encodePalCbor({ v: 1, groupId: grp.groupId, epoch: BigInt(epoch), commit: commitField, sender: sender.member, n: BigInt(n), ct });
  const sig = sigFrom ? messages.get(sigFrom).sig : deviceSigned('pal3-grp-msg-v1', body, signer, attach);
  const wire = encodePalCbor({ body, sig });
  const rec = {
    name, group: commit.group, derivedFromCommit: commit.name, tamperedCiphertext: flipCt, epoch: String(epoch), sender: sender.label, n, plaintextHex: hex(pt), senderChain0Hex: hex(chain0), keyHex: hex(key), nonceHex: hex(nonce),
    aadHex: hex(aad), ctHex: hex(ct), bodyHex: hex(body), wireHex: hex(wire),
  };
  messages.set(name, { ...rec, sig });
  messageList.push(rec);
}
const m = (who, n, commit = c1) => `m${who.label}${n}-e${commit.epoch}`;
const msg = (who, n, opts = {}) => { const commit = opts.commit ?? c1; const name = opts.name ?? m(who, n, commit); makeMessage(name, { commit, sender: who, n, ...opts }); return name; };
for (const n of [0, 1, 2, 3]) msg(P.A, n, n === 0 ? { attach: true } : {});
msg(P.A, 1000); msg(P.A, 1001);
msg(P.C, 0); msg(P.C, 1); msg(P.C, 2, { commit: c1 }); msg(P.D, 0);
msg(P.A, 0, { name: 'badCiphertext', flipCt: true });
msg(P.A, 0, { name: 'secondCiphertextForTheSameN', plaintext: 'another plaintext' });
msg(P.E, 0, { name: 'senderIsNotAMember' });
msg(P.A, 0, { name: 'namesTheCommitOfAnotherEpoch', commitField: c0.commitHash });
msg(P.A, 0, { name: 'signedByAnotherMember', signer: P.C });
msg(P.A, 0, { name: 'epochNotHeld', epoch: 7 });
msg(P.A, 0, { name: 'signatureOfAnotherMessage', sigFrom: m(P.A, 1) });

// ---- scenarios
const commitStep = (name, expected, extra = {}) => ({ op: 'commit', commit: name, expected, ...extra });
const msgStep = (name, expected, extra = {}) => ({ op: 'message', message: name, expected, ...extra });
const accepted = (epoch) => ({ status: 'accepted', epoch: String(epoch) });
const delivered = (name) => ({ status: 'accepted', plaintextHex: messages.get(name).plaintextHex });
const dup = { status: 'duplicate' };
const err = (error) => ({ error });
const scenarios = [];
const scenario = (name, description, group, receiver, steps) => scenarios.push({ name, description, group, receiver, steps });
const upTo1 = [commitStep('c0', accepted(0)), commitStep('c1', accepted(1))];

scenario('creationCommitIsAccepted', 'A member receives the commit of epoch 0, signed by the one admin device named in the creation record; its own wrap opens', 'plain', 'B', [commitStep('c0', accepted(0))]);
scenario('chainOfEpochs', 'Epochs 0 and 1 apply in order, a repeated commit is ignored, and the commit of epoch 2 that does not list this device removes it', 'plain', 'B', [
  ...upTo1, commitStep('c0', { status: 'ignored' }), commitStep('c1', { status: 'ignored' }), commitStep('c2', err('E_PAL3_GROUP_REMOVED')),
]);
scenario('removedMemberStaysRemoved', 'After the removing commit every further commit is refused', 'plain', 'B', [...upTo1, commitStep('c2', err('E_PAL3_GROUP_REMOVED')), commitStep('c2', err('E_PAL3_GROUP_REMOVED'))]);
scenario('commitAheadWaitsForItsPredecessor', 'The commit of epoch 1 arrives first and waits; when epoch 0 arrives both apply', 'plain', 'B', [
  commitStep('c1', { status: 'pending' }), commitStep('c0', accepted(0)), commitStep('c1', { status: 'ignored' }),
]);
scenario('secondValidCommitForTheEpochIsEquivocation', 'Two valid commits for epoch 0 signed by the one admin: the group is frozen', 'plain', 'B', [
  commitStep('c0', accepted(0)), commitStep('c0Other', err('E_PAL3_GROUP_EQUIVOCATION')), commitStep('c1', err('E_PAL3_GROUP_EQUIVOCATION')),
]);
const rejectedCommit = (name, description, commit, error) => scenario(name, description, commit.startsWith('q') ? 'sequenced' : 'plain', 'B', [commitStep(commit, error ? err(error) : accepted(0))]);
rejectedCommit('wrapDoesNotMatchTheRoot', 'One wrap bit flipped after wrapsRoot was computed: refused before any wrap is opened (item 1)', 'wrapsDoNotMatchRoot', 'E_PAL3_GROUP_COMMIT_INVALID');
rejectedCommit('prevCommitIsNotTheCreationHash', 'Epoch 0 must name the hash of the creation record (item 2)', 'prevCommitIsNotTheCreationHash', 'E_PAL3_GROUP_EPOCH');
rejectedCommit('signerIsNotAnAdmin', 'The commit is signed by a device that is not in the admin list (item 3)', 'signedByAMemberThatIsNotAnAdmin', 'E_PAL3_GROUP_COMMIT_INVALID');
rejectedCommit('noAdminSignature', 'A commit carries at least one admin signature', 'noAdminSignature', 'E_PAL3_GROUP_COMMIT_INVALID');
rejectedCommit('issuedSixMinutesAhead', 'issuedAtMs is more than 5 minutes ahead of the receiver clock (item 5)', 'issuedSixMinutesAhead', 'E_PAL3_GROUP_COMMIT_INVALID');
rejectedCommit('issuedExactlyFiveMinutesAhead', 'issuedAtMs exactly 5 minutes ahead is still accepted', 'issuedExactlyFiveMinutesAhead', null);
rejectedCommit('membersNotSorted', 'The member list is not in ascending byte order (item 1)', 'membersNotSorted', 'E_PAL3_GROUP_COMMIT_INVALID');
rejectedCommit('ownWrapDoesNotOpen', 'The wrap of this device is sealed to another key: it does not open (item 6)', 'ownWrapIsForAnotherKey', 'E_PAL3_GROUP_COMMIT_INVALID');
rejectedCommit('wrapOfTheWrongLength', 'A wrap of 1615 bytes (item 1)', 'wrapOneByteShort', 'E_PAL3_GROUP_COMMIT_INVALID');
rejectedCommit('twoAdminsWithoutSequencer', 'A group without a sequencer has exactly one admin device (19.1)', 'twoAdminsWithoutSequencer', 'E_PAL3_GROUP_COMMIT_INVALID');
rejectedCommit('sequencedCommitIsAccepted', 'With a sequencer the commit carries an admin signature and the sequencer signature over groupId, epoch and commitHash', 'q0', null);
rejectedCommit('sequencerSignatureIsRequired', 'A group with a sequencer refuses a commit without its signature', 'q0NoSequencerSignature', 'E_PAL3_GROUP_COMMIT_INVALID');
rejectedCommit('sequencerSignatureByAnAdmin', 'An admin signs in the place of the sequencer', 'q0SequencerSignatureByAnAdmin', 'E_PAL3_GROUP_COMMIT_INVALID');
rejectedCommit('sequencerSignatureOverAnotherCommit', 'The sequencer signature covers the hash of another commit', 'q0SequencerSignatureOverAnotherCommit', 'E_PAL3_DEVICE_SIG_INVALID');

const A0 = m(P.A, 0); const A1 = m(P.A, 1); const A2 = m(P.A, 2);
scenario('messagesInOrder', 'Three messages of one sender in order, then a repeat of the second', 'plain', 'B', [...upTo1, msgStep(A0, delivered(A0)), msgStep(A1, delivered(A1)), msgStep(A2, delivered(A2)), msgStep(A1, dup)]);
scenario('messagesOutOfOrderUseSkippedKeys', 'n = 2 arrives first, then 0 and 1 from the stored keys; repeats are duplicates', 'plain', 'B', [
  ...upTo1, msgStep(A2, delivered(A2)), msgStep(A0, delivered(A0)), msgStep(A1, delivered(A1)), msgStep(A1, dup), msgStep(A0, dup),
]);
scenario('sendersHaveIndependentChains', 'Three senders in epoch 1 each start at n = 0', 'plain', 'B', [...upTo1, msgStep(A0, delivered(A0)), msgStep(m(P.C, 0), delivered(m(P.C, 0))), msgStep(m(P.D, 0), delivered(m(P.D, 0)))]);
scenario('wrongCiphertextLeavesTheChainUntouched', 'A correctly signed message whose ciphertext does not open is refused; the genuine message n = 0 still opens afterwards', 'plain', 'B', [
  ...upTo1, msgStep('badCiphertext', err('E_PAL3_GROUP_AUTH_FAILED')), msgStep(A0, delivered(A0)),
]);
scenario('secondCiphertextForTheSameNIsEquivocation', 'Two different ciphertexts for one (sender, epoch, n)', 'plain', 'B', [...upTo1, msgStep(A0, delivered(A0)), msgStep('secondCiphertextForTheSameN', err('E_PAL3_GROUP_EQUIVOCATION'))]);
scenario('nMayBeAThousandAhead', 'n = 1000 with nothing received yet is accepted (999 intermediate keys... 1000 keys are kept)', 'plain', 'B', [...upTo1, msgStep(m(P.A, 1000), delivered(m(P.A, 1000))), msgStep(A0, delivered(A0))]);
scenario('nMoreThanAThousandAheadIsRefused', 'n = 1001 with nothing received yet is refused before the signature is checked (item 4)', 'plain', 'B', [...upTo1, msgStep(m(P.A, 1001), err('E_PAL3_GROUP_MSG_INVALID'))]);
scenario('senderIsNotAMember', 'The sender is not in the member list of the epoch (item 2)', 'plain', 'B', [...upTo1, msgStep('senderIsNotAMember', err('E_PAL3_GROUP_NOT_MEMBER'))]);
scenario('messageNamesAnotherCommit', 'The commit field is not the hash of the commit of its epoch (item 3)', 'plain', 'B', [...upTo1, msgStep('namesTheCommitOfAnotherEpoch', err('E_PAL3_GROUP_COMMIT_MISMATCH'))]);
scenario('signerIsNotTheSender', 'Member C signs a message that names A as sender (item 5)', 'plain', 'B', [...upTo1, msgStep('signedByAnotherMember', err('E_PAL3_GROUP_SENDER_MISMATCH'))]);
scenario('epochIsNotHeld', 'A message of an epoch the receiver never held (item 1)', 'plain', 'B', [...upTo1, msgStep('epochNotHeld', err('E_PAL3_GROUP_EPOCH'))]);
scenario('signatureOfAnotherMessage', 'The signature belongs to another message body', 'plain', 'B', [...upTo1, msgStep('signatureOfAnotherMessage', err('E_PAL3_DEVICE_SIG_INVALID'))]);
scenario('previousEpochStaysOpenForFiveMinutes', 'After epoch 2 applies, messages of epoch 1 are still read for 5 minutes and not after', 'plain', 'A', [
  ...upTo1, msgStep(m(P.C, 0), delivered(m(P.C, 0))), commitStep('c2', accepted(2)),
  msgStep(m(P.C, 1), delivered(m(P.C, 1)), { nowMs: NOW + FIVE_MIN }),
  msgStep(m(P.C, 2), err('E_PAL3_GROUP_EPOCH'), { nowMs: NOW + FIVE_MIN + 1 }),
]);

// ---- cross-check against Pal3GroupState of @hn2/protocol/pal3
function replay(sc) {
  const grp = groups[sc.group];
  const me = P[sc.receiver];
  const t = { now: NOW };
  const st = new core.Pal3GroupState({
    ...core.memoryNextNStore(),
    creation: { groupId: grp.groupId, creationHash: grp.creationHash, admins: grp.admins, sequencer: grp.sequencer },
    ownMember: me.member, ownKemSecretKey: me.k.seed, knownCertificates: new Map(Object.values(P).map((p) => [hex(p.certHash), p.cert])), now: () => t.now,
  });
  return sc.steps.map((s) => {
    if (s.nowMs !== undefined) t.now = s.nowMs;
    try {
      if (s.op === 'commit') {
        const c = commits.get(s.commit);
        const r = st.receiveCommit({ body: c.body, wraps: c.wraps, adminSigs: c.adminSigs, sequencerSig: c.sequencerSig });
        return r.status === 'accepted' ? { status: r.status, epoch: String(r.epoch) } : { status: r.status };
      }
      const r = st.receiveMessage(Buffer.from(messages.get(s.message).wireHex, 'hex'));
      return r.status === 'accepted' ? { status: r.status, plaintextHex: hex(r.plaintext) } : { status: r.status };
    } catch (e) {
      return { error: e.code ?? e.message };
    }
  });
}
for (const sc of scenarios) {
  const actual = replay(sc);
  sc.steps.forEach((s, i) => {
    if (JSON.stringify(actual[i]) !== JSON.stringify(s.expected)) throw new Error(`${sc.name} step ${i} (${s.commit ?? s.message}): expected ${JSON.stringify(s.expected)}, pal-core gave ${JSON.stringify(actual[i])}`);
  });
}

g.writeJson({
  specVersion: '0.8.1',
  section: '19',
  description: 'groupkey.v1: commits with a SHA-384 Merkle root over the wraps, device_signed admin and sequencer signatures, sender chains, group_msg, and the receiver rules of 19.3 and 19.5.',
  generatedBy: 'bin/generate-v0.8-groupkey-vectors.mjs',
  limits: {
    maxMembers: 1024, maxAdmins: 16, wrapBytes: 1616, maxCommitBytes: 2097152, maxPlaintextBytes: 65536, maxMessageBytes: 81920, maxClockAheadMs: FIVE_MIN, oldEpochWindowMs: FIVE_MIN, maxSkippedKeys: 1000, maxAhead: 1000,
  },
  nowMs: NOW,
  groups: groupsDoc,
  principals: principalsDoc,
  merkle,
  commits: commitList,
  messages: messageList,
  scenarios,
});

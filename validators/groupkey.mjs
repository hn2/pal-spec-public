// Validator of the groupkey.v1 vectors (spec 19, Draft 0.8.1). Independent of pal-core: node:crypto through cnsa2.mjs and the PAL-CBOR codec of validators/objects.mjs.
// It recomputes the Merkle trees, commit hashes, wrap AADs, sender chains and message ciphertexts from the vector fields, and runs its own receiver of 19.3 and 19.5
// over the committed bytes; every scenario step must end the way the vector says.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as c2 from '../cnsa2.mjs';
import { encodePalCbor, decodePalCbor } from './objects.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const vectorFile = (name) => JSON.parse(readFileSync(join(root, 'test-vectors', 'v3', name), 'utf8'));
const unhex = (h) => Buffer.from(h, 'hex');
const hex = (b) => Buffer.from(b).toString('hex');
const ascii = (s) => Buffer.from(s, 'ascii');
const failer = (label) => (m) => { throw new Error(`${label}: ${m}`); };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(Number(n)); return b; };
const eq = (a, b) => Buffer.isBuffer(a) && Buffer.isBuffer(b) && a.equals(b);
const code = (c, text = c) => Object.assign(new Error(`${c}: ${text}`), { code: c });

const WRAP = 1616;
const FIVE_MIN = 300_000;
const MAX_AHEAD = 1000;
const MAX_KEYS = 1000;

// ---- 19.3: SHA-384 Merkle tree over the wraps
const leaf = (w) => c2.sha384(Buffer.from([0]), w);
const node = (l, r) => c2.sha384(Buffer.from([1]), l, r);
const up = (level) => { const out = []; for (let i = 0; i < level.length; i += 2) out.push(i + 1 < level.length ? node(level[i], level[i + 1]) : level[i]); return out; };
function merkleRoot(wraps) { let l = wraps.map(leaf); while (l.length > 1) l = up(l); return l[0]; }
function merklePath(wraps, index) {
  let l = wraps.map(leaf); let i = index; const path = [];
  while (l.length > 1) { if ((i ^ 1) < l.length) path.push(l[i ^ 1]); i >>= 1; l = up(l); }
  return path;
}
function pathLength(index, count) { let i = index; let n = count; let len = 0; while (n > 1) { if ((i ^ 1) < n) len++; i >>= 1; n = (n + 1) >> 1; } return len; }
function rootFromPath(w, index, count, path) {
  if (path.length !== pathLength(index, count)) return null;
  let h = leaf(w); let i = index; let n = count; let p = 0;
  while (n > 1) { if ((i ^ 1) < n) { h = (i & 1) ? node(path[p], h) : node(h, path[p]); p++; } i >>= 1; n = (n + 1) >> 1; }
  return h;
}

// ---- A.1 TLV and A.5 device_signed with a device certificate
function tlv(buf) {
  const m = new Map(); let off = 0; let prev = -1;
  while (off < buf.length) {
    if (off + 6 > buf.length) throw code('E_PAL3_DEVICE_SIG_INVALID', 'tlv');
    const tag = buf.readUInt16BE(off); const len = buf.readUInt32BE(off + 2);
    if (tag <= prev || off + 6 + len > buf.length) throw code('E_PAL3_DEVICE_SIG_INVALID', 'tlv');
    m.set(tag, buf.subarray(off + 6, off + 6 + len)); prev = tag; off += 6 + len;
  }
  return m;
}
function verifyDeviceSigned(signed, context, body, known, nowMs) {
  const bad = (t) => code('E_PAL3_DEVICE_SIG_INVALID', t);
  const f = tlv(signed);
  const certHash = f.get(1); const sig = f.get(4);
  if (!certHash || certHash.length !== 48 || !sig || sig.length !== 4627) throw bad('fields');
  const cert = f.get(2) ?? known.get(hex(certHash));
  if (!cert) throw code('E_PAL3_DEVICE_CERT_UNKNOWN');
  if (!eq(c2.sha384(cert), certHash)) throw bad('certificate hash');
  const cf = tlv(cert);
  const certSig = cf.get(10);
  const certBody = Buffer.concat([...cf].filter(([t]) => t !== 10).map(([t, val]) => { const h = Buffer.alloc(6); h.writeUInt16BE(t); h.writeUInt32BE(val.length, 2); return Buffer.concat([h, val]); }));
  if (!c2.verifySignedObject({ body: certBody, sig: certSig, publicKey: cf.get(3), prefix: 'pal3-devcert-v1' })) throw code('E_PAL3_CERT_INVALID');
  if (nowMs < Number(cf.get(7).readBigUInt64BE()) || nowMs >= Number(cf.get(8).readBigUInt64BE())) throw code('E_PAL3_CERT_EXPIRED');
  const signedBytes = Buffer.concat([Buffer.from([context.length]), ascii(context), body]);
  if (!c2.verifySignedObject({ body: signedBytes, sig, publicKey: cf.get(6), prefix: 'pal3-devsig-v1' })) throw bad('signature');
  return { identityDigest: c2.identityDigest(cf.get(3)), deviceId: cf.get(4) };
}

// ---- 19.3 and 19.5 receiver
class Member {
  constructor(v, groupName, receiver) {
    const g = v.groups[groupName];
    this.v = v;
    this.groupId = unhex(g.groupIdHex);
    this.creation = { hash: unhex(g.creationHashHex), admins: g.creationAdminsHex.map(unhex), sequencer: g.creationSequencerHex ? unhex(g.creationSequencerHex) : null };
    this.me = v.principals[receiver];
    this.known = new Map(Object.values(v.principals).map((p) => [hex(c2.sha384(unhex(p.certHex))), unhex(p.certHex)]));
    this.chain = []; this.pending = new Map(); this.frozen = false; this.removed = false;
  }

  authority(epoch) { return epoch === 0 ? this.creation : { admins: this.chain[epoch - 1].admins, sequencer: this.chain[epoch - 1].sequencer }; }

  parse(c) {
    const bad = (t) => code('E_PAL3_GROUP_COMMIT_INVALID', t);
    let m;
    try { m = decodePalCbor(c.body); } catch { throw bad('not PAL-CBOR'); }
    const keys = Object.keys(m);
    const allowed = ['v', 'groupId', 'epoch', 'prevCommit', 'admins', 'sequencer', 'members', 'wrapsRoot', 'issuedAtMs'];
    if (keys.some((k) => !allowed.includes(k)) || ['v', 'groupId', 'epoch', 'prevCommit', 'admins', 'members', 'wrapsRoot', 'issuedAtMs'].some((k) => !(k in m))) throw bad('fields');
    if (m.v !== 1 || typeof m.epoch !== 'bigint' || typeof m.issuedAtMs !== 'bigint') throw bad('types');
    for (const k of ['groupId', 'prevCommit', 'wrapsRoot']) if (!Buffer.isBuffer(m[k]) || m[k].length !== 48) throw bad(k);
    if ('sequencer' in m && (!Buffer.isBuffer(m.sequencer) || m.sequencer.length !== 48)) throw bad('sequencer');
    const list = (l, max) => Array.isArray(l) && l.length >= 1 && l.length <= max && l.every((x, i) => Buffer.isBuffer(x) && x.length === 64 && (i === 0 || Buffer.compare(l[i - 1], x) < 0));
    if (!list(m.admins, 16) || !list(m.members, 1024)) throw bad('device lists');
    if (!('sequencer' in m) && m.admins.length !== 1) throw bad('one admin without a sequencer');
    if (!encodePalCbor(m).equals(c.body)) throw bad('not canonical');
    if (!eq(m.groupId, this.groupId)) throw bad('another group');
    if (!c.adminSigs.length || c.adminSigs.length > 16) throw bad('admin signatures');
    if (!Array.isArray(c.wraps) || c.wraps.length !== m.members.length || c.wraps.some((w) => w.length !== WRAP)) throw bad('wraps');
    if (!eq(merkleRoot(c.wraps), m.wrapsRoot)) throw bad('wraps do not hash to wrapsRoot');
    return { ...m, epoch: Number(m.epoch), sequencer: m.sequencer ?? null, hash: c2.sha384(ascii('pal3-grp-commit-v1'), c.body) };
  }

  signatures(c, p, nowMs) {
    const auth = this.authority(p.epoch);
    const adminIdentities = auth.admins.map((a) => hex(a.subarray(0, 48)));
    const signers = new Set();
    for (const sig of c.adminSigs) {
      const r = verifyDeviceSigned(sig, 'pal3-grp-commit-v1', c.body, this.known, nowMs);
      const device = Buffer.concat([r.identityDigest, r.deviceId]);
      if (!adminIdentities.includes(hex(r.identityDigest)) || !auth.admins.some((a) => eq(a, device))) throw code('E_PAL3_GROUP_COMMIT_INVALID', 'signer is not an admin device');
      signers.add(hex(device));
    }
    const changes = !(auth.sequencer === null ? p.sequencer === null : p.sequencer !== null && eq(auth.sequencer, p.sequencer));
    if (changes) {
      if (signers.size * 2 <= auth.admins.length) throw code('E_PAL3_GROUP_COMMIT_INVALID', 'a sequencer change needs more than half of the admins');
    } else if (auth.sequencer) {
      if (!c.sequencerSig) throw code('E_PAL3_GROUP_COMMIT_INVALID', 'sequencerSig is required');
      const r = verifyDeviceSigned(c.sequencerSig, 'pal3-grp-seq-v1', Buffer.concat([this.groupId, u64(p.epoch), p.hash]), this.known, nowMs);
      if (!eq(r.identityDigest, auth.sequencer)) throw code('E_PAL3_GROUP_COMMIT_INVALID', 'sequencerSig is not by the sequencer');
    }
  }

  commit(c, nowMs) {
    if (this.removed) throw code('E_PAL3_GROUP_REMOVED');
    if (this.frozen) throw code('E_PAL3_GROUP_EQUIVOCATION');
    for (const e of this.chain) if (e.endedAtMs !== null && nowMs > e.endedAtMs + FIVE_MIN) e.secret = null;
    const p = this.parse(c);
    if (p.epoch > this.chain.length) { this.pending.set(p.epoch, { c, p }); return { status: 'pending' }; }
    if (p.epoch < this.chain.length) {
      if (eq(this.chain[p.epoch].hash, p.hash)) return { status: 'ignored' };
      if (!eq(p.prevCommit, p.epoch === 0 ? this.creation.hash : this.chain[p.epoch - 1].hash)) throw code('E_PAL3_GROUP_EPOCH');
      this.signatures(c, p, nowMs);
      this.frozen = true;
      throw code('E_PAL3_GROUP_EQUIVOCATION');
    }
    if (!eq(p.prevCommit, p.epoch === 0 ? this.creation.hash : this.chain[p.epoch - 1].hash)) throw code('E_PAL3_GROUP_EPOCH');
    this.signatures(c, p, nowMs);
    if (p.issuedAtMs > BigInt(nowMs + FIVE_MIN)) throw code('E_PAL3_GROUP_COMMIT_INVALID', 'issuedAtMs is more than 5 minutes ahead');
    const own = unhex(this.me.memberHex);
    const idx = p.members.findIndex((m) => eq(m, own));
    if (idx < 0) { this.removed = true; throw code('E_PAL3_GROUP_REMOVED'); }
    let secret;
    try {
      secret = c2.sealOpen(unhex(this.me.mlkemSeedHex), c.wraps[idx], Buffer.concat([ascii('pal3-grp-wrap-v1'), this.groupId, u64(p.epoch), p.prevCommit, own]));
    } catch { throw code('E_PAL3_GROUP_COMMIT_INVALID', 'own wrap does not open'); }
    if (!secret || secret.length !== 32) throw code('E_PAL3_GROUP_COMMIT_INVALID', 'own wrap does not open');
    if (this.chain.length) this.chain.at(-1).endedAtMs = nowMs;
    this.chain.push({ epoch: p.epoch, hash: p.hash, members: p.members, admins: p.admins, sequencer: p.sequencer, secret, endedAtMs: null, recv: new Map() });
    const drained = this.pending.get(this.chain.length);
    if (drained) { this.pending.delete(this.chain.length); try { this.commit(drained.c, nowMs); } catch { /* a pending commit that fails is dropped */ } }
    return { status: 'accepted', epoch: String(p.epoch) };
  }

  message(wire, nowMs) {
    if (this.removed) throw code('E_PAL3_GROUP_REMOVED');
    const bad = (t) => code('E_PAL3_GROUP_MSG_INVALID', t);
    let outer; let m;
    try { outer = decodePalCbor(wire); m = decodePalCbor(outer.body); } catch { throw bad('not PAL-CBOR'); }
    if (Object.keys(outer).length !== 2 || !Buffer.isBuffer(outer.sig) || Object.keys(m).sort().join() !== 'commit,ct,epoch,groupId,n,sender,v' || m.v !== 1) throw bad('fields');
    if (typeof m.epoch !== 'bigint' || typeof m.n !== 'bigint' || m.n > 0xfffffffen) throw bad('numbers');
    if (!eq(m.groupId, this.groupId) || m.sender.length !== 64 || m.commit.length !== 48 || m.ct.length < 16 || m.ct.length > 65536 + 16) throw bad('sizes');
    const cur = this.chain.at(-1);
    const entry = this.chain[Number(m.epoch)];
    // 1
    if (!entry || !entry.secret || !(entry === cur || (entry.endedAtMs !== null && nowMs <= entry.endedAtMs + FIVE_MIN))) throw code('E_PAL3_GROUP_EPOCH');
    // 2
    if (!entry.members.some((x) => eq(x, m.sender)) || !cur.members.some((x) => eq(x, m.sender))) throw code('E_PAL3_GROUP_NOT_MEMBER');
    // 3
    if (!eq(entry.hash, m.commit)) throw code('E_PAL3_GROUP_COMMIT_MISMATCH');
    const key = hex(m.sender);
    let r = entry.recv.get(key);
    if (!r) {
      r = { chain: c2.hkdfExpand384(c2.hkdfExtract384(this.groupId, entry.secret), Buffer.concat([ascii('pal3-grp-sender-v1'), u64(m.epoch), m.sender]), 32), nextN: 0n, skipped: new Map(), digests: new Map() };
      entry.recv.set(key, r);
    }
    // 4
    if (m.n > r.nextN + BigInt(MAX_AHEAD)) throw bad('n is too far ahead');
    const ctHash = c2.sha384(m.ct);
    if (r.digests.has(m.n) && eq(r.digests.get(m.n), ctHash)) return { status: 'duplicate' };
    // 5
    const s = verifyDeviceSigned(outer.sig, 'pal3-grp-msg-v1', outer.body, this.known, nowMs);
    if (!eq(s.identityDigest, m.sender.subarray(0, 48)) || !eq(s.deviceId, m.sender.subarray(48))) throw code('E_PAL3_GROUP_SENDER_MISMATCH');
    // 6
    if (r.digests.has(m.n)) throw code('E_PAL3_GROUP_EQUIVOCATION');
    // 7
    let chain = r.chain; const fresh = []; let msgKey; let nonce; let next = null;
    const step = (ch) => { const kn = c2.hkdfExpand384(ch, ascii('pal3-grp-msg-v1'), 44); return { key: kn.subarray(0, 32), nonce: kn.subarray(32), next: c2.hkdfExpand384(ch, ascii('pal3-grp-chain-v1'), 32) }; };
    if (m.n >= r.nextN) {
      for (let i = r.nextN; i < m.n; i++) { const d = step(chain); fresh.push([i, d]); chain = d.next; }
      const d = step(chain); msgKey = d.key; nonce = d.nonce; next = d.next;
    } else {
      const k = r.skipped.get(m.n);
      if (!k) throw code('E_PAL3_GROUP_AUTH_FAILED');
      msgKey = k.key; nonce = k.nonce;
    }
    const aad = c2.sha384(ascii('pal3-grp-msg-v1'), this.groupId, u64(m.epoch), m.commit, m.sender, u32(m.n));
    let plaintext;
    try { plaintext = c2.aesGcmOpen(msgKey, nonce, m.ct, aad); } catch { throw code('E_PAL3_GROUP_AUTH_FAILED'); }
    if (!plaintext) throw code('E_PAL3_GROUP_AUTH_FAILED');
    if (next) { r.chain = next; r.nextN = m.n + 1n; for (const [i, d] of fresh) r.skipped.set(i, d); } else r.skipped.delete(m.n);
    while (r.skipped.size > MAX_KEYS) r.skipped.delete(r.skipped.keys().next().value);
    r.digests.set(m.n, ctHash);
    return { status: 'accepted', plaintextHex: hex(plaintext) };
  }
}

export function runGroupkeyValidation(v = vectorFile('pal3-v0.8-groupkey-vectors.json')) {
  const fail = failer('groupkey vectors');
  const lim = v.limits;
  if (lim.wrapBytes !== WRAP || lim.maxMembers !== 1024 || lim.maxAdmins !== 16 || lim.maxClockAheadMs !== FIVE_MIN || lim.oldEpochWindowMs !== FIVE_MIN || lim.maxSkippedKeys !== MAX_KEYS || lim.maxAhead !== MAX_AHEAD) fail('limits');

  // principals: identity digest, member, certificate and device encryption key
  for (const [name, p] of Object.entries(v.principals)) {
    const pk = unhex(p.identityPkHex);
    if (hex(c2.identityDigest(pk)) !== p.identityDigestHex) fail(`${name}: identity digest`);
    if (p.memberHex !== p.identityDigestHex + p.deviceIdHex) fail(`${name}: member is digest || device id`);
    const cf = tlv(unhex(p.certHex));
    if (hex(cf.get(4)) !== p.deviceIdHex || hex(cf.get(6)) !== p.devicePkHex || hex(cf.get(0xc010)) !== p.mlkemEncapsulationKeyHex) fail(`${name}: certificate fields`);
    if (hex(c2.kemPublicKey(unhex(p.mlkemSeedHex))) !== p.mlkemEncapsulationKeyHex) fail(`${name}: ML-KEM key does not follow from its seed`);
  }

  // Merkle trees
  let paths = 0;
  for (const t of v.merkle) {
    const wraps = t.wrapsHex.map(unhex);
    if (hex(merkleRoot(wraps)) !== t.rootHex) fail(`${t.name}: root`);
    for (const p of t.paths) {
      const path = p.pathHex.map(unhex);
      if (hex(Buffer.concat(merklePath(wraps, p.index))) !== hex(Buffer.concat(path))) fail(`${t.name}: path ${p.index}`);
      if (path.length !== pathLength(p.index, wraps.length)) fail(`${t.name}: path length ${p.index}`);
      if (!eq(rootFromPath(wraps[p.index], p.index, wraps.length, path), merkleRoot(wraps))) fail(`${t.name}: inclusion ${p.index}`);
      if (path.length && rootFromPath(wraps[p.index], p.index, wraps.length, [...path, path[0]]) !== null) fail(`${t.name}: a path of the wrong length must not verify`);
      paths++;
    }
  }

  // commits: hash, root, wrap AAD
  const commits = new Map();
  for (const c of v.commits) {
    const g = v.groups[c.group];
    const body = unhex(c.bodyHex);
    const wraps = c.wrapsHex.map(unhex);
    if (hex(c2.sha384(ascii('pal3-grp-commit-v1'), body)) !== c.commitHashHex) fail(`${c.name}: commitHash`);
    const m = decodePalCbor(body);
    if (hex(m.groupId) !== g.groupIdHex || String(m.epoch) !== c.epoch || hex(m.prevCommit) !== c.prevCommitHex || hex(m.wrapsRoot) !== c.wrapsRootHex) fail(`${c.name}: body fields`);
    if (m.members.map(hex).join() !== c.membersHex.join()) fail(`${c.name}: members`);
    c.membersHex.forEach((mem, i) => {
      const aad = Buffer.concat([ascii('pal3-grp-wrap-v1'), unhex(g.groupIdHex), u64(m.epoch), m.prevCommit, unhex(mem)]);
      if (hex(aad) !== c.wrapAadHex[i]) fail(`${c.name}: wrap AAD ${i}`);
    });
    if (wraps.length !== c.membersHex.length) fail(`${c.name}: one wrap per member`);
    commits.set(c.name, c);
  }

  // messages: chain, key, nonce, AAD and ciphertext follow from the epoch secret
  for (const x of v.messages) {
    const c = commits.get(x.derivedFromCommit);
    const g = v.groups[x.group];
    const body = decodePalCbor(unhex(x.bodyHex));
    const sender = body.sender;
    const chain0 = c2.hkdfExpand384(c2.hkdfExtract384(unhex(g.groupIdHex), unhex(c.epochSecretHex)), Buffer.concat([ascii('pal3-grp-sender-v1'), u64(body.epoch), sender]), 32);
    if (hex(chain0) !== x.senderChain0Hex) fail(`${x.name}: chain_0`);
    let ch = chain0;
    for (let i = 0; i < Number(body.n); i++) ch = c2.hkdfExpand384(ch, ascii('pal3-grp-chain-v1'), 32);
    const kn = c2.hkdfExpand384(ch, ascii('pal3-grp-msg-v1'), 44);
    if (hex(kn.subarray(0, 32)) !== x.keyHex || hex(kn.subarray(32)) !== x.nonceHex) fail(`${x.name}: key and nonce`);
    const aad = c2.sha384(ascii('pal3-grp-msg-v1'), unhex(g.groupIdHex), u64(body.epoch), body.commit, sender, u32(body.n));
    if (hex(aad) !== x.aadHex) fail(`${x.name}: AAD`);
    if (hex(body.ct) !== x.ctHex) fail(`${x.name}: ciphertext field`);
    const expected = c2.aesGcmSeal(kn.subarray(0, 32), kn.subarray(32), unhex(x.plaintextHex), aad);
    if (x.tamperedCiphertext ? eq(expected, body.ct) : !eq(expected, body.ct)) fail(`${x.name}: ciphertext`);
  }

  // scenarios
  const byCommit = new Map(v.commits.map((c) => [c.name, { body: unhex(c.bodyHex), wraps: c.wrapsHex.map(unhex), adminSigs: c.adminSigsHex.map(unhex), sequencerSig: c.sequencerSigHex ? unhex(c.sequencerSigHex) : null }]));
  const byMessage = new Map(v.messages.map((x) => [x.name, unhex(x.wireHex)]));
  let steps = 0; let accepted = 0; let errors = 0;
  for (const s of v.scenarios) {
    const st = new Member(v, s.group, s.receiver);
    let nowMs = v.nowMs;
    s.steps.forEach((e, i) => {
      if (e.nowMs !== undefined) nowMs = e.nowMs;
      let got;
      try {
        if (e.op === 'commit') got = st.commit(byCommit.get(e.commit), nowMs);
        else got = st.message(byMessage.get(e.message), nowMs);
      } catch (err) {
        if (!err.code) throw err;
        got = { error: err.code };
      }
      if (JSON.stringify(got) !== JSON.stringify(e.expected)) fail(`${s.name}: step ${i} expected ${JSON.stringify(e.expected)}, got ${JSON.stringify(got)}`);
      steps++;
      if (got.error) errors++; else if (got.status === 'accepted') accepted++;
    });
  }
  const names = new Set(v.scenarios.map((s) => s.name));
  for (const n of ['creationCommitIsAccepted', 'chainOfEpochs', 'commitAheadWaitsForItsPredecessor', 'secondValidCommitForTheEpochIsEquivocation', 'wrapDoesNotMatchTheRoot', 'signerIsNotAnAdmin',
    'sequencedCommitIsAccepted', 'sequencerSignatureIsRequired', 'messagesOutOfOrderUseSkippedKeys', 'wrongCiphertextLeavesTheChainUntouched', 'secondCiphertextForTheSameNIsEquivocation',
    'nMayBeAThousandAhead', 'nMoreThanAThousandAheadIsRefused', 'previousEpochStaysOpenForFiveMinutes']) {
    if (!names.has(n)) fail(`no scenario ${n}`);
  }
  return { ok: true, merkle: v.merkle.length, paths, commits: v.commits.length, messages: v.messages.length, scenarios: v.scenarios.length, steps, accepted, errors };
}

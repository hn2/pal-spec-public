// Validators for the identity, primitive, prekey, pair-rendezvous, private-share and hardening vectors of Draft 0.7.
// Written from the specification text with node:crypto only (through cnsa2.mjs): no pal-core, no @noble.
import { readFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  SIZES, sha384, hmac384, hkdf384, hkdfExpand384, aesGcmSeal, aesGcmOpen, dsaVerify, kemEncapsulate, kemModulusCheck, kemPublicKey,
  kemDecapsulate, sealKey, sealOpen, seal, identityDigest, identityFromSeed,
} from '../cnsa2.mjs';
import { checkDeviceCert, checkRevocationStatement } from './objects.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const vectorFile = (name) => JSON.parse(readFileSync(join(root, 'test-vectors', 'v3', name), 'utf8'));
const hex = (b) => Buffer.from(b).toString('hex');
const unhex = (h) => Buffer.from(h, 'hex');
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const failer = (label) => (m) => { throw new Error(`${label}: ${m}`); };

// PAL-CBOR (A.3) decoder: strict, with the caps of A.3. Maps decode to plain objects, bigint for type 0x04.
export function decodePalCbor(input) {
  const buf = Buffer.from(input);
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
      case 0x03: { need(8); const v = Number(buf.readBigInt64BE(off)); off += 8; return v; }
      case 0x04: { need(8); const v = buf.readBigUInt64BE(off); off += 8; return v; }
      case 0x05: {
        need(8); const v = buf.readDoubleBE(off); off += 8;
        if (!Number.isFinite(v) || Number.isInteger(v)) throw new Error('E_PAL3_MALFORMED_BODY: a float is a finite non-integer (A.3)');
        return v;
      }
      case 0x06: { need(4); const n = buf.readUInt32BE(off); off += 4; need(n); const v = Buffer.from(buf.subarray(off, off + n)); off += n; return v; }
      case 0x07: { need(4); const n = buf.readUInt32BE(off); off += 4; need(n); const v = buf.subarray(off, off + n).toString('utf8'); off += n; return v; }
      case 0x08: { need(4); const n = buf.readUInt32BE(off); off += 4; if (n > 4096) throw new Error('E_PAL3_MALFORMED_BODY: array too large'); const a = []; for (let i = 0; i < n; i++) a.push(walk(depth + 1)); return a; }
      case 0x09: {
        need(4); const n = buf.readUInt32BE(off); off += 4;
        if (n > 4096) throw new Error('E_PAL3_MALFORMED_BODY: map too large');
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
  const v = walk(0);
  if (off !== buf.length) throw new Error('E_PAL3_MALFORMED_BODY: trailing bytes');
  return v;
}
const isMap = (v) => v !== null && typeof v === 'object' && !Array.isArray(v) && !Buffer.isBuffer(v);
const hasExactKeys = (m, keys) => Object.keys(m).length === keys.length && keys.every((k) => k in m);

// Deterministic TLV (A.1): u16be tag, u32be length, value; tags strictly ascending.
function decodeTlv(buf) {
  const map = new Map();
  let off = 0;
  let prev = -1;
  while (off < buf.length) {
    if (off + 6 > buf.length) throw new Error('truncated TLV header');
    const tag = buf.readUInt16BE(off);
    const len = buf.readUInt32BE(off + 2);
    if (tag <= prev || off + 6 + len > buf.length) throw new Error('malformed TLV');
    map.set(tag, buf.subarray(off + 6, off + 6 + len));
    prev = tag;
    off += 6 + len;
  }
  return map;
}

const BLOCK = 262144;
const pattern = (length, mul = 7, add = 3) => Buffer.from(Array.from({ length }, (_, i) => (i * mul + add) % 251));
const leafHash = (index, block) => { const len = Buffer.alloc(4); len.writeUInt32BE(block.length); return sha384(Buffer.from([0x00]), u64(index), len, block); };
const nodeHash = (level, l, r) => sha384(Buffer.from([0x01, level]), l, r);
export function merkleLevels(data) {
  const leaves = [];
  for (let off = 0; off < data.length; off += BLOCK) leaves.push(leafHash(leaves.length, data.subarray(off, Math.min(off + BLOCK, data.length))));
  const levels = [leaves];
  let cur = leaves;
  for (let level = 1; cur.length > 1; level++) {
    const next = [];
    for (let i = 0; i < cur.length; i += 2) next.push(i + 1 < cur.length ? nodeHash(level, cur[i], cur[i + 1]) : cur[i]);
    levels.push(next);
    cur = next;
  }
  return { leaves, levels, root: leaves.length === 0 ? sha384(Buffer.from([0x02]), u64(0)) : cur[0] };
}

// 14.5 identifiers.
export function runIdentifierValidation(v = vectorFile('pal3-v0.7-identifier-vectors.json')) {
  const fail = failer('identifier vectors');
  const tagged = (domain, ...parts) => sha384(domain, Buffer.alloc(1), ...parts);
  for (const [kind, id] of [['peer', v.peer.identityDigestHex], ['file', v.file.idHex], ['share', v.share.idHex], ['group', v.group.idHex], ['network', v.network.idHex]]) {
    if (!/^[0-9a-f]{96}$/.test(id)) fail(`${kind}: identifier is not 96 lowercase hexadecimal characters`);
  }
  const peer = identityFromSeed(unhex(v.peer.phraseSeedHex));
  if (hex(peer.dsaPk) !== v.peer.mldsa87PkHex) fail('peer: ML-DSA-87 key from the phrase seed');
  if (hex(identityDigest(peer.dsaPk)) !== v.peer.identityDigestHex) fail('peer: identity digest');
  if ('idHex' in v.peer || 'domain' in v.peer) fail('peer: the peer identifier is the identity digest, there is no second peer hash');
  if (hex(sha384(pattern(1000))) !== v.file.idHex) fail('file id');
  if (hex(merkleLevels(pattern(v.share.merkleLength)).root) !== v.share.manifestRootHex || v.share.idHex !== v.share.manifestRootHex) fail('share id');
  if (v.group.domain !== 'pal3-id-group-v1' || v.group.creatorIdentityDigestHex !== v.peer.identityDigestHex) fail('group creator is the identity digest');
  if (hex(tagged(v.group.domain, unhex(v.group.creatorIdentityDigestHex), unhex(v.group.nonceHex), u64(v.group.createdAtMs))) !== v.group.idHex) fail('group id');
  const admin = identityFromSeed(unhex(v.network.adminPhraseSeedHex));
  if (hex(admin.identityDigest) !== v.network.adminIdentityDigestHex) fail('network: admin identity digest');
  if (v.network.domain !== 'pal3-id-network-v2' || hex(tagged(v.network.domain, admin.identityDigest, unhex(v.network.nonceHex), u64(v.network.createdAtMs))) !== v.network.idHex) fail('network id');
  if (v.group.idHex === v.network.idHex) fail('domain separation: group and network ids must differ');
  return { ok: true, version: v.specVersion, kinds: 5 };
}

// 5.4, 5.5, 8.1, 8.2, 15.4 primitives.
export function runPrimitiveValidation(v = vectorFile('pal3-v0.7-primitive-vectors.json')) {
  const fail = failer('primitive vectors');
  for (const c of v.sha384) if (hex(sha384(unhex(c.inputHex))) !== c.outputHex) fail(`sha384 of ${c.inputHex.slice(0, 16)}...`);
  if (hex(sha384(Buffer.alloc(0))) !== '38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b') fail('sha384 empty input');

  // 8.1 Merkle tree.
  for (const c of v.merkle) {
    const { leaves, levels, root: r } = merkleLevels(pattern(c.length));
    if (leaves.map(hex).join() !== c.leavesHex.join()) fail(`merkle ${c.length}: leaves`);
    if (hex(r) !== c.rootHex) fail(`merkle ${c.length}: root`);
    if (`pal3:s3t:${hex(r)}:${c.length}` !== c.contentId) fail(`merkle ${c.length}: content id`);
    for (const p of c.proofs) {
      let node = leaves[p.blockIndex];
      let idx = p.blockIndex;
      let used = 0;
      for (let lvl = 0; lvl < levels.length - 1; lvl++) {
        const sib = idx % 2 === 0 ? idx + 1 : idx - 1;
        if (sib < levels[lvl].length) {
          const s = unhex(p.siblingsHex[used++]);
          node = idx % 2 === 0 ? nodeHash(lvl + 1, node, s) : nodeHash(lvl + 1, s, node);
        }
        idx = Math.floor(idx / 2);
      }
      if (used !== p.siblingsHex.length || hex(node) !== c.rootHex) fail(`merkle ${c.length}: proof for block ${p.blockIndex}`);
    }
  }

  // 5.4 cookie and proof of work.
  const ck = v.cookie;
  const mac = hmac384(unhex(ck.secretHex), `pal3-cookie-v1:${ck.address}:${ck.port}:${ck.connId >>> 0}:${Math.floor(ck.nowMs / 60000)}:${ck.powBits}`).subarray(0, 15);
  const cookie = Buffer.concat([mac, Buffer.from([ck.powBits])]);
  if (hex(cookie) !== ck.expectedCookieHex) fail('cookie');
  const leadingZeros = (d) => { let n = 0; for (const byte of d) { if (byte === 0) { n += 8; continue; } n += Math.clz32(byte) - 24; break; } return n; };
  const hdr = Buffer.alloc(8);
  hdr.writeUInt32BE(ck.connId >>> 0, 0);
  hdr.writeUInt32BE(ck.pow.nonce >>> 0, 4);
  if (leadingZeros(sha384(ck.pow.domain, cookie, hdr)) < ck.pow.bits) fail('proof of work solution');
  if (ck.pow.bits > 16) fail('pow bits above the cap of 16');

  // 5.5 resumption secret and binder.
  const rs = hkdfExpand384(unhex(v.resumption.prkHex), 'pal3-res-v1', 32);
  if (hex(rs) !== v.resumption.resumptionSecretHex) fail('resumption secret');
  const binder = hmac384(hkdfExpand384(rs, 'pal3-binder-v1', 32), sha384(unhex(v.resumption.helloWithoutBinderHex)));
  if (hex(binder) !== v.resumption.binderHex) fail('psk binder');

  // 5.4/5.5 HELLO-level cookie retry of a resuming initiator: each try has its own binder, and the cookie hash leaves tag
  // 0x000A out, so the first try and its retry give the same hash.
  const tlvEntries = (buf) => {
    const out = [];
    for (let off = 0; off < buf.length;) {
      const len = buf.readUInt32BE(off + 2);
      out.push([buf.readUInt16BE(off), buf.subarray(off + 6, off + 6 + len)]);
      off += 6 + len;
    }
    return out;
  };
  const tlvBytes = (entries) => Buffer.concat(entries.flatMap(([t, val]) => {
    const h = Buffer.alloc(6);
    h.writeUInt16BE(t, 0);
    h.writeUInt32BE(val.length, 2);
    return [h, val];
  }));
  const binderKey = hkdfExpand384(rs, 'pal3-binder-v1', 32);
  const withoutCookie = (helloBytes) => {
    const fields = new Map(tlvEntries(helloBytes));
    return tlvBytes([
      ...[...fields].filter(([t]) => t !== 0x0004 && t !== 0x000a && t !== 0x000f),
      [0x0004, Buffer.alloc(0)],
      [0x000f, Buffer.alloc(fields.get(0x000f).length + fields.get(0x0004).length)],
    ].sort((a, b) => a[0] - b[0]));
  };
  const cr = v.helloCookieRetry;
  const tries = [['first try', unhex(cr.firstTryHelloHex), 0], ['retry', unhex(cr.retryHelloHex), 48]];
  for (const [name, h, cookieLen] of tries) {
    const fields = new Map(tlvEntries(h));
    if (h.length !== 2048) fail(`cookie retry ${name}: HELLO is not 2,048 bytes`);
    if (fields.get(0x0004)?.length !== cookieLen || !fields.has(0x0009)) fail(`cookie retry ${name}: cookie or ticket`);
    const unbound = tlvBytes(tlvEntries(h).filter(([t]) => t !== 0x000a));
    if (!hmac384(binderKey, sha384(unbound)).equals(fields.get(0x000a))) fail(`cookie retry ${name}: psk binder`);
    if (hex(withoutCookie(h)) !== cr.helloWithoutCookieHex) fail(`cookie retry ${name}: HELLO without cookie`);
  }
  if (hex(sha384(unhex(cr.helloWithoutCookieHex))) !== cr.cookieHashHex) fail('cookie retry: cookie hash');

  // 8.2 manifest revision rules.
  const decide = (prev, next) => {
    if (!prev) return 'accept';
    const p = BigInt(prev.counter);
    const n = BigInt(next.counter);
    if (n < p) return 'rollback';
    if (n - p > 2n ** 32n) return 'jump';
    if (n === p) {
      if (prev.hashHex === next.hashHex) return 'accept';
      const cmp = Buffer.compare(unhex(next.deviceIdHex), unhex(prev.deviceIdHex));
      if (cmp === 0) return 'equivocation';
      return cmp < 0 ? 'rollback' : 'accept';
    }
    return 'accept';
  };
  for (const c of v.manifestRevision) if (decide(c.prev, c.next) !== c.expected) fail(`manifest revision: ${c.name}`);

  // 15.4 sealed box v2.
  const sb = v.sealedBox;
  const seed = unhex(sb.recipientKemSeedHex);
  const ek = kemPublicKey(seed);
  if (hex(ek) !== sb.recipientKemPublicKeyHex || !kemModulusCheck(ek)) fail('sealed box: recipient key');
  for (const c of sb.positive) {
    const sealed = unhex(c.sealedHex);
    const pt = unhex(c.plaintextHex);
    const aad = unhex(c.aadHex);
    if (sealed.length !== SIZES.sealOverhead + pt.length) fail(`sealed box ${c.name}: length`);
    if (!sealOpen(seed, sealed, aad)?.equals(pt)) fail(`sealed box ${c.name}: does not open`);
    const ct = sealed.subarray(0, SIZES.kemCiphertext);
    const key = sealKey(kemDecapsulate(seed, ct), ct, ek);
    if (!aesGcmSeal(key, Buffer.alloc(12), pt, aad).equals(sealed.subarray(SIZES.kemCiphertext))) fail(`sealed box ${c.name}: AEAD bytes`);
    if (!sealOpen(seed, seal(ek, pt, aad), aad)?.equals(pt)) fail(`sealed box ${c.name}: fresh seal does not open`);
  }
  for (const c of sb.rejected) {
    const sealed = unhex(c.sealedHex);
    const got = sealed.length < SIZES.sealOverhead || sealOpen(seed, sealed, unhex(c.aadHex)) === null ? 'E_PAL3_AEAD_AUTH' : 'accepted';
    if (got !== c.expectedError) fail(`sealed box ${c.name}: expected ${c.expectedError}, got ${got}`);
  }
  for (const needed of ['shorterThanTheOverhead', 'tamperedCiphertext', 'tamperedTag', 'wrongAad']) if (!sb.rejected.some((c) => c.name === needed)) fail(`sealed box: ${needed} is required`);
  return { ok: true, version: v.specVersion, sha384: v.sha384.length, merkle: v.merkle.length, revisions: v.manifestRevision.length, sealed: sb.positive.length, sealedRejected: sb.rejected.length, cookieRetry: tries.length };
}

// 4.5 signed signaling prekeys: a model of the verifier.
const PREKEY_LIFETIME_MS = 14 * 24 * 3600 * 1000;
const PREKEY_SKEW_MS = 5 * 60 * 1000;
function verifyPrekey(signed, devicePk, nowMs) {
  if (signed.length === 0 || signed.length > 16384) return { error: 'E_PAL3_PREKEY_INVALID' };
  let outer;
  let fields;
  try {
    outer = decodePalCbor(signed);
    if (!isMap(outer) || !hasExactKeys(outer, ['pub', 'sigMldsa87']) || !Buffer.isBuffer(outer.pub) || !Buffer.isBuffer(outer.sigMldsa87)) return { error: 'E_PAL3_PREKEY_INVALID' };
    fields = decodeTlv(outer.pub);
  } catch { return { error: 'E_PAL3_PREKEY_INVALID' }; }
  if (fields.size !== 3 || ![2, 3, 4].every((t) => fields.has(t))) return { error: 'E_PAL3_PREKEY_INVALID' };
  const ek = fields.get(2);
  if (ek.length !== SIZES.kemPublicKey || fields.get(3).length !== 8 || fields.get(4).length !== 8) return { error: 'E_PAL3_PREKEY_INVALID' };
  if (!kemModulusCheck(ek)) return { error: 'E_PAL3_KEM_INVALID_KEY' };
  if (!dsaVerify(outer.sigMldsa87, Buffer.concat([Buffer.from('pal3-prekey-v1', 'ascii'), sha384(outer.pub)]), devicePk, 'pal3-prekey-v1')) return { error: 'E_PAL3_PREKEY_AUTH_FAILED' };
  const createdAtMs = Number(fields.get(3).readBigUInt64BE(0));
  const expiresAtMs = Number(fields.get(4).readBigUInt64BE(0));
  if (expiresAtMs - createdAtMs > PREKEY_LIFETIME_MS) return { error: 'E_PAL3_PREKEY_INVALID' };
  if (createdAtMs > nowMs + PREKEY_SKEW_MS) return { error: 'E_PAL3_PREKEY_INVALID' };
  if (expiresAtMs <= nowMs) return { error: 'E_PAL3_PREKEY_EXPIRED' };
  return { ok: true, prekeyIdHex: hex(sha384(outer.pub).subarray(0, 8)), ek, createdAtMs, expiresAtMs };
}
export function runPrekeyValidation(v = vectorFile('pal3-v0.7-prekey-vectors.json')) {
  const fail = failer('prekey vectors (4.5)');
  const devicePk = unhex(v.deviceDsaPublicKeyHex);
  if (devicePk.length !== SIZES.dsaPublicKey) fail('device key length');
  for (const c of v.signedPrekey) {
    const got = verifyPrekey(unhex(c.signedHex), devicePk, c.verifyAtUnixMs);
    if (!got.ok) fail(`${c.name}: ${got.error}`);
    if (got.prekeyIdHex !== c.prekeyIdHex || got.createdAtMs !== c.createdAtMs || got.expiresAtMs !== c.expiresAtMs) fail(`${c.name}: prekey id or times`);
    if (!kemPublicKey(unhex(c.kemSeedHex)).equals(got.ek)) fail(`${c.name}: the encapsulation key is not the one of the seed`);
    if (c.mustVerify !== true) fail(`${c.name}: mustVerify`);
  }
  for (const needed of ['tag0001Present', 'lifetimeOverFourteenDays', 'badSignature', 'ekFailsTheModulusCheck']) if (!v.rejected.some((c) => c.name === needed)) fail(`${needed} is required`);
  for (const c of v.rejected) {
    const got = verifyPrekey(unhex(c.signedHex), devicePk, c.verifyAtUnixMs);
    if (got.error !== c.expectedError) fail(`${c.name}: expected ${c.expectedError}, got ${got.error ?? 'accepted'}`);
  }
  return { ok: true, version: v.specVersion, positive: v.signedPrekey.length, negative: v.rejected.length };
}

// 4 first-contact pair key v2, mailbox locations and inbox locations.
export function runPairRendezvousValidation(v = vectorFile('pal3-v0.7-pair-rendezvous-vectors.json')) {
  const fail = failer('pair rendezvous vectors');
  const ids = {};
  for (const k of ['A', 'B']) {
    const d = v.identities[k];
    const id = identityFromSeed(unhex(d.phraseSeedHex));
    if (hex(id.dsaPk) !== d.mldsa87PkHex || hex(id.identityDigest) !== d.identityDigestHex || hex(id.beaconKey) !== d.beaconKeyHex) fail(`identity ${k}`);
    ids[k] = id;
  }
  const sorted = (x, y) => Buffer.concat([x, y].sort(Buffer.compare));
  const pairKeyOf = (own, other) => hkdf384(sorted(own.beaconKey, other.beaconKey), sorted(own.identityDigest, other.identityDigest), 'pal3-cnsa2-pair-v1', 32);
  const key = pairKeyOf(ids.A, ids.B);
  if (!key.equals(pairKeyOf(ids.B, ids.A))) fail('the pair key is not the same on both sides');
  if (hex(key) !== v.pairKey.keyHex) fail('pair key');
  const third = identityFromSeed(sha384('third party seed').subarray(0, 32));
  if (pairKeyOf(third, ids.B).equals(key) || pairKeyOf(ids.A, third).equals(key)) fail('a third party got the pair key');
  const epoch = (ms, o) => u64(Math.floor(ms / 900000) + o);
  const mailboxKey = hkdfExpand384(key, 'pal3-wan-mailbox-v3', 32);
  for (const [name, recipient] of [['mailboxLocationsToB', ids.B], ['mailboxLocationsToA', ids.A]]) {
    const m = v[name];
    const got = m.epochOffsets.map((o) => hex(hmac384(mailboxKey, recipient.identityDigest, epoch(m.unixTimeMs, o))));
    if (got.join() !== m.locations.join()) fail(name);
  }
  if (v.mailboxLocationsToA.locations.some((l) => v.mailboxLocationsToB.locations.includes(l))) fail('the two directions of a pair share a mailbox location');
  const inbox = v.inboxLocations;
  const inboxKey = hkdf384(ids.B.beaconKey, null, 'pal3-cnsa2-inbox-v1', 32);
  if (hex(inboxKey) !== inbox.inboxKeyHex) fail('inbox key');
  if (inbox.epochOffsets.map((o) => hex(hmac384(inboxKey, ids.B.identityDigest, epoch(inbox.unixTimeMs, o)))).join() !== inbox.locations.join()) fail('inbox locations');
  if (inbox.locations.some((l) => v.mailboxLocationsToB.locations.includes(l))) fail('the inbox location equals a mailbox location');
  // 14.6: chat locations replace the recipient digest with SHA-384("palexplorer-chat-mailbox-v1" || digest).
  const chatRecipient = sha384(Buffer.concat([Buffer.from('palexplorer-chat-mailbox-v1', 'ascii'), ids.B.identityDigest]));
  const chatMailbox = v.chatMailboxLocationsToB;
  const chatInbox = v.chatInboxLocations;
  if (chatMailbox.chatRecipientHex !== hex(chatRecipient) || chatInbox.chatRecipientHex !== hex(chatRecipient)) fail('chat recipient');
  if (chatMailbox.epochOffsets.map((o) => hex(hmac384(mailboxKey, chatRecipient, epoch(chatMailbox.unixTimeMs, o)))).join() !== chatMailbox.locations.join()) fail('chat mailbox locations');
  if (chatInbox.epochOffsets.map((o) => hex(hmac384(inboxKey, chatRecipient, epoch(chatInbox.unixTimeMs, o)))).join() !== chatInbox.locations.join()) fail('chat inbox locations');
  const signaling = [...v.mailboxLocationsToB.locations, ...inbox.locations];
  if ([...chatMailbox.locations, ...chatInbox.locations].some((l) => signaling.includes(l))) fail('a chat location equals a signaling location');
  return { ok: true, version: v.specVersion, mailbox: v.mailboxLocationsToB.locations.length + v.mailboxLocationsToA.locations.length, inbox: inbox.locations.length, chat: chatMailbox.locations.length + chatInbox.locations.length };
}

// 8.3 private encrypted shares (AES-256-GCM).
export function runPrivateShareValidation(v = vectorFile('pal3-v0.7-private-share-vectors.json')) {
  const fail = failer('private share vectors (8.3)');
  if (v.plainBlockBytes !== BLOCK - 16) fail('PRIVATE_PLAIN_BLOCK_BYTES is BLOCK_BYTES - 16');
  const fileKey = (shareKey, fileId) => (shareKey.length !== 32 || fileId.length !== 16 ? null : hkdf384(shareKey, fileId, 'pal3-file-key-v1', 32));
  const nonceOf = (i) => Buffer.concat([Buffer.from('pal3', 'ascii'), u64(i)]);
  const sealBlock = (key, fileId, i, plain) => aesGcmSeal(key, nonceOf(i), plain, Buffer.concat([fileId, u64(i)]));
  const open = (key, fileId, i, ct) => (ct.length < 16 || ct.length > BLOCK ? null : aesGcmOpen(key, nonceOf(i), ct, Buffer.concat([fileId, u64(i)])));
  const plain = (n, offset = 0) => Buffer.from(Array.from({ length: n }, (_, i) => (v.plaintextPattern.multiplier * (i + offset) + v.plaintextPattern.offset) % 251));
  const shareKey = unhex(v.shareKeyHex);
  const keys = new Map();
  for (const k of v.fileKeys) {
    const got = fileKey(shareKey, unhex(k.fileIdHex));
    if (!got || hex(got) !== k.fileKeyHex) fail(`file key of ${k.fileIdHex}`);
    keys.set(k.fileIdHex, got);
  }
  if (new Set(v.fileKeys.map((k) => k.fileKeyHex)).size !== v.fileKeys.length) fail('two file_ids gave one file key');
  const keyA = keys.get(v.file.fileIdHex);
  const fileIdA = unhex(v.file.fileIdHex);
  for (const b of v.blocks) {
    const ct = sealBlock(keyA, fileIdA, b.blockIndex, plain(b.plaintextLength));
    if (ct.length !== b.ciphertextLength || b.ciphertextLength !== b.plaintextLength + 16) fail(`block ${b.blockIndex}: length`);
    if (hex(sha384(ct)) !== b.ciphertextSha384Hex) fail(`block ${b.blockIndex}: ciphertext`);
    if (b.ciphertextHex && b.ciphertextHex !== hex(ct)) fail(`block ${b.blockIndex}: ciphertext bytes`);
    if (!open(keyA, fileIdA, b.blockIndex, ct)?.equals(plain(b.plaintextLength))) fail(`block ${b.blockIndex}: does not open`);
  }
  const parts = [];
  for (let i = 0, off = 0; off < v.file.plaintextLength; i++, off += v.plainBlockBytes) parts.push(sealBlock(keyA, fileIdA, i, plain(Math.min(v.plainBlockBytes, v.file.plaintextLength - off), off)));
  if (parts.map((p) => hex(sha384(p))).join() !== v.file.blockCiphertextSha384Hex.join()) fail('file block ciphertexts');
  const cipher = Buffer.concat(parts);
  if (cipher.length !== v.file.ciphertextLength || parts.slice(0, -1).some((p) => p.length !== BLOCK)) fail('every full ciphertext block must be exactly one Merkle block');
  const { root: merkleRoot } = merkleLevels(cipher);
  if (`pal3:s3t:${hex(merkleRoot)}:${cipher.length}` !== v.file.contentId) fail('the Merkle content id over the ciphertext');
  const seen = new Map();
  for (const r of v.rejected) {
    let got = 'accepted';
    const fileId = unhex(r.fileIdHex);
    if (r.op === 'decrypt') {
      const key = fileKey(shareKey, fileId);
      got = key && open(key, fileId, r.blockIndex, unhex(r.ciphertextHex)) ? 'accepted' : 'E_PAL3_CRYPTO';
    } else if (r.op === 'encrypt') {
      got = r.plaintextLength > v.plainBlockBytes ? 'E_PAL3_CRYPTO' : 'accepted';
    } else if (r.op === 'deriveKey') {
      got = fileKey(r.shareKeyLength ? shareKey.subarray(0, r.shareKeyLength) : shareKey, fileId) ? 'accepted' : 'E_PAL3_CRYPTO';
    } else if (r.op === 'registry') {
      seen.set(r.fileIdHex, r.firstRootHex);
      got = seen.get(r.fileIdHex) !== r.secondRootHex ? 'E_PAL3_FILE_ID_REUSED' : 'accepted';
    } else fail(`${r.name}: unknown op`);
    if (got !== r.expectedError) fail(`${r.name}: expected ${r.expectedError}, got ${got}`);
  }
  if (v.rejected.length < 6) fail('fewer than 6 rejections');
  return { ok: true, version: v.specVersion, blocks: v.blocks.length, negative: v.rejected.length };
}

// 11.2 items 1, 3, 4, 5, 7: written from the specification text, without pal-core.
export function runHardeningValidation(v = vectorFile('pal3-v0.7-hardening-vectors.json')) {
  const fail = failer('hardening vectors (11.2)');
  const L = v.limits;
  if (L.maxPayloadBytes !== 1200 || L.maxFragmentsPerMessage !== 64 || L.perSourceMessages !== 16 || L.globalMessages !== 128 || L.expiryMs !== 5000) fail('limits');

  // Item 5.
  const parseUri = (input) => {
    if (typeof input !== 'string' || !input.trim().toLowerCase().startsWith('pal://')) return { error: 'E_PAL3_URI_INVALID' };
    const rest = input.trim().slice(6);
    const q = rest.indexOf('?');
    const pathPart = q < 0 ? rest : rest.slice(0, q);
    const query = q < 0 ? '' : rest.slice(q + 1);
    const raw = pathPart.split('/').filter((s) => s.length > 0);
    if (raw.length < 1) return { error: 'E_PAL3_URI_INVALID' };
    let segments;
    try { segments = raw.map((s) => decodeURIComponent(s)); } catch { return { error: 'E_PAL3_URI_INVALID' }; }
    // eslint-disable-next-line no-control-regex
    if (segments.some((s) => s.length === 0 || s === '.' || s === '..' || /[/\\:]/.test(s) || /[\x00-\x1f\x7f]/.test(s))) return { error: 'E_PAL3_URI_TRAVERSAL' };
    const handle = segments[0].startsWith('@') ? segments[0].slice(1) : segments[0];
    if (!handle) return { error: 'E_PAL3_URI_INVALID' };
    let range = null;
    const m = /(?:^|&)range=(\d+)-(\d*)(?:&|$)/.exec(query);
    if (m) {
      const start = Number(m[1]);
      const end = m[2] === '' ? null : Number(m[2]);
      if (end !== null && end < start) return { error: 'E_PAL3_URI_INVALID' };
      range = { start, end };
    }
    return { value: { scheme: 'pal', handle, shareId: segments[1] || null, filePath: segments.length > 2 ? segments.slice(2).join('/') : '', range } };
  };
  if (v.uri.length < 15) fail('fewer than 15 URI cases');
  for (const c of v.uri) {
    const got = parseUri(c.input);
    if (c.expectedError) { if (got.error !== c.expectedError) fail(`uri ${c.name}: expected ${c.expectedError}, got ${got.error || 'accepted'}`); } else if (got.error || JSON.stringify(got.value) !== JSON.stringify(c.expected)) fail(`uri ${c.name}: ${got.error || 'another result'}`);
  }
  for (const needed of ['encodedSlashInSegment', 'encodedDotDot', 'encodedNul', 'encodedBackslash']) if (!v.uri.some((c) => c.name === needed && c.expectedError === 'E_PAL3_URI_TRAVERSAL')) fail(`uri ${needed} must be rejected`);

  // Items 7 and 1: the modulus check of ML-KEM-1024 encapsulation keys, and exact lengths.
  const kemSeed = unhex(v.mlkem.kemSeedHex);
  for (const c of v.mlkem.cases) {
    const ek = unhex(c.encapsulationKeyHex);
    if (ek.length !== SIZES.kemPublicKey) fail(`mlkem ${c.name}: length`);
    const got = kemModulusCheck(ek) ? 'accepted' : 'rejected';
    if (got !== c.decision) fail(`mlkem ${c.name}: expected ${c.decision}, got ${got}`);
    if ((got === 'rejected') !== (c.expectedError === 'E_PAL3_KEM_INVALID_KEY')) fail(`mlkem ${c.name}: error code`);
    if (got === 'accepted') {
      try { kemEncapsulate(ek); } catch { fail(`mlkem ${c.name}: an accepted key does not encapsulate`); }
    }
  }
  if (!kemPublicKey(kemSeed).equals(unhex(v.mlkem.cases.find((c) => c.name === 'reducedKey').encapsulationKeyHex))) fail('mlkem: reducedKey is not the key of the seed');
  if (!v.mlkem.cases.some((c) => c.decision === 'accepted') || v.mlkem.cases.filter((c) => c.decision === 'rejected').length < 3) fail('mlkem needs accepted and rejected keys');
  const expectedLength = { encapsulationKey: SIZES.kemPublicKey, ciphertext: SIZES.kemCiphertext, dsaPublicKey: SIZES.dsaPublicKey };
  for (const c of v.mlkem.lengths.cases) {
    if (!(c.kind in expectedLength)) fail(`mlkem length ${c.name}: kind`);
    const got = c.length === expectedLength[c.kind] ? 'accepted' : 'rejected';
    if (got !== c.decision) fail(`mlkem length ${c.name}: expected ${c.decision}, got ${got}`);
  }
  for (const kind of Object.keys(expectedLength)) if (!v.mlkem.lengths.cases.some((c) => c.kind === kind && c.decision === 'accepted') || !v.mlkem.lengths.cases.some((c) => c.kind === kind && c.decision === 'rejected')) fail(`mlkem lengths: ${kind} needs an accepted and a rejected length`);

  // Item 3: a model of the reassembly rules, run on every scenario.
  const run = (scenario) => {
    const inflight = new Map();
    const groups = new Map();
    const drop = (key) => {
      const e = inflight.get(key);
      if (!e) return;
      inflight.delete(key);
      const n = (groups.get(e.group) || 1) - 1;
      if (n <= 0) groups.delete(e.group); else groups.set(e.group, n);
    };
    const evictOldest = (group) => { for (const [key, e] of inflight) { if (group === undefined || e.group === group) { drop(key); return; } } };
    return scenario.steps.map((s) => {
      const pkt = unhex(s.packetHex);
      if (pkt.length < 8) return { error: 'E_PAL3_CARRIER_PACKET_SHORT' };
      const id = pkt.readUInt32BE(0); const idx = pkt.readUInt16BE(4); const total = pkt.readUInt16BE(6);
      if (total === 0 || idx >= total || total > L.maxFragmentsPerMessage) return { error: 'E_PAL3_CARRIER_PACKET_INVALID' };
      const payload = pkt.subarray(8);
      if (payload.length > L.maxPayloadBytes || (idx < total - 1 && payload.length !== L.maxPayloadBytes)) return { error: 'E_PAL3_CARRIER_PACKET_INVALID' };
      if (total === 1) return { complete: true, frameHex: hex(payload) };
      for (const [key, e] of inflight) { if (s.atMs - e.createdAt < L.expiryMs) break; drop(key); }
      const group = s.group ?? s.source;
      const key = `${s.source}|${id}`;
      let e = inflight.get(key);
      if (!e) {
        if ((groups.get(group) || 0) >= L.perSourceMessages) evictOldest(group);
        while (inflight.size >= L.globalMessages) evictOldest();
        e = { group, total, chunks: new Array(total), createdAt: s.atMs };
        inflight.set(key, e);
        groups.set(group, (groups.get(group) || 0) + 1);
      } else if (e.total !== total) {
        return { error: 'E_PAL3_CARRIER_PACKET_INVALID' };
      }
      if (e.chunks[idx]) {
        if (e.chunks[idx].equals(payload)) return { complete: false };
        drop(key);
        return { error: 'E_PAL3_CARRIER_PACKET_CONFLICT' };
      }
      e.chunks[idx] = Buffer.from(payload);
      if (Array.from(e.chunks).some((c) => !c)) return { complete: false };
      drop(key);
      return { complete: true, frameHex: hex(Buffer.concat(e.chunks)) };
    });
  };
  if (v.reassembly.length < 12) fail('fewer than 12 reassembly scenarios');
  let steps = 0;
  for (const sc of v.reassembly) {
    const got = run(sc);
    sc.steps.forEach((s, i) => {
      steps++;
      const want = s.expectedError ? { error: s.expectedError } : s.expected;
      if (JSON.stringify(got[i]) !== JSON.stringify(want)) fail(`reassembly ${sc.name}, step ${i}: expected ${JSON.stringify(want).slice(0, 60)}, got ${JSON.stringify(got[i]).slice(0, 60)}`);
    });
  }

  // Item 4: peer credit is clamped to 16 MiB (at the request and on every CREDIT); a block is sent whole.
  if (v.credit.length < 8) fail('fewer than 8 credit scenarios');
  for (const c of v.credit) {
    const totalBlocks = Math.ceil(c.fileBytes / L.blockBytes);
    let left = Math.max(0, Math.min(L.maxPeerCreditBytes, Math.floor(c.requestCredit)));
    let blocks = 0;
    const got = [];
    const pump = () => { const n = Math.min(Math.floor(left / L.blockBytes), totalBlocks - blocks); blocks += n; left -= n * L.blockBytes; got.push(Math.min(blocks * L.blockBytes, c.fileBytes)); };
    pump();
    for (const g of c.creditMessages) { left = Math.min(L.maxPeerCreditBytes, left + Math.max(0, g)); pump(); }
    if (JSON.stringify(got) !== JSON.stringify(c.sentBytesAfterEachStep)) fail(`credit ${c.name}: expected ${JSON.stringify(got)}, got ${JSON.stringify(c.sentBytesAfterEachStep)}`);
    if (c.sentBytesAfterEachStep.some((b) => b > L.maxPeerCreditBytes * (1 + c.creditMessages.length))) fail(`credit ${c.name}: more than the clamp`);
  }
  if (!v.credit.some((c) => c.requestCredit > L.maxPeerCreditBytes) || !v.credit.some((c) => c.creditMessages.some((g) => g > L.maxPeerCreditBytes))) fail('credit scenarios must exceed the clamp in a request and in a CREDIT');
  if (v.ranges.length < 6) fail('fewer than 6 range cases');
  for (const r of v.ranges) {
    const valid = Number.isInteger(r.startBlock) && Number.isInteger(r.endBlock) && r.startBlock >= 0 && r.endBlock >= r.startBlock && r.endBlock < r.blockCount;
    const want = valid ? 'accepted' : 'E_PAL3_INVALID_RANGE';
    const got = r.expected.decision ?? r.expected.error;
    if (got !== want || (!valid && r.expected.dataBytes !== 0)) fail(`range ${r.name}: expected ${want}, got ${got}`);
    if (valid) {
      const bytes = Math.min(r.fileBytes, (r.endBlock + 1) * L.blockBytes) - r.startBlock * L.blockBytes;
      if (r.expected.dataBytes !== bytes) fail(`range ${r.name}: ${bytes} data bytes expected, got ${r.expected.dataBytes}`);
    }
  }
  return { ok: true, version: v.specVersion, uri: v.uri.length, mlkem: v.mlkem.cases.length, lengths: v.mlkem.lengths.cases.length, scenarios: v.reassembly.length, steps, credit: v.credit.length, ranges: v.ranges.length };
}

// 4 signaling blob v2: a model of the receiver, written from the specification text (decode, window, open, verify, replay).
const SIGNAL_CONTEXT = 'pal3-signal-v2';
const SIGNAL_WINDOW_MS = 5 * 60 * 1000;
const SIGNAL_MAX_BLOB = 32768;
// The PAL/3 compression magic (A.3): untrusted signaling input is never inflated, it is rejected.
const isCompressed = (b) => Buffer.isBuffer(b) && b.length >= 9 && b[0] === 0x50 && b[1] === 0x33 && b[2] === 0x5a && b[3] === 0x01;
export function openSignalingModel(blob, { kemSeed, recipientDigest, prekeys = [], expectedSenderDigest = null, nowMs, cache = null, revokedDeviceIds = null }) {
  const err = (code) => ({ error: code });
  if (!Buffer.isBuffer(recipientDigest) || recipientDigest.length !== 48) return err('E_PAL3_SIGNAL_INVALID');
  if (blob.length > SIGNAL_MAX_BLOB || isCompressed(blob)) return err('E_PAL3_SIGNAL_INVALID');
  let outer;
  try { outer = decodePalCbor(blob); } catch { return err('E_PAL3_SIGNAL_INVALID'); }
  const allowed = ['v', 'sessionId', 'timestampMs', 'mlkemCt', 'ciphertext', 'prekeyId'];
  if (!isMap(outer) || outer.v !== 2 || typeof outer.timestampMs !== 'bigint' || !Buffer.isBuffer(outer.sessionId) || outer.sessionId.length !== 16
    || !Buffer.isBuffer(outer.mlkemCt) || outer.mlkemCt.length !== SIZES.kemCiphertext || !Buffer.isBuffer(outer.ciphertext) || outer.ciphertext.length < 16
    || Object.keys(outer).some((k) => !allowed.includes(k))) return err('E_PAL3_SIGNAL_INVALID');
  if (Math.abs(nowMs - Number(outer.timestampMs)) > SIGNAL_WINDOW_MS) return err('E_PAL3_SIGNAL_EXPIRED');
  let seed = kemSeed;
  if (outer.prekeyId !== undefined) {
    if (!Buffer.isBuffer(outer.prekeyId) || outer.prekeyId.length !== 8) return err('E_PAL3_SIGNAL_INVALID');
    const hit = prekeys.find((p) => p.prekeyId.equals(outer.prekeyId) && p.expiresAtMs > nowMs);
    if (!hit) return err('E_PAL3_SIGNAL_INVALID');
    seed = hit.kemSeed;
  }
  if (!Buffer.isBuffer(seed) || seed.length !== SIZES.kemSeed) return err('E_PAL3_SIGNAL_INVALID');
  const aad = Buffer.concat([Buffer.from(SIGNAL_CONTEXT, 'ascii'), outer.sessionId, u64(outer.timestampMs), recipientDigest]);
  const plain = sealOpen(seed, Buffer.concat([outer.mlkemCt, outer.ciphertext]), aad);
  if (plain === null) return err('E_PAL3_SIGNAL_DECRYPT_FAILED');
  let signed;
  let body;
  try {
    if (isCompressed(plain)) return err('E_PAL3_SIGNAL_INVALID');
    signed = decodePalCbor(plain);
    const withCert = isMap(signed) && hasExactKeys(signed, ['inner', 'sigMldsa87', 'deviceCert']) && Buffer.isBuffer(signed.deviceCert);
    if (!isMap(signed) || (!withCert && !hasExactKeys(signed, ['inner', 'sigMldsa87'])) || !Buffer.isBuffer(signed.inner) || !Buffer.isBuffer(signed.sigMldsa87)) return err('E_PAL3_SIGNAL_INVALID');
    if (isCompressed(signed.inner)) return err('E_PAL3_SIGNAL_INVALID');
    body = decodePalCbor(signed.inner);
  } catch { return err('E_PAL3_SIGNAL_INVALID'); }
  if (!isMap(body) || !hasExactKeys(body, ['senderDsaPk', 'sessionId', 'signalSeq', 'timestampMs', 'recipientDigest', 'payload']) || !Buffer.isBuffer(body.senderDsaPk) || !Buffer.isBuffer(body.recipientDigest) || body.recipientDigest.length !== 48 || body.senderDsaPk.length !== SIZES.dsaPublicKey
    || typeof body.signalSeq !== 'bigint' || typeof body.timestampMs !== 'bigint' || !Buffer.isBuffer(body.sessionId) || body.sessionId.length !== 16) return err('E_PAL3_SIGNAL_INVALID');
  const digest = identityDigest(body.senderDsaPk);
  // 11.3 item 8: a member device signs with the device key of a delegated certificate that names senderDsaPk.
  let signerPk = body.senderDsaPk;
  let cert = null;
  if (signed.deviceCert) {
    cert = checkDeviceCert(signed.deviceCert, hex(body.senderDsaPk), nowMs);
    if (!cert.ok || cert.flags !== 0) return err('E_PAL3_SIGNAL_AUTH_FAILED');
    signerPk = cert.devicePk;
  }
  if (!dsaVerify(signed.sigMldsa87, Buffer.concat([Buffer.from(SIGNAL_CONTEXT, 'ascii'), sha384(signed.inner)]), signerPk, SIGNAL_CONTEXT)) return err('E_PAL3_SIGNAL_AUTH_FAILED');
  if (expectedSenderDigest && !digest.equals(expectedSenderDigest)) return err('E_PAL3_SIGNAL_SENDER_MISMATCH');
  if (cert && revokedDeviceIds?.has(hex(cert.deviceId))) return err('E_PAL3_DEVICE_REVOKED');
  if (body.timestampMs !== outer.timestampMs || !body.sessionId.equals(outer.sessionId)) return err('E_PAL3_SIGNAL_INVALID');
  if (!body.recipientDigest.equals(recipientDigest)) return err('E_PAL3_SIGNAL_RECIPIENT_MISMATCH');
  if (cache) {
    const r = cache.check(hex(digest), hex(body.sessionId), body.signalSeq.toString(), nowMs);
    if (r) return err(r);
  }
  return { ok: true, senderDigest: digest, senderDsaPk: body.senderDsaPk, sessionId: body.sessionId, signalSeq: body.signalSeq, timestampMs: body.timestampMs, payload: body.payload, inner: signed.inner };
}

// The replay cache of spec 4: key (sender digest, sessionId, signalSeq), live for twice the window, never evicted while live.
class SignalReplayModel {
  constructor({ maxEntries, maxPerSender, unknownShare = 0.25, knownSendersHex = null }) {
    this.maxEntries = maxEntries; this.maxPerSender = maxPerSender; this.maxUnknown = Math.floor(maxEntries * unknownShare);
    this.known = knownSendersHex ? new Set(knownSendersHex) : null; this.unknownCount = 0; this.unknownKeys = new Set(); this.seen = new Map(); this.perSender = new Map();
  }
  check(sender, session, seq, nowMs) {
    // An entry recorded at time t is live through t + 2 x window inclusive.
    for (const [k, exp] of this.seen) {
      if (exp >= nowMs) break;
      this.seen.delete(k);
      const s = k.slice(0, k.indexOf(':'));
      if (this.unknownKeys.delete(k)) this.unknownCount--;
      const n = (this.perSender.get(s) || 1) - 1;
      if (n <= 0) this.perSender.delete(s); else this.perSender.set(s, n);
    }
    const key = `${sender}:${session}:${seq}`;
    if (this.seen.has(key)) return 'E_PAL3_SIGNAL_REPLAY';
    if (this.seen.size >= this.maxEntries || (this.perSender.get(sender) || 0) >= this.maxPerSender) return 'E_PAL3_SIGNAL_REPLAY_CACHE_FULL';
    if (this.known && !this.known.has(sender)) {
      if (this.unknownCount >= this.maxUnknown) return 'E_PAL3_SIGNAL_REPLAY_CACHE_FULL';
      this.unknownCount++;
      this.unknownKeys.add(key);
    }
    this.seen.set(key, nowMs + 2 * SIGNAL_WINDOW_MS);
    this.perSender.set(sender, (this.perSender.get(sender) || 0) + 1);
    return null;
  }
}

export function runSignalingValidation(v = vectorFile('pal3-v0.7-signaling-vectors.json')) {
  const fail = failer('signaling blob vectors (4)');
  const kemSeed = unhex(v.recipientStaticKemSeedHex);
  if (hex(kemPublicKey(kemSeed)) !== v.recipientStaticKemPublicKeyHex) fail('static key');
  const prekeys = [{ prekeyId: unhex(v.prekey.prekeyIdHex), kemSeed: unhex(v.prekey.kemSeedHex), expiresAtMs: v.prekey.expiresAtMs }];
  if (hex(kemPublicKey(prekeys[0].kemSeed)) !== v.prekey.kemPublicKeyHex) fail('prekey');
  if (v.windowMs !== SIGNAL_WINDOW_MS) fail('window');
  const senderPk = unhex(v.senderDsaPublicKeyHex);
  const recipientDigest = unhex(v.recipientIdentityDigestHex);
  if (hex(identityDigest(senderPk)) !== v.senderIdentityDigestHex) fail('sender digest');
  if (!v.positive.some((c) => c.name === 'memberDevice')) fail('memberDevice is required');
  for (const c of v.positive) {
    const got = openSignalingModel(unhex(c.blobHex), { kemSeed, recipientDigest, prekeys, nowMs: c.verifyAtUnixMs });
    if (!got.ok) fail(`${c.name}: ${got.error}`);
    if (hex(got.inner) !== c.innerHex || hex(got.sessionId) !== c.sessionIdHex || got.signalSeq !== BigInt(c.signalSeq) || got.timestampMs !== BigInt(c.timestampMs)) fail(`${c.name}: inner body`);
    if (!isDeepStrictEqual(got.payload, c.payload)) fail(`${c.name}: payload`);
    if (hex(got.senderDigest) !== v.senderIdentityDigestHex) fail(`${c.name}: sender`);
    if (Boolean(decodePalCbor(unhex(c.blobHex)).prekeyId) !== c.usesPrekey) fail(`${c.name}: prekeyId presence`);
  }
  for (const needed of ['resealedToAnotherRecipient', 'resealedWithOriginalAad', 'wrongRecipientDigest', 'innerRecipientDigestTampered', 'staleTimestamp', 'outerSessionIdChanged', 'outerTimestampChanged', 'tamperedCiphertext', 'senderPinMismatch', 'badSignature', 'innerOuterSessionMismatch', 'unknownPrekey', 'wrongRecipientKey', 'extraOuterKey', 'undecodableOuter', 'plaintextMissingInner', 'plaintextWrongTypes', 'expiredPrekey', 'badSignatureWrongPin', 'innerExtraKey', 'innerMissingPayload', 'compressedOuter', 'compressedPlaintext', 'compressedInner', 'outerVersionFloat', 'memberDeviceForeignCertificate', 'memberDeviceSelfCertified', 'memberDeviceWrongKey', 'memberDeviceExpiredCertificate', 'memberDeviceMintedCertificate', 'memberDeviceRevoked']) {
    if (!v.rejected.some((c) => c.name === needed)) fail(`${needed} is required`);
  }
  for (const c of v.rejected) {
    let revokedDeviceIds = null;
    if (c.revocationStatementHex) {
      const statement = checkRevocationStatement(unhex(c.revocationStatementHex), v.senderDsaPublicKeyHex);
      if (!statement.ok) fail(`${c.name}: revocation statement ${statement.error}`);
      revokedDeviceIds = statement.revoked;
    }
    const got = openSignalingModel(unhex(c.blobHex), {
      revokedDeviceIds,
      kemSeed: unhex(c.recipientKemSeedHex), recipientDigest: unhex(c.recipientDigestHex), prekeys: c.usesPrekeyList ? prekeys.map((p) => ({ ...p, expiresAtMs: c.prekeyExpiresAtMs })) : [], expectedSenderDigest: c.expectedSenderDigestHex ? unhex(c.expectedSenderDigestHex) : null, nowMs: c.verifyAtUnixMs,
    });
    if (got.error !== c.expectedError) fail(`${c.name}: expected ${c.expectedError}, got ${got.error ?? 'accepted'}`);
  }
  let steps = 0;
  for (const s of v.replay) {
    const cache = new SignalReplayModel(s.cache);
    for (const st of s.steps) {
      const got = openSignalingModel(unhex(st.blobHex), { kemSeed, recipientDigest, prekeys, nowMs: st.nowMs, cache });
      if ((got.error ?? 'accept') !== st.expected) fail(`${s.name}/${st.label}: expected ${st.expected}, got ${got.error ?? 'accept'}`);
      steps++;
    }
  }
  return { ok: true, version: v.specVersion, positive: v.positive.length, negative: v.rejected.length, scenarios: v.replay.length, steps };
}

// 4.4 keys from the 24-word phrase: the BIP39 entropy (32 bytes) is the seed as it is. Nothing else is accepted.
import { phraseToEntropy, anyLengthPhraseToEntropy } from './bip39.mjs';
function phraseSeed(entropy) {
  if (entropy.length !== 32) throw new Error('not 32 bytes');
  return entropy;
}

export function runPhraseIdentityValidation(v = vectorFile('pal3-v0.7-phrase-identity-vectors.json')) {
  const fail = failer('phrase identity vectors');
  if (!v.cases?.length) fail('no cases');
  for (const c of v.cases) {
    const entropy = unhex(c.entropyHex);
    if (c.seedPath !== 'entropyAsSeed') fail(`${c.name}: seedPath`);
    if (c.words !== 24 || c.phrase.split(' ').length !== 24) fail(`${c.name}: word count must be 24`);
    const decoded = phraseToEntropy(c.phrase);
    if (!decoded || hex(decoded) !== c.entropyHex) fail(`${c.name}: the phrase is not a valid BIP39 phrase of this entropy`);
    const seed = phraseSeed(entropy);
    if (hex(seed) !== c.phraseSeedHex) fail(`${c.name}: seed`);
    const id = identityFromSeed(seed);
    if (hex(id.dsaPk) !== c.mldsa87PkHex) fail(`${c.name}: ML-DSA-87 key`);
    if (hex(id.identityDigest) !== c.identityDigestHex || hex(identityDigest(unhex(c.mldsa87PkHex))) !== c.identityDigestHex) fail(`${c.name}: identity digest`);
    if (hex(id.beaconKey) !== c.beaconKeyHex) fail(`${c.name}: beacon key`);
  }
  if (v.cases.length < 4) fail('fewer than four 24-word cases');
  if (new Set(v.cases.map((c) => c.identityDigestHex)).size !== v.cases.length) fail('two seeds gave one identity');
  if (v.wrongPathForTwentyFourWords || v.cases.some((c) => c.seedPath === 'sha384First32')) fail('the SHA-384 short-entropy path was removed in Draft 0.9.0');
  for (const r of v.rejected) {
    let threw = false;
    try { phraseSeed(Buffer.alloc(r.entropyBytes, 9)); } catch { threw = true; }
    if (!threw) fail(`${r.name}: must be rejected`);
  }
  if (!v.rejected.some((r) => r.entropyBytes === 16) || !v.rejected.some((r) => r.entropyBytes < 16)) fail('no short-entropy rejection');
  const shortWords = new Set((v.shortPhrases || []).map((r) => r.words));
  for (const n of [12, 15, 18, 21]) if (!shortWords.has(n)) fail(`no ${n}-word rejection`);
  for (const r of v.shortPhrases) {
    if (anyLengthPhraseToEntropy(r.phrase) === null) fail(`${r.name}: the short phrase must be well formed, so that it shows the length rule`);
    if (phraseToEntropy(r.phrase) !== null) fail(`${r.name}: must be rejected`);
    if (r.entropyBits >= 256) fail(`${r.name}: entropy`);
  }
  if (!v.rejectedPhrases?.length) fail('no rejected phrases');
  for (const r of v.rejectedPhrases) if (phraseToEntropy(r.phrase) !== null) fail(`${r.name}: must be rejected`);
  for (const n of ['badChecksum', 'unknownWord']) if (!v.rejectedPhrases.some((r) => r.name === n)) fail(`no ${n} phrase`);
  return { ok: true, cases: v.cases.length, rejected: v.rejected.length };
}

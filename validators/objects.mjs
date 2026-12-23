// Validators of Draft 0.7.0 for the signed-object vector files: core, swarm, grant, extension signing, device revocation,
// enrollment binding and multi-seal (hn2/pal-spec#119). Written from the specification text with node:crypto only (cnsa2.mjs);
// it imports neither pal-core nor @noble, so it is an independent check of the generators.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  SIZES, cnsa2Supported, sha384, hkdf384, aesGcmOpen, dsaPublicKey, dsaVerify, kemPublicKey, kemDecapsulate, kemModulusCheck,
  identityDigest, verifySignedObject, signedObjectMessage,
} from '../cnsa2.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const vectorFile = (name) => JSON.parse(readFileSync(join(root, 'test-vectors', 'v3', name), 'utf8'));
const hexOf = (b) => Buffer.from(b).toString('hex');
const unhex = (h) => Buffer.from(h, 'hex');
const ascii = (s) => Buffer.from(s, 'ascii');
const isHex = (s, len) => typeof s === 'string' && s.length === len && /^[0-9a-f]+$/.test(s);
const requireCnsa2 = () => {
  if (!cnsa2Supported()) throw new Error('these vectors need Node 24.7+ on OpenSSL 3.5+ (ML-DSA-87 and ML-KEM-1024 in node:crypto)');
};

// ---- PAL-CBOR (A.3), written independently of the reference implementation
export function encodePalCbor(value) {
  const parts = [];
  const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
  const walk = (v) => {
    if (v === null) { parts.push(Buffer.from([0x00])); return; }
    if (v === false || v === true) { parts.push(Buffer.from([v ? 0x02 : 0x01])); return; }
    if (typeof v === 'bigint') { const b = Buffer.alloc(9); b[0] = 0x04; b.writeBigUInt64BE(v, 1); parts.push(b); return; }
    if (typeof v === 'number' && Number.isSafeInteger(v)) { const b = Buffer.alloc(9); b[0] = 0x03; b.writeBigInt64BE(BigInt(v), 1); parts.push(b); return; }
    if (typeof v === 'number' && Number.isFinite(v) && !Number.isInteger(v)) { const b = Buffer.alloc(9); b[0] = 0x05; b.writeDoubleBE(v, 1); parts.push(b); return; }
    if (Buffer.isBuffer(v)) { parts.push(Buffer.from([0x06]), u32(v.length), v); return; }
    if (typeof v === 'string') { const b = Buffer.from(v, 'utf8'); parts.push(Buffer.from([0x07]), u32(b.length), b); return; }
    if (Array.isArray(v)) { parts.push(Buffer.from([0x08]), u32(v.length)); v.forEach(walk); return; }
    if (v && typeof v === 'object') {
      const keys = Object.keys(v).sort();
      parts.push(Buffer.from([0x09]), u32(keys.length));
      for (const k of keys) { const kb = Buffer.from(k, 'utf8'); const l = Buffer.alloc(2); l.writeUInt16BE(kb.length); parts.push(l, kb); walk(v[k]); }
      return;
    }
    throw new Error(`E_PAL3_MALFORMED_BODY: unsupported value ${typeof v}`);
  };
  walk(value);
  return Buffer.concat(parts);
}

export function decodePalCbor(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input);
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
      case 0x06: { need(4); const n = buf.readUInt32BE(off); off += 4; need(n); const v = buf.subarray(off, off + n); off += n; return Buffer.from(v); }
      case 0x07: { need(4); const n = buf.readUInt32BE(off); off += 4; need(n); const v = buf.subarray(off, off + n).toString('utf8'); off += n; return v; }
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
  const v = walk(0);
  if (off !== buf.length) throw new Error('E_PAL3_MALFORMED_BODY: trailing bytes');
  return v;
}

// ---- deterministic TLV (A.1): tag u16be | length u32be | value, strictly ascending tags
function decodeTlvList(bytes, max = 65536) {
  if (bytes.length > max) throw new Error('E_PAL3_MALFORMED_TLV');
  const out = [];
  let off = 0;
  let prev = -1;
  while (off < bytes.length) {
    if (off + 6 > bytes.length) throw new Error('E_PAL3_MALFORMED_TLV');
    const tag = bytes.readUInt16BE(off);
    const len = bytes.readUInt32BE(off + 2);
    if (tag <= prev || off + 6 + len > bytes.length) throw new Error('E_PAL3_MALFORMED_TLV');
    out.push([tag, bytes.subarray(off + 6, off + 6 + len)]);
    prev = tag;
    off += 6 + len;
  }
  return out;
}
const tlvMap = (bytes, max) => new Map(decodeTlvList(bytes, max));
function encodeTlvList(entries) {
  return Buffer.concat(entries.flatMap(([tag, value]) => {
    const h = Buffer.alloc(6);
    h.writeUInt16BE(tag, 0);
    h.writeUInt32BE(value.length, 2);
    return [h, value];
  }));
}
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };

// A signed-object entry of a vector file: msg = ascii(domain) || SHA-384(body), ML-DSA-87 with context dsaContext.
function entryVerifies(o, signerPk = unhex(o.signer.pkHex)) {
  try {
    return verifySignedObject({ body: unhex(o.bodyHex), sig: unhex(o.sigMldsa87Hex), publicKey: signerPk, prefix: o.domain, context: o.dsaContext });
  } catch {
    return false;
  }
}
const legacyKey = /(EdPk|DsaPk|Ed25519|Mldsa65|X25519|Mlkem768)/;
const flipHex = (h) => h.slice(0, -2) + (h.endsWith('00') ? '01' : '00');

// ---- 7.1 and A.5 item 4: core operations and the signed objects they carry
export function runCoreValidation(signed = vectorFile('pal3-v0.7-core-vectors.json'), ops = vectorFile('pal3-v0.7-core-operations.json')) {
  requireCnsa2();
  const fail = (m) => { throw new Error(`7.1 / A.5 vectors: ${m}`); };
  if (signed.specVersion !== '0.7.0' || ops.specVersion !== '0.7.0') fail('specVersion must be 0.7.0');
  const keyFieldOf = { swarmPass: 'holderPk', deliveryReceipt: 'recipientPk', grant: 'issuerPk' };
  for (const o of signed.objects) {
    if (!entryVerifies(o)) fail(`${o.name}: signature does not verify`);
    if (unhex(o.sigMldsa87Hex).length !== SIZES.dsaSignature || unhex(o.signer.pkHex).length !== SIZES.dsaPublicKey) fail(`${o.name}: signature or key size`);
    if (entryVerifies({ ...o, bodyHex: flipHex(o.bodyHex) })) fail(`${o.name}: a tampered body still verifies`);
    if (entryVerifies({ ...o, dsaContext: `${o.dsaContext}x` })) fail(`${o.name}: a wrong ML-DSA context still verifies`);
    if (entryVerifies({ ...o, domain: `${o.domain}x` })) fail(`${o.name}: a wrong domain still verifies`);
    if (entryVerifies(o, dsaPublicKey(Buffer.alloc(32, 7)))) fail(`${o.name}: verifies under another key`);
    if (o.domain !== o.dsaContext) fail(`${o.name}: A.5 item 4 uses one label for the prefix and the context`);
    const body = decodePalCbor(unhex(o.bodyHex));
    if (hexOf(encodePalCbor(body)) !== o.bodyHex) fail(`${o.name}: body is not canonical PAL-CBOR`);
    for (const k of Object.keys(body)) if (legacyKey.test(k)) fail(`${o.name}: Draft 0.6.x field ${k}`);
    const field = keyFieldOf[o.name];
    if (!Buffer.isBuffer(body[field]) || body[field].length !== SIZES.dsaPublicKey) fail(`${o.name}: ${field} must be one 2592-byte key`);
    if (o.name !== 'swarmPass' && hexOf(body[field]) !== o.signer.pkHex) fail(`${o.name}: ${field} is not the signer key`);
  }
  const [pass, receipt, grant] = signed.objects.map((o) => decodePalCbor(unhex(o.bodyHex)));
  if (pass.shareId.length !== 48 || pass.expiresAtMs - pass.issuedAtMs > 600000n) fail('swarm pass body');
  if (receipt.receiptId.length !== 16 || receipt.messageId.length < 1 || receipt.messageId.length > 64 || typeof receipt.deliveredAtMs !== 'bigint') fail('receipt body');
  if (grant.subjectId.length !== 48 || grant.requirePq !== true || grant.v !== 1) fail('grant body');
  const spec = readFileSync(join(root, 'spec', 'v3', 'PAL-3.0.md'), 'utf8');
  const line = spec.split('\n').find((l) => l.startsWith('- **Core operations:**'));
  if (!line) fail('section 7 has no core operation list');
  const listed = [...line.matchAll(/`([a-z][a-zA-Z0-9.]*)`/g)].map((m) => m[1]);
  const specified = new Set(ops.operations.map((x) => x.name));
  const elsewhere = new Set(ops.servedByEmbeddingProduct);
  for (const name of listed) if (!specified.has(name) && !elsewhere.has(name)) fail(`core operation ${name} is neither specified in 7.1 nor listed as product-served`);
  for (const name of elsewhere) if (!listed.includes(name)) fail(`${name} is product-served but not in the section 7 list`);
  for (const x of ops.operations) {
    if (!spec.includes('`' + x.name + '`')) fail(`${x.name} is not mentioned in the spec text`);
    if (!x.request || !x.response || !Array.isArray(x.errors)) fail(`${x.name} lacks request, response or errors`);
    if (/Ed25519|ML-DSA-65|X25519|3309|bytes32 /.test(JSON.stringify(x))) fail(`${x.name}: names a Draft 0.6.x key or size`);
  }
  const op = (n) => ops.operations.find((x) => x.name === n);
  if (!/^bytes48 /.test(op('rendezvous.forward').request.to)) fail('rendezvous.forward `to` is a 48-byte identity digest');
  for (const n of ['device.revocation.get', 'device.list.get']) if (!/96 lowercase hexadecimal characters of an identity digest/.test(op(n).request.identity)) fail(`${n}: identity is a 96-hex digest`);
  if (Object.keys(op('receipt.delivery').request).join() !== 'receiptId,messageId,deliveredAtMs,sigMldsa87') fail('receipt.delivery request fields');
  if (!/identityDigest/.test(op('swarm.sources').response.sources) || !/identityDigest/.test(op('live.join').response.parent) || !/identityDigest/.test(op('live.rejoin').response.parent)) fail('swarm and live answers name peers by identityDigest');
  return { ok: true, version: signed.specVersion, signed: signed.objects.length, operations: ops.operations.length, mldsaChecked: true };
}

// ---- 8.5 and 8.6: swarm offloading
const REDISTRIBUTION_VALUES = ['none', 'pals', 'link-holders'];
const normalizeRedistribution = (x) => (REDISTRIBUTION_VALUES.includes(x) ? x : 'none');

// 8.5 item 2 access rule, written from the spec text.
function specAccessDecision({ redistribution, proofKind, proofValid, ticketRedistribution }) {
  const rule = normalizeRedistribution(redistribution);
  if (rule === 'none') return 'E_SWARM_NOT_REDISTRIBUTABLE';
  if (!proofKind) return 'E_SWARM_PROOF_REQUIRED';
  if (!proofValid) return 'E_SWARM_PROOF_INVALID';
  if (proofKind === 'pass') return 'allow';
  return rule === 'link-holders' && ticketRedistribution === 'link-holders' ? 'allow' : 'E_SWARM_PROOF_INVALID';
}

export function runSwarmValidation(v = vectorFile('pal3-v0.7-swarm-vectors.json')) {
  requireCnsa2();
  const fail = (m) => { throw new Error(`8.5 vectors: ${m}`); };
  if (v.specVersion !== '0.7.0') fail('specVersion must be 0.7.0');
  for (const c of v.redistribution.normalize) if (normalizeRedistribution(c.input) !== c.expected) fail(`normalize ${c.input}`);
  const ownerPk = unhex(v.owner.pkHex);
  if (hexOf(identityDigest(ownerPk)) !== v.owner.identityDigestHex) fail('owner identity digest');
  const shareId = unhex(v.pieceResource.shareId);
  if (shareId.length !== 48) fail('shareId is 48 bytes');

  // A.5 item 2: the manifest.
  const checkManifest = (o) => {
    if (o.domain !== 'pal3-manifest-v1' || o.dsaContext !== 'pal3-manifest-v1') fail(`${o.name}: manifest labels`);
    if (!entryVerifies(o, ownerPk)) fail(`${o.name}: manifest signature`);
    const b = decodePalCbor(unhex(o.bodyHex));
    if (hexOf(encodePalCbor(b)) !== o.bodyHex) fail(`${o.name}: manifest body is not canonical`);
    if (b.v !== 1 || !b.ownerPk || hexOf(b.ownerPk) !== v.owner.pkHex || b.shareId.length !== 48 || b.authorDeviceId.length !== 48) fail(`${o.name}: manifest body fields`);
    for (const k of Object.keys(b)) if (legacyKey.test(k)) fail(`${o.name}: Draft 0.6.x field ${k}`);
    if (typeof b.revisionCounter !== 'bigint' || typeof b.publishedAtMs !== 'bigint') fail(`${o.name}: u64 fields`);
    return b;
  };
  const m1 = checkManifest(v.manifest);
  const m2 = checkManifest(v.manifestWithoutRedistribution);
  if (normalizeRedistribution(m1.redistribution) !== 'link-holders' || normalizeRedistribution(m2.redistribution) !== 'none') fail('redistribution in force');
  if (entryVerifies({ ...v.manifest, bodyHex: hexOf(encodePalCbor({ ...m1, redistribution: 'pals' })) }, ownerPk)) fail('a manifest with a changed redistribution still verifies');

  // 8.5 item 2: swarm pass.
  const p = v.swarmPass;
  const SKEW = BigInt(p.skewMs);
  const checkPass = (o, nowMs, sessionPkHex) => {
    const bad = 'E_SWARM_PROOF_INVALID';
    if (o.domain !== 'pal3-swarm-pass-v1' || o.dsaContext !== 'pal3-swarm-pass-v1') return bad;
    if (!entryVerifies(o, ownerPk) || o.signer.pkHex !== v.owner.pkHex) return bad;
    let b;
    try { b = decodePalCbor(unhex(o.bodyHex)); } catch { return bad; }
    if (b.v !== 1 || !Buffer.isBuffer(b.holderPk) || b.holderPk.length !== SIZES.dsaPublicKey || !Buffer.isBuffer(b.shareId) || !b.shareId.equals(shareId)) return bad;
    if (Object.keys(b).some((k) => !['v', 'shareId', 'holderPk', 'issuedAtMs', 'expiresAtMs'].includes(k))) return bad;
    if (b.expiresAtMs < b.issuedAtMs || b.expiresAtMs - b.issuedAtMs > BigInt(p.maxLifetimeMs)) return bad;
    if (BigInt(nowMs) > b.expiresAtMs + SKEW || BigInt(nowMs) < b.issuedAtMs - SKEW) return bad;
    if (hexOf(b.holderPk) !== sessionPkHex) return bad;
    return 'allow';
  };
  const holderHex = p.keys.K1;
  if (hexOf(encodePalCbor({ v: 1, shareId, holderPk: unhex(p.input.holderPk), issuedAtMs: BigInt(p.input.issuedAtMs), expiresAtMs: BigInt(p.input.expiresAtMs) })) !== p.bodyHex) fail('swarm pass body encoding');
  if (p.object.bodyHex !== p.bodyHex || p.input.holderPk !== holderHex) fail('swarm pass object');
  if (hexOf(signedObjectMessage('pal3-swarm-pass-v1', unhex(p.bodyHex))) !== p.signedMessageHex) fail('swarm pass signed message');
  if (checkPass(p.object, p.nowMs, holderHex) !== 'allow') fail('the swarm pass is not accepted');
  if (p.object.sigMldsa87Hex.length !== SIZES.dsaSignature * 2) fail('swarm pass signature size');
  for (const c of p.bindingCases) if ((p.keys[c.pass.holderPk] === p.keys[c.session.pk]) !== c.expectedValid) fail(`pass binding: ${c.name}`);
  if (p.rejected.length < 8) fail('fewer than 8 rejected passes');
  for (const r of p.rejected) {
    const got = checkPass(r, r.nowMs, r.sessionPkHex);
    if (got !== r.expectedError) fail(`pass ${r.name}: expected ${r.expectedError}, got ${got}`);
  }

  // 8.6: share-link ticket.
  const t = v.shareTicket;
  const checkTicket = (o, nowMs) => {
    const bad = 'E_SWARM_PROOF_INVALID';
    if (o.domain !== 'pal3-share-ticket-v1' || o.dsaContext !== 'pal3-share-ticket-v1') return bad;
    if (!entryVerifies(o, ownerPk) || o.signer.pkHex !== v.owner.pkHex) return bad;
    let b;
    try { b = decodePalCbor(unhex(o.bodyHex)); } catch { return bad; }
    if (b.v !== 1 || !Buffer.isBuffer(b.ownerPk) || hexOf(b.ownerPk) !== v.owner.pkHex || !Buffer.isBuffer(b.shareId) || !b.shareId.equals(shareId)) return bad;
    if (Object.keys(b).some((k) => !['v', 'shareId', 'ownerPk', 'manifestRoot', 'issuedAtMs', 'expiresAtMs', 'redistribution'].includes(k))) return bad;
    if (!Buffer.isBuffer(b.manifestRoot) || (b.manifestRoot.length !== 0 && b.manifestRoot.length !== 48)) return bad;
    if (BigInt(nowMs) >= b.expiresAtMs || BigInt(nowMs) < b.issuedAtMs - SKEW) return bad;
    return { redistribution: normalizeRedistribution(b.redistribution) };
  };
  const tb = unhex(t.bodyHex);
  if (hexOf(encodePalCbor({ v: 1, shareId, ownerPk, manifestRoot: Buffer.alloc(0), issuedAtMs: BigInt(t.input.issuedAtMs), expiresAtMs: BigInt(t.input.expiresAtMs), redistribution: t.input.redistribution })) !== t.bodyHex) fail('ticket body encoding');
  if (hexOf(sha384(tb)) !== t.bodySha384Hex) fail('ticket body digest');
  if (t.signedMessageHex !== hexOf(signedObjectMessage('pal3-share-ticket-v1', tb))) fail('ticket signed message');
  const ticket = checkTicket(t.object, t.nowMs);
  if (typeof ticket === 'string') fail('the share ticket is not accepted');
  const token = Buffer.from(t.object.tokenBase64url, 'base64url');
  if (token.length > t.maxTokenBytes) fail('ticket token above 16 KiB');
  const env = decodePalCbor(token);
  if (Object.keys(env).join() !== 'body,sigMldsa87' || hexOf(env.body) !== t.bodyHex || hexOf(env.sigMldsa87) !== t.object.sigMldsa87Hex) fail('ticket token is not { body, sigMldsa87 }');
  if (specAccessDecision({ redistribution: m1.redistribution, proofKind: 'ticket', proofValid: true, ticketRedistribution: ticket.redistribution }) !== 'allow') fail('the ticket does not open the link-holders manifest');
  if (specAccessDecision({ redistribution: m2.redistribution, proofKind: 'ticket', proofValid: true, ticketRedistribution: ticket.redistribution }) !== 'E_SWARM_NOT_REDISTRIBUTABLE') fail('a manifest without redistribution must not be swarmed');
  if (t.rejected.length < 4) fail('fewer than 4 rejected tickets');
  for (const r of t.rejected) {
    const got = checkTicket(r, r.nowMs);
    if ((typeof got === 'string' ? got : 'allow') !== r.expectedError) fail(`ticket ${r.name}: expected ${r.expectedError}, got ${got}`);
  }

  for (const d of v.accessDecisions) if (specAccessDecision(d.input) !== d.expected) fail(`access ${JSON.stringify(d.input)}`);
  for (const c of v.busy.clamp) {
    const n = Number(c.input);
    const want = c.input === null || !Number.isFinite(n) ? 60000 : Math.min(60000, Math.max(100, Math.ceil(n)));
    if (want !== c.expected) fail(`busy clamp ${c.input}`);
  }
  if (v.pieceResource.expected !== `swarm:${v.pieceResource.shareId}:${v.pieceResource.contentId}`) fail('piece resource');

  // 8.5 item 3: swarm.sources entries.
  const S = v.sources;
  if (S.maxEntries !== 16 || S.entryKeys.join() !== 'identityDigest' || S.entryBytes !== 48) fail('sources limits');
  const sourcesValid = (a) => {
    if (a.entries.length > S.maxEntries) return false;
    const seen = new Set();
    for (const e of a.entries) {
      if (Object.keys(e).join() !== 'identityDigest' || !isHex(e.identityDigest, 96) || e.identityDigest === a.requester || seen.has(e.identityDigest)) return false;
      seen.add(e.identityDigest);
    }
    return true;
  };
  for (const a of S.answers) if (sourcesValid(a) !== a.expectedValid) fail(`sources ${a.name}`);

  // 8.5 item 5: live relay tree, a model of the root written from the text.
  const R = v.relayTree;
  if (R.maxFanout !== 4 || R.maxDepth !== 8) fail('relay limits');
  const nodes = new Map([['root', { parent: null, relay: true, fanout: 4, depth: 0, children: [], excludedUntilStep: -1 }]]);
  const order = ['root'];
  const place = (label, exclude) => {
    const cands = order.filter((id) => {
      const n = nodes.get(id);
      return n.relay && n.children.length < n.fanout && n.depth < R.maxDepth && !exclude.has(id) && n.excluded !== true;
    });
    cands.sort((a, b) => nodes.get(a).depth - nodes.get(b).depth || order.indexOf(a) - order.indexOf(b));
    if (!cands.length) fail(`relay tree: no parent for ${label}`);
    return cands[0];
  };
  const subtree = (id) => [id, ...nodes.get(id).children.flatMap(subtree)];
  const redepth = (id, d) => { nodes.get(id).depth = d; for (const c of nodes.get(id).children) redepth(c, d + 1); };
  for (const s of R.steps) {
    const id = s.args.identityDigest;
    if (!isHex(id, 96)) fail('relay tree: identities are 96-hex digests');
    if (s.op === 'join') {
      const parent = place(id, new Set());
      nodes.set(id, { parent, relay: !!s.args.relay, fanout: Math.min(4, s.args.capacity ?? 4), depth: nodes.get(parent).depth + 1, children: [] });
      nodes.get(parent).children.push(id);
      order.push(id);
      if (parent !== s.expected) fail(`relay tree: ${id.slice(0, 8)} assigned to ${parent === 'root' ? 'root' : parent.slice(0, 8)}`);
    } else if (s.op === 'rejoin') {
      const n = nodes.get(id);
      const lost = s.args.lostParent;
      nodes.get(lost).excluded = true;
      nodes.get(lost).children = nodes.get(lost).children.filter((c) => c !== id);
      const parent = place(id, new Set(subtree(id)));
      n.parent = parent; nodes.get(parent).children.push(id); redepth(id, nodes.get(parent).depth + 1);
      if (parent !== s.expected || parent === lost) fail('relay tree: rejoin');
    } else if (s.op === 'leave') {
      const leaver = nodes.get(id);
      const parent = nodes.get(leaver.parent);
      parent.children = parent.children.filter((c) => c !== id);
      order.splice(order.indexOf(id), 1);
      nodes.delete(id);
      const moved = [];
      for (const child of leaver.children) {
        const np = place(child, new Set(subtree(child)));
        nodes.get(child).parent = np; nodes.get(np).children.push(child); redepth(child, nodes.get(np).depth + 1);
        moved.push({ identityDigest: child, parent: np });
      }
      if (JSON.stringify(moved) !== JSON.stringify(s.expected)) fail('relay tree: leave');
    } else fail(`relay tree: step ${s.op}`);
  }
  if (v.capability !== 'swarm.v1') fail('capability token');
  for (const c of v.capabilityNegotiation) {
    const has = (x) => x.split(',').includes('swarm.v1');
    if ((has(c.local) && has(c.peer)) !== c.expected) fail('capability');
  }
  return { ok: true, version: v.specVersion, checks: v.accessDecisions.length, mldsaChecked: true };
}

// ---- 9 and A.5 items 3 and 4: signed grants
export function runGrantValidation(v = vectorFile('pal3-v0.7-grant-vectors.json')) {
  requireCnsa2();
  const fail = (m) => { throw new Error(`grant vectors (9): ${m}`); };
  if (v.specVersion !== '0.7.0') fail('specVersion must be 0.7.0');
  if (v.objects.length < 3 || v.rejected.length < 2) fail('fewer than 3 positive or 2 negative cases');
  const SUBJECTS = ['identity', 'device', 'group', 'link-capability', 'password', 'anonymous'];
  const decide = (o) => {
    if (o.domain !== 'pal3-grant-v1' || o.dsaContext !== 'pal3-grant-v1') fail(`${o.name}: domain and ML-DSA context must be pal3-grant-v1`);
    let body;
    try { body = decodePalCbor(unhex(o.bodyHex)); } catch { return 'E_PAL3_GRANT_INVALID'; }
    if (body.v !== 1 || body.requirePq !== true) return 'E_PAL3_GRANT_INVALID';
    if (body.watermark) return 'E_PAL3_GRANT_UNSUPPORTED_CONSTRAINT';
    if (!Buffer.isBuffer(body.issuerPk) || body.issuerPk.length !== SIZES.dsaPublicKey) return 'E_PAL3_GRANT_INVALID';
    if (hexOf(body.issuerPk) !== o.signer.pkHex) return 'E_PAL3_GRANT_ISSUER_MISMATCH';
    if (!entryVerifies(o)) return 'E_PAL3_GRANT_AUTH_FAILED';
    if (o.nowMs !== undefined && body.expiresAtMs > 0n && BigInt(o.nowMs) >= body.expiresAtMs) return 'E_PAL3_ACCESS_EXPIRED';
    return 'accepted';
  };
  for (const o of v.objects) {
    const got = decide(o);
    if (got !== 'accepted') fail(`${o.name}: ${got}`);
    if (entryVerifies({ ...o, dsaContext: `${o.dsaContext}x` })) fail(`${o.name}: a wrong ML-DSA context still verifies`);
    if (entryVerifies({ ...o, bodyHex: flipHex(o.bodyHex) })) fail(`${o.name}: a tampered body still verifies`);
    const body = decodePalCbor(unhex(o.bodyHex));
    if (hexOf(encodePalCbor(body)) !== o.bodyHex) fail(`${o.name}: the body is not in the canonical A.3 form`);
    if (!Array.isArray(body.operations) || [...body.operations].sort().join() !== body.operations.join() || new Set(body.operations).size !== body.operations.length) fail(`${o.name}: operations must be sorted and unique`);
    for (const key of ['v', 'grantId', 'issuerPk', 'subjectType', 'subjectId', 'resource', 'operations', 'issuedAtMs', 'notBeforeMs', 'expiresAtMs', 'maxReads', 'maxBytes', 'bandwidthBps', 'devicesMax', 'requirePq', 'watermark']) {
      if (!(key in body)) fail(`${o.name}: missing field ${key}`);
    }
    if (body.grantId.length !== 16 || !SUBJECTS.includes(body.subjectType)) fail(`${o.name}: grantId or subjectType`);
    if ((body.subjectType === 'identity' && body.subjectId.length !== 48) || (body.subjectType === 'device' && body.subjectId.length !== 64)) fail(`${o.name}: subjectId is an identity digest (and a device_id for a device)`);
    for (const k of Object.keys(body)) if (legacyKey.test(k)) fail(`${o.name}: Draft 0.6.x field ${k}`);
  }
  if (!v.objects.some((o) => 'futureField' in decodePalCbor(unhex(o.bodyHex)))) fail('no unknown-key case');
  const names = new Set(v.rejected.map((c) => c.expectedError));
  for (const needed of ['E_PAL3_GRANT_AUTH_FAILED', 'E_PAL3_ACCESS_EXPIRED', 'E_PAL3_GRANT_UNSUPPORTED_CONSTRAINT', 'E_PAL3_GRANT_ISSUER_MISMATCH', 'E_PAL3_GRANT_INVALID']) if (!names.has(needed)) fail(`no negative case for ${needed}`);
  for (const c of v.rejected) {
    const got = decide(c);
    if (got !== c.expectedError) fail(`${c.name}: expected ${c.expectedError}, got ${got}`);
  }
  return { ok: true, version: v.specVersion, positive: v.objects.length, negative: v.rejected.length, mldsaChecked: true };
}

// ---- 12.2 and A.5 item 7: extension bundles and publisher certificates
export function runExtensionSigningValidation(v = vectorFile('pal3-v0.7-extension-signing-vectors.json')) {
  requireCnsa2();
  const fail = (m) => { throw new Error(`extension signing vectors (12.2): ${m}`); };
  if (v.specVersion !== '0.7.0') fail('specVersion must be 0.7.0');
  if (v.bundles.length < 3 || v.rejected.length < 2) fail('fewer than 3 positive or 2 negative cases');
  const BUNDLE = { domain: 'pal3-ext-bundle-v1', dsaContext: 'pal3-ext-sig-v1' };
  const CERT = { domain: 'pal3-ext-publisher-cert-v1', dsaContext: 'pal3-ext-cert-v1' };
  const roots = v.trustedRoots.map((r) => r.pkHex);
  const now = BigInt(v.verifierNowMs);
  const covers = (patterns, value) => patterns.some((p) => {
    if (p === value) return true;
    if (p === '*' || !p.endsWith('*') || /^(exec|native):/.test(value)) return false;
    return value.startsWith(p.slice(0, -1));
  });
  const decide = (o) => {
    if (o.domain !== BUNDLE.domain || o.dsaContext !== BUNDLE.dsaContext) fail(`${o.name}: wrong labels for a bundle`);
    let body;
    try { body = decodePalCbor(unhex(o.bodyHex)); } catch { return 'E_PAL3_EXT_BUNDLE_INVALID'; }
    if (body.v !== 4 || !Buffer.isBuffer(body.signerPk) || body.signerPk.length !== SIZES.dsaPublicKey) return 'E_PAL3_EXT_BUNDLE_INVALID';
    if (hexOf(body.signerPk) !== o.signer.pkHex || !entryVerifies(o)) return 'E_PAL3_EXT_AUTH_FAILED';
    if (roots.includes(o.signer.pkHex)) return 'accepted';
    if (!body.publisherCert) return 'E_PAL3_EXT_UNTRUSTED_SIGNER';
    let env; let cert;
    try { env = decodePalCbor(body.publisherCert); cert = decodePalCbor(env.body); } catch { return 'E_PAL3_EXT_CERT_INVALID'; }
    if (cert.v !== 4 || !Buffer.isBuffer(cert.issuerPk) || !Buffer.isBuffer(cert.publisherPk) || !Buffer.isBuffer(env.sigMldsa87)) return 'E_PAL3_EXT_CERT_INVALID';
    const issuerHex = hexOf(cert.issuerPk);
    const certObject = { ...CERT, signer: { pkHex: issuerHex }, bodyHex: hexOf(env.body), sigMldsa87Hex: hexOf(env.sigMldsa87) };
    if (!roots.includes(issuerHex) || !entryVerifies(certObject)) return 'E_PAL3_EXT_CERT_INVALID';
    if (cert.expiresAtMs <= now || cert.issuedAtMs > now) return 'E_PAL3_EXT_CERT_INVALID';
    if (hexOf(cert.publisherPk) !== o.signer.pkHex) return 'E_PAL3_EXT_CERT_MISMATCH';
    if (!covers(cert.allowedExtensions, body.id) || !covers(cert.allowedExtensions, body.name)) return 'E_PAL3_EXT_SCOPE_VIOLATION';
    if (!body.permissions.every((p) => covers(cert.allowedPermissions, p))) return 'E_PAL3_EXT_PERMISSION_VIOLATION';
    return 'accepted';
  };
  for (const o of v.bundles) {
    const got = decide(o);
    if (got !== 'accepted') fail(`${o.name}: ${got}`);
    if (entryVerifies({ ...o, dsaContext: CERT.dsaContext })) fail(`${o.name}: verifies under the certificate ML-DSA context`);
    if (entryVerifies({ ...o, domain: CERT.domain })) fail(`${o.name}: verifies under the certificate message prefix`);
    if (hexOf(encodePalCbor(decodePalCbor(unhex(o.bodyHex)))) !== o.bodyHex) fail(`${o.name}: the body is not in the canonical A.3 form`);
    const body = decodePalCbor(unhex(o.bodyHex));
    if (body.contentDigest.length !== 48) fail(`${o.name}: contentDigest is 48 bytes`);
    for (const k of Object.keys(body)) if (legacyKey.test(k)) fail(`${o.name}: Draft 0.6.x field ${k}`);
  }
  if (!v.bundles.some((b) => b.trust === 'root') || !v.bundles.some((b) => b.trust === 'publisherCert')) fail('root-signed and delegated bundles are required');
  const delegated = v.bundles.find((b) => decodePalCbor(unhex(b.bodyHex)).publisherCert);
  for (const c of v.publisherCertificates) {
    if (c.domain !== CERT.domain || c.dsaContext !== CERT.dsaContext) fail(`${c.name}: wrong labels for a certificate`);
    if (!entryVerifies(c)) fail(`${c.name}: the signature does not verify`);
    const body = decodePalCbor(unhex(c.bodyHex));
    if (body.v !== 4 || hexOf(body.issuerPk) !== c.signer.pkHex || !roots.includes(c.signer.pkHex)) fail(`${c.name}: issuer key differs from the signer or is no trusted root`);
    if (!delegated || hexOf(body.publisherPk) !== delegated.signer.pkHex) fail(`${c.name}: the subject is not the signer of the delegated bundle`);
    for (const k of Object.keys(body)) if (legacyKey.test(k)) fail(`${c.name}: Draft 0.6.x field ${k}`);
  }
  for (const c of v.rejected) {
    const got = decide(c);
    if (got !== c.expectedError) fail(`${c.name}: expected ${c.expectedError}, got ${got}`);
  }
  for (const needed of ['E_PAL3_EXT_AUTH_FAILED', 'E_PAL3_EXT_UNTRUSTED_SIGNER', 'E_PAL3_EXT_CERT_MISMATCH', 'E_PAL3_EXT_CERT_INVALID', 'E_PAL3_EXT_SCOPE_VIOLATION', 'E_PAL3_EXT_PERMISSION_VIOLATION', 'E_PAL3_EXT_BUNDLE_INVALID']) {
    if (!v.rejected.some((c) => c.expectedError === needed)) fail(`no negative case for ${needed}`);
  }
  if (!v.rejected.some((c) => c.name === 'emptySignature' && c.sigMldsa87Hex === '')) fail('no stripped signature case');
  return { ok: true, version: v.specVersion, positive: v.bundles.length, negative: v.rejected.length, mldsaChecked: true };
}

// ---- 11.3 and A.1: device certificates and identity-signed revocation statements (shared with the multi-seal validator)
const CERT_TAGS = new Set([1, 3, 4, 6, 7, 8, 10]);
export function checkDeviceCert(bytes, identityPkHex, nowMs) {
  let entries;
  try { entries = decodeTlvList(bytes); } catch (e) { return { error: e.message }; }
  const t = new Map(entries);
  for (const [tag] of entries) {
    if (CERT_TAGS.has(tag) || (tag >= 0xc000)) continue;
    if (tag >= 0x8000) return { error: 'E_PAL3_UNSUPPORTED_CRITICAL_EXTENSION' };
    if (tag === 2 || tag === 5 || tag === 9) return { error: 'E_PAL3_CERT_INVALID' };
    return { error: 'E_PAL3_UNKNOWN_CORE_TAG' };
  }
  const bad = { error: 'E_PAL3_CERT_INVALID' };
  if (![1, 3, 4, 7, 8, 10].every((x) => t.has(x))) return bad;
  const flags = t.get(1);
  if (flags.length !== 1 || flags[0] > 1) return bad;
  if (t.get(3).length !== SIZES.dsaPublicKey || t.get(4).length !== 16 || t.get(7).length !== 8 || t.get(8).length !== 8 || t.get(10).length !== SIZES.dsaSignature) return bad;
  if (flags[0] === 1 ? t.has(6) : !(t.has(6) && t.get(6).length === SIZES.dsaPublicKey)) return bad;
  if (hexOf(t.get(3)) !== identityPkHex) return bad;
  const signed = encodeTlvList(entries.filter(([tag]) => tag !== 10));
  let ok = false;
  try { ok = verifySignedObject({ body: signed, sig: t.get(10), publicKey: t.get(3), prefix: 'pal3-devcert-v1' }); } catch { ok = false; }
  if (!ok) return bad;
  const issued = t.get(7).readBigUInt64BE();
  const expires = t.get(8).readBigUInt64BE();
  const now = BigInt(nowMs);
  if (expires > issued && expires - issued > 30n * 86_400_000n) return { error: 'E_PAL3_CERT_LIFETIME_EXCEEDED' };
  if (expires <= issued || now >= expires) return { error: 'E_PAL3_CERT_EXPIRED' };
  if (issued > now + 300000n) return { error: 'E_PAL3_CERT_FUTURE' };
  return { ok: true, flags: flags[0], deviceId: t.get(4), devicePk: t.get(6) ?? t.get(3), issued, expires };
}

export function checkRevocationStatement(bytes, trustedPkHex) {
  let entries;
  try { entries = decodeTlvList(bytes); } catch { return { error: 'E_PAL3_MALFORMED_TLV' }; }
  const t = new Map(entries);
  const bad = { error: 'E_PAL3_REVOCATION_INVALID' };
  if (entries.some(([tag]) => ![2, 3, 4, 5, 10].includes(tag)) || ![2, 3, 4, 5, 10].every((x) => t.has(x))) return bad;
  if (t.get(2).length !== SIZES.dsaPublicKey || t.get(3).length !== 8 || t.get(4).length !== 8 || t.get(5).length % 16 !== 0 || t.get(10).length !== SIZES.dsaSignature) return bad;
  if (hexOf(t.get(2)) !== trustedPkHex) return { error: 'E_PAL3_REVOCATION_ISSUER_MISMATCH' };
  const signed = encodeTlvList(entries.filter(([tag]) => tag !== 10));
  let ok = false;
  try { ok = verifySignedObject({ body: signed, sig: t.get(10), publicKey: t.get(2), prefix: 'pal3-revocation-v1' }); } catch { ok = false; }
  if (!ok) return bad;
  const revoked = new Set();
  for (let i = 0; i < t.get(5).length; i += 16) revoked.add(hexOf(t.get(5).subarray(i, i + 16)));
  return { ok: true, version: t.get(3).readBigUInt64BE(), revoked };
}

// 11.3 items 3 to 7
export function runDeviceRevocationValidation(v = vectorFile('pal3-v0.7-device-revocation-vectors.json')) {
  requireCnsa2();
  const fail = (m) => { throw new Error(`device revocation vectors (11.3): ${m}`); };
  if (v.specVersion !== '0.7.0') fail('specVersion must be 0.7.0');
  const ownerPk = v.identity.pkHex;
  if (hexOf(identityDigest(unhex(ownerPk))) !== v.identity.digestHex || hexOf(identityDigest(unhex(v.otherIdentity.pkHex))) !== v.otherIdentity.digestHex) fail('identity digest');
  if (v.certificates.length < 3 || v.certificatesRejected.length < 12 || v.receiverSequence.length < 15 || v.operations.length < 25 || v.handshakeRevocationVersion.length < 6) fail('too few cases');
  for (const c of v.certificates) {
    const r = checkDeviceCert(unhex(c.certHex), c.identity.pkHex, c.nowMs);
    if (!r.ok) fail(`${c.name}: ${r.error}`);
    if (hexOf(r.deviceId) !== c.deviceIdHex || r.flags !== c.flags || hexOf(r.devicePk) !== c.devicePkHex) fail(`${c.name}: fields`);
  }
  for (const c of v.certificatesRejected) {
    const r = checkDeviceCert(unhex(c.certHex), c.identity.pkHex, c.nowMs);
    if (r.error !== c.expectedError) fail(`${c.name}: expected ${c.expectedError}, got ${r.error ?? 'accepted'}`);
  }
  for (const code of ['E_PAL3_CERT_EXPIRED', 'E_PAL3_CERT_LIFETIME_EXCEEDED', 'E_PAL3_CERT_FUTURE', 'E_PAL3_CERT_INVALID', 'E_PAL3_UNSUPPORTED_CRITICAL_EXTENSION', 'E_PAL3_UNKNOWN_CORE_TAG']) {
    if (!v.certificatesRejected.some((c) => c.expectedError === code)) fail(`no certificate case for ${code}`);
  }
  for (const tag of [0x0002, 0x0005, 0x0009]) {
    if (!v.certificatesRejected.some((c) => c.expectedError === 'E_PAL3_CERT_INVALID' && tlvMap(unhex(c.certHex)).has(tag))) fail(`no certificate case with Draft 0.6.x tag ${tag}`);
  }
  for (const tag of [0x0001, 0x0009]) {
    if (!Object.values(v.statements).some((h) => { try { return tlvMap(unhex(h)).has(tag); } catch { return false; } })) fail(`no statement with Draft 0.6.x tag ${tag}`);
  }

  let held = null;
  let nowMs = v.certificates[0].nowMs;
  for (const s of v.receiverSequence) {
    if (s.op === 'import') {
      const r = checkRevocationStatement(unhex(v.statements[s.statement]), ownerPk);
      if (!r.ok) { if (r.error !== s.expectedError) fail(`${s.name}: expected ${s.expectedError}, got ${r.error}`); continue; }
      if (s.expectedError) fail(`${s.name}: accepted, expected ${s.expectedError}`);
      const applied = !held || r.version > held.version;
      if (applied) held = r;
      if (applied !== s.expected.applied || String(held.version) !== s.expected.version) fail(`${s.name}: applied/version`);
    } else {
      const r = checkDeviceCert(unhex(v.certificateHex[s.cert]), ownerPk, nowMs);
      if (!r.ok) fail(`${s.name}: certificate ${r.error}`);
      let err = null;
      if (held && (r.flags === 1 || held.revoked.has(hexOf(r.deviceId)))) err = 'E_PAL3_DEVICE_REVOKED';
      if (err !== s.expectedError) fail(`${s.name}: expected ${s.expectedError}, got ${err}`);
    }
  }
  if (String(held.version) !== v.finalStoredVersion) fail('finalStoredVersion');

  const digestKey = new Map();
  const identities = [[v.identity, 'owner'], [v.otherIdentity, 'other']];
  for (const [id] of identities) digestKey.set(id.digestHex, id.pkHex);
  for (const o of v.operations) {
    const session = o.caller === 'owner' ? v.identity : v.otherIdentity;
    const store = new Map();
    const statementOf = (key) => checkRevocationStatement(unhex(v.statements[key]), hexOf(tlvMap(unhex(v.statements[key])).get(2)));
    for (const key of o.held) { const r = statementOf(key); store.set(hexOf(tlvMap(unhex(v.statements[key])).get(2)), { key, version: r.version }); }
    let got;
    const open = o.op === 'device.revocation.get' && o.body.identity === undefined;
    if (!o.callerIsPal && !open) got = { error: 'E_PAL3_ACCESS_DENIED' };
    else if (!o.storeConfigured) got = { error: 'E_PAL3_UNSUPPORTED_OP' };
    else if (o.op === 'device.revocation.push') {
      const text = o.statementTextLength ? 'A'.repeat(o.statementTextLength) : o.body.statement;
      if (typeof text !== 'string' || text.length === 0 || text.length > 65536) got = { error: 'E_PAL3_INVALID_INPUT' };
      else if (o.trustedForCaller === 'other') got = { error: 'E_PAL3_ACCESS_DENIED' };
      else {
        const r = checkRevocationStatement(Buffer.from(text, 'base64'), session.pkHex);
        if (!r.ok) got = { error: r.error };
        else {
          const stored = store.get(session.pkHex);
          if (!stored && o.maxIdentities !== null && store.size >= o.maxIdentities) got = { error: 'E_BUSY' };
          else {
            const applied = !stored || r.version > stored.version;
            got = { ok: true, applied, version: String(applied ? r.version : stored.version) };
          }
        }
      }
    } else if (o.body.identity === undefined) {
      got = { ok: true, statement: o.ownStatement };
    } else if (!isHex(o.body.identity, 96)) got = { error: 'E_PAL3_INVALID_INPUT' };
    else {
      const pk = digestKey.get(o.body.identity);
      got = { ok: true, statement: (pk && store.get(pk)?.key) ?? null };
    }
    if (JSON.stringify(got) !== JSON.stringify(o.expected)) fail(`${o.name}: expected ${JSON.stringify(o.expected)}, got ${JSON.stringify(got)}`);
  }
  for (const h of v.handshakeRevocationVersion) {
    const refusedBy = h.responderAdvertises < h.initiatorHolds ? 'initiator' : h.initiatorAdvertises < h.responderHolds ? 'responder' : null;
    if (refusedBy !== h.expected.refusedBy || (refusedBy ? 'E_PAL3_STALE_REVOCATION' : null) !== h.expected.error) fail(`${h.name}: handshake`);
  }
  if (!Array.isArray(v.fetchDecisions) || v.fetchDecisions.length < 6) fail('too few fetch decisions');
  for (const d of v.fetchDecisions) {
    const fetch = BigInt(d.advertised) > BigInt(d.held ?? 0);
    if (fetch !== d.fetch) fail(`${d.name}: fetch decision`);
  }
  return {
    ok: true, version: v.specVersion, certificates: v.certificates.length, negative: v.certificatesRejected.length, steps: v.receiverSequence.length,
    operations: v.operations.length, handshake: v.handshakeRevocationVersion.length, mldsaChecked: true,
  };
}

// ---- 11.3 item 2 and 11.2 item 2: enrollment, receiver forms and caller binding
export function runEnrollmentBindingValidation(v = vectorFile('pal3-v0.7-enrollment-binding-vectors.json')) {
  const fail = (m) => { throw new Error(`enrollment and caller binding vectors (11.3 item 2, 11.2 item 2): ${m}`); };
  if (v.specVersion !== '0.7.0') fail('specVersion must be 0.7.0');
  const decideEnrollment = (c) => {
    if (c.deviceIdSource === 'derivedFromIdentityKey') return { action: 'reject', reason: 'deviceIdDerivedFromIdentity' };
    if (!c.identitySecretKeyPresent) return c.form === 'delegated' && c.expiresAtMs - c.nowMs > c.renewWindowMs ? { action: 'none', reason: 'notDueForRenewal' } : { action: 'none', reason: 'needsPairingIssuedCertificate' };
    if (c.form === 'selfCertified') return { action: 'enroll', newDeviceKeys: true, deviceIdSource: 'random16', certFlags: 0, keepsDeviceId: true };
    if (c.expiresAtMs - c.nowMs > c.renewWindowMs) return { action: 'none', reason: 'notDueForRenewal' };
    return { action: 'renew', newDeviceKeys: false, deviceIdSource: 'unchanged', certFlags: 0, keepsDeviceId: true };
  };
  for (const c of v.enrollment) if (JSON.stringify(decideEnrollment(c.input)) !== JSON.stringify(c.expected)) fail(`enrollment ${c.name}`);
  for (const n of ['selfCertifiedEnrollsOnFirstLoad', 'delegatedBeforeExpiryRenewsWithSameDeviceId', 'deviceIdMustNotBeDerivedFromTheIdentityKey']) if (!v.enrollment.some((c) => c.name === n)) fail(`missing enrollment case ${n}`);
  for (const c of v.receiverForms) {
    const accept = !(c.input.form === 'selfCertified' && c.input.revocationStatementHeld);
    if (accept !== c.expected.accept || (!accept && c.expected.error !== 'E_PAL3_DEVICE_REVOKED')) fail(`receiver form ${c.name}`);
  }
  for (const c of v.callerBinding) {
    const i = c.input;
    for (const id of [i.verifiedCertificateIdentity, i.claimedIdentity]) if (id !== null && !isHex(id, 96)) fail(`caller binding ${c.name}: identities are 96 hex characters of an identity digest`);
    const allowed = i.certificateVerified === true && i.verifiedCertificateIdentity !== null && (i.claimedIdentity === null || i.claimedIdentity === i.verifiedCertificateIdentity);
    if (allowed !== c.expected.allowed) fail(`caller binding ${c.name}`);
    if (allowed && i.claimedIdentity === null && c.expected.actsAs !== i.verifiedCertificateIdentity) fail(`caller binding ${c.name}: actsAs`);
  }
  return { ok: true, version: v.specVersion, enrollment: v.enrollment.length, receiverForms: v.receiverForms.length, callerBinding: v.callerBinding.length, mldsaChecked: false };
}

// ---- 11.4 and A.1: sealed_content v2, device_list, device_signed
export function runMultiSealValidation(v = vectorFile('pal3-v0.7-multi-seal-vectors.json')) {
  requireCnsa2();
  const fail = (m) => { throw new Error(`multi-seal vectors (11.4): ${m}`); };
  if (v.specVersion !== '0.7.0') fail('specVersion must be 0.7.0');
  const L = v.limits;
  if (L.wrapBytes !== 16 + 1568 + 48 || L.deviceListEntryBytes !== 16 + 1568 + 8 || L.deviceListMaxDevices !== L.maxRecipients - 1) fail('limits');
  const hk = (ikm, info, len) => hkdf384(ikm, null, info, len);
  const CONTEXT = /^[a-z0-9][a-z0-9._-]{0,63}$/;
  const keyIdOf = (ek) => sha384('pal3-enckey-v2', ek).subarray(0, 16);
  const keyUsable = (ek) => ek.length === SIZES.kemPublicKey && kemModulusCheck(ek);
  for (const [name, k] of Object.entries(v.keys)) {
    if (!kemPublicKey(unhex(k.mlkemSeedHex)).equals(unhex(k.mlkemEncapsulationKeyHex))) fail(`${name}: ML-KEM key does not come from the seed`);
    if (hexOf(keyIdOf(unhex(k.mlkemEncapsulationKeyHex))) !== k.keyIdHex) fail(`${name}: key_id`);
    if (!keyUsable(unhex(k.mlkemEncapsulationKeyHex))) fail(`${name}: key fails the modulus check`);
  }
  const headerDigest = (ctx, commitment) => sha384('pal3-seal-header-v1', Buffer.from([2, ctx.length]), ascii(ctx), commitment);
  const open = (sealedHex, who, context) => {
    let f;
    try { f = tlvMap(unhex(sealedHex), 65536 * 2); } catch { return { error: 'E_PAL3_SEAL_INVALID' }; }
    for (const tag of f.keys()) {
      if (tag >= 1 && tag <= 5) continue;
      if (tag < 0x8000) return { error: 'E_PAL3_SEAL_INVALID' };
      if (tag < 0xc000) return { error: 'E_PAL3_UNSUPPORTED_CRITICAL_EXTENSION' };
    }
    const ver = f.get(1); const ctx = f.get(2); const commit = f.get(3); const wraps = f.get(4); const ct = f.get(5);
    if (!ver || ver.length !== 1 || ver[0] !== 2) return { error: 'E_PAL3_SEAL_INVALID' };
    if (!ctx || !CONTEXT.test(ctx.toString('ascii'))) return { error: 'E_PAL3_SEAL_INVALID' };
    if (!commit || commit.length !== 32 || !ct || ct.length < 16 || ct.length > 32768 + 16) return { error: 'E_PAL3_SEAL_INVALID' };
    if (!wraps || wraps.length === 0 || wraps.length % L.wrapBytes !== 0 || wraps.length / L.wrapBytes > L.maxRecipients) return { error: 'E_PAL3_SEAL_INVALID' };
    if (ctx.toString('ascii') !== context) return { error: 'E_PAL3_SEAL_CONTEXT_MISMATCH' };
    const k = v.keys[who];
    const ek = unhex(k.mlkemEncapsulationKeyHex);
    const header = headerDigest(context, commit);
    let matched = false;
    for (let i = 0; i < wraps.length / L.wrapBytes; i++) {
      const w = wraps.subarray(i * L.wrapBytes, (i + 1) * L.wrapBytes);
      if (hexOf(w.subarray(0, 16)) !== k.keyIdHex) continue;
      matched = true;
      const kct = w.subarray(16, 16 + SIZES.kemCiphertext);
      const km = hk(Buffer.concat([kemDecapsulate(unhex(k.mlkemSeedHex), kct), sha384(ek), sha384(kct)]), 'pal3-seal-wrap-v2', 44);
      const ck = aesGcmOpen(km.subarray(0, 32), km.subarray(32, 44), w.subarray(16 + SIZES.kemCiphertext), header);
      if (!ck || !hk(ck, 'pal3-seal-commit-v1', 32).equals(commit)) continue;
      const plain = aesGcmOpen(hk(ck, 'pal3-seal-key-v1', 32), Buffer.alloc(12), ct, header);
      if (plain) return { plaintext: plain };
    }
    return { error: matched ? 'E_PAL3_SEAL_AUTH_FAILED' : 'E_PAL3_SEAL_NO_RECIPIENT' };
  };
  for (const c of v.sealedContent) {
    const parts = tlvMap(unhex(c.sealedHex));
    if (parts.get(1)?.[0] !== 2) fail(`${c.name}: version`);
    for (const who of Object.keys(v.keys)) {
      const r = open(c.sealedHex, who, c.context);
      if (c.recipients.includes(who)) {
        if (r.error) fail(`${c.name}: ${who} must open it, got ${r.error}`);
        if (hexOf(r.plaintext) !== c.plaintextHex) fail(`${c.name}: ${who} reads another plaintext`);
      } else if (r.error !== 'E_PAL3_SEAL_NO_RECIPIENT') fail(`${c.name}: ${who} is no recipient but got ${r.error || 'a plaintext'}`);
    }
    const wraps = parts.get(4);
    if (wraps.length !== c.wraps * L.wrapBytes) fail(`${c.name}: wrap count`);
    c.recipients.forEach((who, i) => { if (hexOf(wraps.subarray(i * L.wrapBytes, i * L.wrapBytes + 16)) !== v.keys[who].keyIdHex) fail(`${c.name}: wrap ${i} is not addressed to ${who}`); });
    const cts = new Set(c.recipients.map((_, i) => hexOf(wraps.subarray(i * L.wrapBytes + 16, i * L.wrapBytes + 16 + SIZES.kemCiphertext))));
    if (cts.size !== c.recipients.length) fail(`${c.name}: an encapsulation is reused across wraps`);
  }
  if (!v.sealedContent.some((c) => c.recipients.includes('deviceA')) || !v.sealedContent.some((c) => c.recipients.length === 1)) fail('device and identity-only cases are required');
  for (const r of v.sealedRejected) {
    const got = open(r.sealedHex, r.openAs, r.context);
    if ((got.error || 'accepted') !== r.expectedError) fail(`${r.name}: expected ${r.expectedError}, got ${got.error || 'accepted'}`);
  }
  const split = v.sealedRejected.find((r) => r.name === 'senderWrapsAnotherContentKeyForADevice');
  if (!split || open(split.sealedHex, 'identity', 'message').error) fail('the split-key message must still open for the identity');
  for (const r of v.sealRejected) {
    const ek = r.mlkemEncapsulationKeyHex ? unhex(r.mlkemEncapsulationKeyHex) : null;
    let got = 'accepted';
    if (!CONTEXT.test(r.context) || r.plaintextLength > L.maxPlaintextBytes || r.recipientCount < 1 || r.duplicateKey) got = 'E_PAL3_SEAL_INVALID';
    if (r.recipientCount > L.maxRecipients) got = 'E_PAL3_SEAL_TOO_MANY_RECIPIENTS';
    if (ek && !keyUsable(ek)) got = 'E_PAL3_SEAL_KEY_INVALID';
    if (got !== r.expectedError) fail(`${r.name}: expected ${r.expectedError}, got ${got}`);
  }
  if (!v.sealRejected.some((r) => r.expectedError === 'E_PAL3_SEAL_KEY_INVALID' && r.mlkemEncapsulationKeyHex && unhex(r.mlkemEncapsulationKeyHex).length === SIZES.kemPublicKey)) fail('no modulus-check case');

  const identityPk = v.identity.pkHex;
  if (hexOf(identityDigest(unhex(identityPk))) !== v.identity.digestHex) fail('identity digest');
  const certs = {};
  for (const [name, c] of Object.entries(v.certificates)) {
    const r = checkDeviceCert(unhex(c.certHex), identityPk, c.nowMs);
    if (!r.ok) fail(`${name}: certificate ${r.error}`);
    if (hexOf(r.deviceId) !== c.deviceIdHex) fail(`${name}: device_id`);
    const ext = tlvMap(unhex(c.certHex)).get(0xc010);
    if (!ext || hexOf(ext) !== c.extensionHex || ext.length !== SIZES.kemPublicKey) fail(`${name}: the encryption key extension must be present`);
    if (c.extensionTag < 0xc000) fail('tag 0xC010 must be in the comprehension-optional range');
    certs[name] = { bytes: unhex(c.certHex), ek: ext };
  }
  if (hexOf(certs.deviceA.ek) !== v.keys.deviceA.mlkemEncapsulationKeyHex) fail('deviceA: extension key is the device encryption key');

  const LIST_TAGS = new Set([2, 3, 4, 5, 6, 7, 8, 10, 11]);
  const trustOf = (name) => (name === 'stranger' ? v.strangerIdentity : v.identity);
  const checkList = (listHex, nowMs, trusted, known = []) => {
    let f;
    try { f = tlvMap(unhex(listHex), 65536); } catch { return { error: 'E_PAL3_DEVICE_LIST_INVALID' }; }
    const invalid = { error: 'E_PAL3_DEVICE_LIST_INVALID' };
    for (const tag of f.keys()) {
      if (LIST_TAGS.has(tag) || tag >= 0xc000) continue;
      if (tag >= 0x8000) return { error: 'E_PAL3_UNSUPPORTED_CRITICAL_EXTENSION' };
      return invalid;
    }
    for (const [t, n] of [[2, SIZES.dsaPublicKey], [3, SIZES.kemPublicKey], [4, 8], [5, 8], [6, 8], [7, 8], [10, SIZES.dsaSignature]]) if (f.get(t)?.length !== n) return invalid;
    if (!f.has(8) || !f.has(11)) return invalid;
    if (hexOf(identityDigest(f.get(2))) !== trusted.digestHex) return { error: 'E_PAL3_DEVICE_LIST_ISSUER_MISMATCH' };
    const signed = encodeTlvList([...f].filter(([t]) => t !== 10));
    let ok = false;
    try { ok = verifySignedObject({ body: signed, sig: f.get(10), publicKey: f.get(2), prefix: 'pal3-devlist-v1' }); } catch { ok = false; }
    if (!ok) return invalid;
    const revision = f.get(4).readBigUInt64BE(); const issued = f.get(6).readBigUInt64BE(); const expires = f.get(7).readBigUInt64BE();
    if (revision < 1n || expires <= issued || expires - issued > BigInt(L.deviceListMaxLifetimeMs)) return invalid;
    if (issued > BigInt(nowMs + L.maxClockSkewMs)) return invalid;
    if (BigInt(nowMs) >= expires) return { error: 'E_PAL3_DEVICE_LIST_STALE' };
    const caps = f.get(8).length ? f.get(8).toString('ascii').split(',') : [];
    if (caps.some((x) => !CONTEXT.test(x)) || caps.join() !== [...new Set(caps)].sort().join()) return invalid;
    const entries = f.get(11);
    if (entries.length % L.deviceListEntryBytes !== 0 || entries.length / L.deviceListEntryBytes > L.deviceListMaxDevices) return invalid;
    const devices = [];
    for (let o = 0; o < entries.length; o += L.deviceListEntryBytes) {
      const id = entries.subarray(o, o + 16);
      if (devices.length && Buffer.compare(unhex(devices.at(-1).id), id) >= 0) return invalid;
      devices.push({ id: hexOf(id), ek: entries.subarray(o + 16, o + 16 + SIZES.kemPublicKey), certExpires: Number(entries.readBigUInt64BE(o + 16 + SIZES.kemPublicKey)) });
    }
    for (const d of devices) if (!keyUsable(d.ek)) return { error: 'E_PAL3_SEAL_KEY_INVALID' };
    if (!keyUsable(f.get(3))) return { error: 'E_PAL3_SEAL_KEY_INVALID' };
    for (const certHex of known) {
      const cf = tlvMap(unhex(certHex));
      const d = devices.find((x) => x.id === hexOf(cf.get(4)));
      if (d && cf.has(0xc010) && !d.ek.equals(cf.get(0xc010))) return invalid;
    }
    return { revision, revocationVersion: f.get(5).readBigUInt64BE(), issued: Number(issued), expires: Number(expires), caps, devices, encKey: hexOf(f.get(3)), digest: trusted.digestHex };
  };
  const byName = new Map();
  for (const l of v.deviceLists) {
    const r = checkList(l.listHex, l.nowMs, v.identity);
    if (r.error) fail(`${l.name}: ${r.error}`);
    if (String(r.revision) !== l.revision || String(r.revocationVersion) !== l.revocationVersion || r.issued !== l.issuedAtMs || r.expires !== l.expiresAtMs || r.caps.join() !== l.capabilities.join() || r.devices.map((d) => d.id).join() !== l.deviceIds.join()) fail(`${l.name}: fields`);
    if (r.encKey !== v.keys.identity.mlkemEncapsulationKeyHex) fail(`${l.name}: identity encryption key`);
    byName.set(l.name, r);
  }
  if (v.deviceListsRejected.length < 12) fail('fewer than 12 list rejections');
  for (const l of v.deviceListsRejected) {
    const r = checkList(l.listHex, l.nowMs, trustOf(l.trustedIdentity), l.knownCertificatesHex);
    if ((r.error || 'accepted') !== l.expectedError) fail(`${l.name}: expected ${l.expectedError}, got ${r.error || 'accepted'}`);
  }
  for (const tag of [1, 9]) if (!v.deviceListsRejected.some((l) => tlvMap(unhex(l.listHex)).has(tag))) fail(`no list case with Draft 0.6.x tag ${tag}`);

  const stored = new Map();
  const revoked = new Set();
  let statementVersion = 0n;
  for (const s of v.receiverSequence) {
    if (s.op === 'importList') {
      const r = byName.get(s.list);
      if (s.pinnedEncKeysOf) {
        const got = r.encKey !== v.keys[s.pinnedEncKeysOf].mlkemEncapsulationKeyHex ? 'E_PAL3_DEVICE_LIST_ENCKEY_CHANGED' : 'accepted';
        if (got !== s.expectedError) fail(`${s.name}: expected ${s.expectedError}, got ${got}`);
        continue;
      }
      const prev = stored.get(r.digest);
      const applied = !prev || prev.revision < r.revision;
      if (applied) stored.set(r.digest, r);
      if (applied !== s.expected.applied || String(stored.get(r.digest).revision) !== s.expected.revision) fail(`${s.name}: applied ${applied}`);
    } else if (s.op === 'importRevocation') {
      const r = checkRevocationStatement(unhex(v.statements[s.statement]), identityPk);
      if (!r.ok) fail(`${s.name}: ${r.error}`);
      for (const id of r.revoked) revoked.add(id);
      statementVersion = r.version;
    } else {
      const list = stored.get(v.identity.digestHex);
      const rec = [{ kind: 'identity', keyIdHex: hexOf(keyIdOf(unhex(list.encKey))), deviceIdHex: null }];
      const skipped = [];
      for (const d of list.devices) {
        if (s.nowMs >= list.expires) skipped.push({ deviceIdHex: d.id, reason: 'list-expired' });
        else if (d.certExpires <= s.nowMs) skipped.push({ deviceIdHex: d.id, reason: 'certificate-expired' });
        else if (revoked.has(d.id)) skipped.push({ deviceIdHex: d.id, reason: 'revoked' });
        else rec.push({ kind: 'device', keyIdHex: hexOf(keyIdOf(d.ek)), deviceIdHex: d.id });
      }
      if (JSON.stringify(rec) !== JSON.stringify(s.expectedRecipients) || JSON.stringify(skipped) !== JSON.stringify(s.expectedSkipped)) fail(`${s.name}: recipients`);
    }
  }
  if (statementVersion !== 1n) fail('the sequence must hold a revocation statement');

  const checkSigned = (c) => {
    const bad = 'E_PAL3_DEVICE_SIG_INVALID';
    let f;
    try { f = tlvMap(unhex(c.signedHex)); } catch { return bad; }
    if (f.has(3) || [...f.keys()].some((t) => ![1, 2, 4].includes(t))) return bad;
    if (f.get(1)?.length !== 48 || f.get(4)?.length !== SIZES.dsaSignature) return bad;
    const certBytes = f.get(2) || (c.knownCertificatesHex || []).map(unhex).find((b) => sha384(b).equals(f.get(1)));
    if (!certBytes) return 'E_PAL3_DEVICE_CERT_UNKNOWN';
    if (!sha384(certBytes).equals(f.get(1))) return bad;
    let cf;
    try { cf = tlvMap(certBytes); } catch { return 'E_PAL3_CERT_INVALID'; }
    const certIdentity = cf.get(3);
    if (!certIdentity) return 'E_PAL3_CERT_INVALID';
    const r = checkDeviceCert(certBytes, hexOf(certIdentity), c.nowMs);
    if (!r.ok) return r.error;
    if (hexOf(identityDigest(certIdentity)) !== trustOf(c.trustedIdentity).digestHex) return 'E_PAL3_DEVICE_SIG_ISSUER_MISMATCH';
    if (c.statementHex) {
      const s = checkRevocationStatement(unhex(c.statementHex), hexOf(certIdentity));
      if (!s.ok) return bad;
      if (r.flags === 1 || s.revoked.has(hexOf(r.deviceId))) return 'E_PAL3_DEVICE_REVOKED';
    }
    const signedBody = Buffer.concat([Buffer.from([c.context.length]), ascii(c.context), unhex(c.bodyHex)]);
    let ok = false;
    try { ok = verifySignedObject({ body: signedBody, sig: f.get(4), publicKey: r.devicePk, prefix: 'pal3-devsig-v1' }); } catch { ok = false; }
    return ok ? 'accepted' : bad;
  };
  for (const c of v.deviceSigned) {
    const got = checkSigned(c);
    if (got !== 'accepted') fail(`${c.name}: ${got}`);
  }
  if (v.deviceSignedRejected.length < 10) fail('fewer than 10 device-signed rejections');
  for (const c of v.deviceSignedRejected) {
    const got = checkSigned(c);
    if (got !== c.expectedError) fail(`${c.name}: expected ${c.expectedError}, got ${got}`);
  }
  return {
    ok: true, version: v.specVersion, sealed: v.sealedContent.length,
    negative: v.sealedRejected.length + v.sealRejected.length + v.deviceListsRejected.length + v.deviceSignedRejected.length,
    lists: v.deviceLists.length, signed: v.deviceSigned.length, mldsaChecked: true,
  };
}

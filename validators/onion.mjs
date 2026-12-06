// Independent validator for pal3-v0.7-onion4-vectors.json (spec section 15), node:crypto only (cnsa2.mjs).
import { readFileSync } from 'node:fs';
import { timingSafeEqual } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { aesCtrStream, hkdf384, hmac384, kemDecapsulate, kemPublicKey, sha384 } from '../cnsa2.mjs';

const MAX_HOPS = 3;
const CT = 1568;
const ID = 48;
const MAC = 48;
const HOP_SLOT = 1 + ID + MAC + CT;
const BETA_LEN = MAX_HOPS * HOP_SLOT;
const HEADER_LEN = CT + BETA_LEN + MAC;
const LEN = 2;
const FRAG_HEADER = 12;
const MIN_CELL = 7168;
const MAX_CELL = 16384;

const load = () => JSON.parse(readFileSync(fileURLToPath(new URL('../test-vectors/v3/pal3-v0.7-onion4-vectors.json', import.meta.url)), 'utf8'));
const unhex = (h) => Buffer.from(h, 'hex');
const hex = (b) => Buffer.from(b).toString('hex');
const xor = (a, b) => {
  if (a.length !== b.length) throw new Error(`xor length mismatch ${a.length} vs ${b.length}`);
  return Buffer.from(a.map((x, i) => x ^ b[i]));
};
const stream = (key, len) => aesCtrStream(key, len);

function hopKeys(s, ct, ek) {
  const salt = sha384(ct, ek);
  return {
    rho: hkdf384(s, salt, 'pal3-onion4-rho-v1', 32),
    mu: hkdf384(s, salt, 'pal3-onion4-mu-v1', 48),
    pi: hkdf384(s, salt, 'pal3-onion4-pi-v1', 32),
    replayKey: sha384('pal3-onion4-replay-v1', Buffer.from([0x00]), ct),
  };
}

// Relay processing of section 15.5, steps 1 to 10.
function processHop(cell, kemSeed, seen = new Set()) {
  if (cell.length < MIN_CELL || cell.length > MAX_CELL) return { error: 'E_ONION_INVALID' };
  const ct = cell.subarray(0, CT);
  const beta = cell.subarray(CT, CT + BETA_LEN);
  const gamma = cell.subarray(CT + BETA_LEN, HEADER_LEN);
  const delta = cell.subarray(HEADER_LEN);
  const ek = kemPublicKey(kemSeed);
  const replayKey = sha384('pal3-onion4-replay-v1', Buffer.from([0x00]), ct);
  if (seen.has(hex(replayKey))) return { error: 'E_REPLAY' };
  const s = kemDecapsulate(kemSeed, ct);
  const k = hopKeys(s, ct, ek);
  if (!timingSafeEqual(gamma, hmac384(k.mu, ct, beta, delta))) return { error: 'E_UNAUTHORIZED' };
  seen.add(hex(replayKey));
  const B = xor(Buffer.concat([beta, Buffer.alloc(HOP_SLOT)]), stream(k.rho, BETA_LEN + HOP_SLOT));
  const hopType = B[0];
  const nextHop = B.subarray(1, 49);
  const nextMac = B.subarray(49, 97);
  const nextCt = B.subarray(97, HOP_SLOT);
  const nextBeta = B.subarray(HOP_SLOT, HOP_SLOT + BETA_LEN);
  const nextDelta = xor(delta, stream(k.pi, delta.length));
  if (hopType === 0x01) return { ok: true, hopType, nextHop, s, ...k, forwarded: Buffer.concat([nextCt, nextBeta, nextMac, nextDelta]) };
  if (hopType === 0x02) {
    const length = nextDelta.readUInt16BE(0);
    if (length > nextDelta.length - LEN) return { error: 'E_ONION_INVALID' };
    return { ok: true, hopType, nextHop, s, ...k, payloadField: nextDelta, payload: nextDelta.subarray(LEN, LEN + length) };
  }
  return { error: 'E_ONION_INVALID' };
}

// Sender of section 15.5, rebuilt from the stored ciphertexts, payload field and tailPad.
function senderCell(path) {
  const n = path.hops.length;
  const dLen = path.cellSize - HEADER_LEN;
  const payloadField = unhex(path.payloadFieldHex);
  const keys = path.hops.map((h) => hopKeys(unhex(h.sharedSecretHex), unhex(h.ctHex), unhex(h.relayKemPublicKeyHex)));
  const deltas = new Array(n);
  let cur = payloadField;
  for (let i = n - 1; i >= 0; i--) { cur = xor(cur, stream(keys[i].pi, dLen)); deltas[i] = cur; }
  const phis = [Buffer.alloc(0)];
  for (let k = 1; k < n; k++) {
    const ks = stream(keys[k - 1].rho, BETA_LEN + HOP_SLOT);
    phis.push(xor(Buffer.concat([phis[k - 1], Buffer.alloc(HOP_SLOT)]), ks.subarray(BETA_LEN + HOP_SLOT - k * HOP_SLOT)));
  }
  const tailPad = unhex(path.tailPadHex);
  const slot = Buffer.concat([Buffer.from([path.hops[n - 1].hopType]), unhex(path.destinationIdentityDigestHex), Buffer.alloc(MAC + CT), tailPad]);
  const betas = new Array(n);
  const gammas = new Array(n);
  const cts = path.hops.map((h) => unhex(h.ctHex));
  betas[n - 1] = Buffer.concat([xor(slot, stream(keys[n - 1].rho, BETA_LEN).subarray(0, slot.length)), phis[n - 1]]);
  gammas[n - 1] = hmac384(keys[n - 1].mu, cts[n - 1], betas[n - 1], deltas[n - 1]);
  for (let i = n - 2; i >= 0; i--) {
    const plain = Buffer.concat([Buffer.from([0x01]), unhex(path.hops[i + 1].relayIdentityDigestHex), gammas[i + 1], cts[i + 1], betas[i + 1].subarray(0, BETA_LEN - HOP_SLOT)]);
    betas[i] = xor(plain, stream(keys[i].rho, BETA_LEN));
    gammas[i] = hmac384(keys[i].mu, cts[i], betas[i], deltas[i]);
  }
  return cts.map((ct, i) => Buffer.concat([ct, betas[i], gammas[i], deltas[i]]));
}

// Fragment-set rules of section 15.6; returns an error identifier or the reassembled payload.
function reassemble(fragments, cellSize) {
  const dataMax = cellSize - HEADER_LEN - LEN - FRAG_HEADER;
  if (fragments.length === 0) return { error: 'E_ONION_INVALID' };
  const parsed = fragments.map((f) => ({ id: f.subarray(0, 8).toString('hex'), index: f.readUInt16BE(8), count: f.readUInt16BE(10), data: f.subarray(FRAG_HEADER) }));
  const { id, count } = parsed[0];
  if (count === 0) return { error: 'E_ONION_INVALID' };
  for (const p of parsed) {
    if (p.index >= p.count || p.id !== id || p.count !== count) return { error: 'E_ONION_INVALID' };
  }
  const byIndex = new Map(parsed.map((p) => [p.index, p]));
  if (byIndex.size !== count) return { error: 'E_ONION_INVALID' };
  const ordered = [...byIndex.keys()].sort((a, b) => a - b).map((i) => byIndex.get(i));
  for (const [i, p] of ordered.entries()) {
    if (p.data.length > dataMax || (i < count - 1 && p.data.length !== dataMax)) return { error: 'E_ONION_INVALID' };
  }
  return { ok: true, payload: Buffer.concat(ordered.map((p) => p.data)) };
}

export function runOnion4Validation(v = load()) {
  const fail = (m) => { throw new Error(`onion4 vector: ${m}`); };
  if (v.specVersion !== '0.7.0') fail('specVersion must be 0.7.0');
  if (v.capability !== 'onion/4') fail('capability must be onion/4');
  const K = v.constants;
  if (K.maxHops !== MAX_HOPS || K.ctBytes !== CT || K.idBytes !== ID || K.macBytes !== MAC || K.hopSlotBytes !== 1665 || K.betaBytes !== 4995 || K.headerBytes !== 6611 || K.lengthBytes !== LEN || K.fragHeaderBytes !== FRAG_HEADER) fail('constants mismatch');
  if (K.defaultCellSize !== 8192 || K.minCellSize !== MIN_CELL || K.maxCellSize !== MAX_CELL || K.deltaBytes8192 !== 1581 || K.capacity8192 !== 1579 || K.fragmentDataBytes8192 !== 1567) fail('size constants mismatch');
  for (const s of v.sizes) {
    if (s.headerBytes !== HEADER_LEN || s.deltaBytes !== s.cellSize - HEADER_LEN || s.capacity !== s.cellSize - 6613 || s.fragmentDataBytes !== s.cellSize - 6625) fail(`size table mismatch for ${s.cellSize}`);
  }

  let verifiedHops = 0;
  for (const label of ['threeHop', 'twoHop', 'oneHop', 'fullCapacity']) {
    const path = v[label];
    const n = path.hops.length;
    if (path.hopCount !== n || n < 1 || n > MAX_HOPS) fail(`${label}: hop count`);
    const D = unhex(path.destinationIdentityDigestHex);
    const field = unhex(path.payloadFieldHex);
    const payload = unhex(path.payloadHex);
    if (field.length !== path.cellSize - HEADER_LEN || field.readUInt16BE(0) !== payload.length || !field.subarray(LEN, LEN + payload.length).equals(payload)) fail(`${label}: payload field`);
    if (unhex(path.tailPadHex).length !== (MAX_HOPS - n) * HOP_SLOT) fail(`${label}: tailPad length`);
    for (const h of path.hops) {
      if (!kemPublicKey(unhex(h.relayKemSeedHex)).equals(unhex(h.relayKemPublicKeyHex))) fail(`${label}: relay public key does not match its seed`);
      if (!kemDecapsulate(unhex(h.relayKemSeedHex), unhex(h.ctHex)).equals(unhex(h.sharedSecretHex))) fail(`${label}: stored ciphertext does not decapsulate to the stored secret`);
    }
    const sent = senderCell(path);
    let wire = unhex(path.hops[0].cellHex);
    for (let i = 0; i < n; i++) {
      const h = path.hops[i];
      if (wire.length !== path.cellSize || hex(wire) !== h.cellHex) fail(`${label} hop ${i}: wire cell mismatch`);
      if (!sent[i].equals(wire)) fail(`${label} hop ${i}: sender recomputation differs`);
      const r = processHop(wire, unhex(h.relayKemSeedHex));
      if (!r.ok) fail(`${label} hop ${i}: unexpected ${r.error}`);
      if (hex(r.rho) !== h.rhoHex || hex(r.mu) !== h.muHex || hex(r.pi) !== h.piHex || hex(r.replayKey) !== h.replayKeyHex || hex(r.s) !== h.sharedSecretHex) fail(`${label} hop ${i}: derived keys differ`);
      if (r.hopType !== h.hopType || hex(r.nextHop) !== h.nextHopHex) fail(`${label} hop ${i}: routing`);
      if (i < n - 1) {
        if (r.hopType !== 1 || hex(r.nextHop) !== path.hops[i + 1].relayIdentityDigestHex) fail(`${label} hop ${i}: next hop`);
        if (hex(r.forwarded) !== h.forwardedCellHex) fail(`${label} hop ${i}: forwarded cell`);
        wire = r.forwarded;
      } else {
        if (r.hopType !== 2 || !r.nextHop.equals(D)) fail(`${label}: exit routing`);
        if (!r.payloadField.equals(field) || !r.payload.equals(payload)) fail(`${label}: delivered payload`);
      }
      verifiedHops++;
    }
  }

  const f = v.fragmentation;
  const frags = f.fragmentsHex.map(unhex);
  const chunk = f.cellSize - HEADER_LEN - LEN - FRAG_HEADER;
  const expected = Buffer.from(Array.from({ length: f.payloadLength }, (_, i) => i & 0xff));
  if (f.payloadLength <= f.cellSize - 6613 || f.fragmentCount !== Math.ceil(f.payloadLength / chunk) || frags.length !== f.fragmentCount) fail('fragmentation: count');
  frags.forEach((fr, i) => {
    if (fr.length > f.cellSize - 6613 || fr.subarray(0, 8).toString('hex') !== f.messageIdHex || fr.readUInt16BE(8) !== i || fr.readUInt16BE(10) !== f.fragmentCount) fail(`fragmentation: header ${i}`);
    if (!fr.subarray(FRAG_HEADER).equals(expected.subarray(i * chunk, (i + 1) * chunk))) fail(`fragmentation: data ${i}`);
  });
  const re = reassemble(frags, f.cellSize);
  if (!re.ok || !re.payload.equals(expected)) fail('fragmentation: reassembly');

  if (!Array.isArray(v.rejected) || v.rejected.length < 15) fail('fewer than 15 rejected cases');
  for (const c of v.rejected) {
    const res = c.fragmentsHex ? reassemble(c.fragmentsHex.map(unhex), c.cellSize) : processHop(unhex(c.cellHex), unhex(c.relayKemSeedHex), new Set(c.seenReplayKeysHex || []));
    if (res.ok || res.error !== c.expectedError) fail(`rejected ${c.name}: expected ${c.expectedError}, got ${res.ok ? 'accepted' : res.error}`);
  }
  return { ok: true, version: v.specVersion, hops: verifiedHops, rejected: v.rejected.length, fragments: frags.length };
}

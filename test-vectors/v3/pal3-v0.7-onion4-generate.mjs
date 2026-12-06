// Generates pal3-v0.7-onion4-vectors.json: onion/4 relay cells of section 15 (ML-KEM-1024 per hop, Sphinx-style filler).
// Deterministic: every encapsulation, fill and tailPad is derived from fixed labels.
// Run: node test-vectors/v3/pal3-v0.7-onion4-generate.mjs --pal-core <pal-core checkout> [--out file]
import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { loadCnsa2, palCoreArg } from '../../bin/cnsa2-reference.mjs';

const { palCore, out } = palCoreArg('node test-vectors/v3/pal3-v0.7-onion4-generate.mjs --pal-core <pal-core checkout> [--out file]');
const { crypto: c, encapsulate, seed, identity } = await loadCnsa2(palCore);

const MAX_HOPS = 3;
const CT = 1568;
const ID = 48;
const MAC = 48;
const HOP_SLOT = 1 + ID + MAC + CT; // 1665
const BETA_LEN = MAX_HOPS * HOP_SLOT; // 4995
const HEADER_LEN = CT + BETA_LEN + MAC; // 6611
const LEN = 2;
const FRAG_HEADER = 12;
const MIN_CELL = 7168;
const MAX_CELL = 16384;
const DEFAULT_CELL = 8192;

const deltaLen = (cellSize) => cellSize - HEADER_LEN;
const cellCapacity = (cellSize) => deltaLen(cellSize) - LEN;
const hex = (b) => Buffer.from(b).toString('hex');

function labelBytes(label, length) {
  const parts = [];
  for (let i = 0; parts.length * 48 < length; i++) parts.push(seed(`onion4 ${label} ${i}`, 48));
  return Buffer.concat(parts).subarray(0, length);
}

const xorBuf = (a, b) => {
  if (a.length !== b.length) throw new Error(`xor length mismatch: ${a.length} vs ${b.length}`);
  const o = Buffer.alloc(a.length);
  for (let i = 0; i < a.length; i++) o[i] = a[i] ^ b[i];
  return o;
};
const stream = (key, len) => c.streamXor(key, Buffer.alloc(16), Buffer.alloc(len));
const mac = (mu, ct, beta, delta) => c.hmac(mu, ct, beta, delta);

function hopKeys(s, ct, ek) {
  const salt = c.hash(ct, ek);
  return {
    rho: c.hkdf(s, salt, 'pal3-onion4-rho-v1', 32),
    mu: c.hkdf(s, salt, 'pal3-onion4-mu-v1', 48),
    pi: c.hkdf(s, salt, 'pal3-onion4-pi-v1', 32),
    replayKey: c.hash('pal3-onion4-replay-v1', Buffer.from([0x00]), ct),
  };
}

const relayIdentities = [1, 2, 3].map((n) => identity(`onion-relay-${n}`));
const destination = identity('onion-destination');

function buildCell({ label, cellSize, relays, payload, overrideHopType = null, overrideLength = null }) {
  const n = relays.length;
  const dLen = deltaLen(cellSize);
  const cap = cellCapacity(cellSize);
  if (payload.length > cap) throw new Error('payload exceeds capacity');
  const eks = relays.map((r) => r.kem.publicKey);
  const digests = relays.map((r) => r.identityDigest);
  const D = destination.identityDigest;

  const cts = [];
  const shared = [];
  const keys = [];
  for (let i = 0; i < n; i++) {
    const e = encapsulate(eks[i], `onion4-${label}-hop-${i}`, relays[i].kem.secretKey);
    cts.push(e.ciphertext);
    shared.push(e.sharedSecret);
    keys.push(hopKeys(e.sharedSecret, e.ciphertext, eks[i]));
  }

  const payloadField = Buffer.concat([Buffer.alloc(LEN), payload, labelBytes(`${label} fill`, cap - payload.length)]);
  payloadField.writeUInt16BE(overrideLength ?? payload.length, 0);

  const deltas = new Array(n);
  let cur = payloadField;
  for (let i = n - 1; i >= 0; i--) {
    cur = xorBuf(cur, stream(keys[i].pi, dLen));
    deltas[i] = cur;
  }

  const phis = [Buffer.alloc(0)];
  for (let k = 1; k < n; k++) {
    const ext = Buffer.concat([phis[k - 1], Buffer.alloc(HOP_SLOT)]);
    const ks = stream(keys[k - 1].rho, BETA_LEN + HOP_SLOT);
    phis.push(xorBuf(ext, ks.subarray(BETA_LEN + HOP_SLOT - k * HOP_SLOT)));
  }

  const tailPad = labelBytes(`${label} tailPad`, (MAX_HOPS - n) * HOP_SLOT);
  const slot = Buffer.concat([Buffer.from([overrideHopType ?? 0x02]), D, Buffer.alloc(MAC + CT), tailPad]);
  const betas = new Array(n);
  const gammas = new Array(n);
  betas[n - 1] = Buffer.concat([xorBuf(slot, stream(keys[n - 1].rho, BETA_LEN).subarray(0, slot.length)), phis[n - 1]]);
  gammas[n - 1] = mac(keys[n - 1].mu, cts[n - 1], betas[n - 1], deltas[n - 1]);
  for (let i = n - 2; i >= 0; i--) {
    const plain = Buffer.concat([Buffer.from([0x01]), digests[i + 1], gammas[i + 1], cts[i + 1], betas[i + 1].subarray(0, BETA_LEN - HOP_SLOT)]);
    betas[i] = xorBuf(plain, stream(keys[i].rho, BETA_LEN));
    gammas[i] = mac(keys[i].mu, cts[i], betas[i], deltas[i]);
  }
  const cells = cts.map((ct, i) => Buffer.concat([ct, betas[i], gammas[i], deltas[i]]));
  for (const cell of cells) if (cell.length !== cellSize) throw new Error('cell size mismatch');

  // Self-check: relay processing with the relay secret keys only.
  for (let i = 0; i < n; i++) {
    const cell = cells[i];
    const ct = cell.subarray(0, CT);
    const beta = cell.subarray(CT, CT + BETA_LEN);
    const gamma = cell.subarray(CT + BETA_LEN, HEADER_LEN);
    const delta = cell.subarray(HEADER_LEN);
    const s = c.decapsulate(ct, relays[i].kem.secretKey);
    if (!s.equals(shared[i])) throw new Error(`hop ${i} shared secret mismatch`);
    const k = hopKeys(s, ct, eks[i]);
    if (!mac(k.mu, ct, beta, delta).equals(gamma)) throw new Error(`hop ${i} MAC mismatch`);
    const B = xorBuf(Buffer.concat([beta, Buffer.alloc(HOP_SLOT)]), stream(k.rho, BETA_LEN + HOP_SLOT));
    const nextDelta = xorBuf(delta, stream(k.pi, delta.length));
    if (i < n - 1) {
      const fwd = Buffer.concat([B.subarray(97, 97 + CT), B.subarray(HOP_SLOT, HOP_SLOT + BETA_LEN), B.subarray(49, 97), nextDelta]);
      if (B[0] !== 0x01 || !B.subarray(1, 49).equals(digests[i + 1]) || !fwd.equals(cells[i + 1])) throw new Error(`hop ${i} forwarded cell mismatch`);
    } else if (overrideHopType === null && overrideLength === null) {
      if (B[0] !== 0x02 || !B.subarray(1, 49).equals(D) || !nextDelta.equals(payloadField)) throw new Error('exit hop mismatch');
    }
  }

  return {
    cellSize,
    hopCount: n,
    destinationIdentityDigestHex: hex(D),
    payloadHex: hex(payload),
    payloadFieldHex: hex(payloadField),
    tailPadHex: hex(tailPad),
    hops: relays.map((r, i) => ({
      relayKemSeedHex: hex(r.kem.secretKey),
      relayKemPublicKeyHex: hex(eks[i]),
      relayIdentityDigestHex: hex(digests[i]),
      ctHex: hex(cts[i]),
      sharedSecretHex: hex(shared[i]),
      rhoHex: hex(keys[i].rho),
      muHex: hex(keys[i].mu),
      piHex: hex(keys[i].pi),
      replayKeyHex: hex(keys[i].replayKey),
      hopType: i < n - 1 ? 1 : (overrideHopType ?? 2),
      nextHopHex: hex(i < n - 1 ? digests[i + 1] : D),
      cellHex: hex(cells[i]),
      forwardedCellHex: i < n - 1 ? hex(cells[i + 1]) : null,
    })),
  };
}

const flip = (cellHex, offset) => {
  const b = Buffer.from(cellHex, 'hex');
  b[offset] ^= 0x01;
  return hex(b);
};

const text = (s) => Buffer.from(s, 'utf8');
const threeHop = buildCell({ label: 'three-hop', cellSize: DEFAULT_CELL, relays: relayIdentities, payload: text('PAL onion/4 three-hop vector payload') });
const twoHop = buildCell({ label: 'two-hop', cellSize: DEFAULT_CELL, relays: relayIdentities.slice(0, 2), payload: text('PAL onion/4 two-hop vector payload') });
const oneHop = buildCell({ label: 'one-hop', cellSize: MIN_CELL, relays: relayIdentities.slice(0, 1), payload: text('PAL onion/4 one-hop vector payload') });
const fullCapacity = buildCell({ label: 'full-capacity', cellSize: DEFAULT_CELL, relays: relayIdentities.slice(0, 2), payload: Buffer.from(Array.from({ length: cellCapacity(DEFAULT_CELL) }, (_, i) => (i * 7) & 0xff)) });
const badHopType = buildCell({ label: 'bad-hop-type', cellSize: DEFAULT_CELL, relays: relayIdentities.slice(0, 1), payload: text('bad hop type'), overrideHopType: 0x03 });
const badLength = buildCell({ label: 'bad-length', cellSize: DEFAULT_CELL, relays: relayIdentities.slice(0, 1), payload: text('bad length'), overrideLength: cellCapacity(DEFAULT_CELL) + 1 });

// Fragmentation (section 15.6): a payload longer than capacity.
const fragCell = DEFAULT_CELL;
const chunk = cellCapacity(fragCell) - FRAG_HEADER;
const longPayload = Buffer.from(Array.from({ length: 4000 }, (_, i) => i & 0xff));
const messageId = seed('onion4 fragment message id', 8);
const fragCount = Math.ceil(longPayload.length / chunk);
const makeFragment = (id, index, count, data) => {
  const h = Buffer.alloc(FRAG_HEADER);
  id.copy(h, 0);
  h.writeUInt16BE(index, 8);
  h.writeUInt16BE(count, 10);
  return Buffer.concat([h, data]);
};
const fragments = Array.from({ length: fragCount }, (_, i) => makeFragment(messageId, i, fragCount, longPayload.subarray(i * chunk, (i + 1) * chunk)));
const otherId = seed('onion4 fragment other message id', 8);

const base = threeHop.hops[0];
const baseCell = base.cellHex;
const cellCase = (name, cellHex, expectedError, description, extra = {}) => ({ name, relayKemSeedHex: extra.relayKemSeedHex ?? base.relayKemSeedHex, cellHex, ...(extra.seenReplayKeysHex ? { seenReplayKeysHex: extra.seenReplayKeysHex } : {}), expectedError, description });
const fragCase = (name, frags, description) => ({ name, cellSize: fragCell, fragmentsHex: frags.map(hex), expectedError: 'E_ONION_INVALID', description });

const rejected = [
  cellCase('cellTooSmall', '00'.repeat(MIN_CELL - 1), 'E_ONION_INVALID', 'A cell of 7167 bytes is below the allowed 7168 to 16384 range.'),
  cellCase('cellTooLarge', '00'.repeat(MAX_CELL + 1), 'E_ONION_INVALID', 'A cell of 16385 bytes is above the allowed range.'),
  cellCase('tamperedCt', flip(baseCell, 0), 'E_UNAUTHORIZED', 'A changed ML-KEM ciphertext decapsulates to an unrelated secret (implicit rejection) and fails the gamma check.'),
  cellCase('tamperedBeta', flip(baseCell, CT + 5), 'E_UNAUTHORIZED', 'A changed beta fails the gamma check.'),
  cellCase('tamperedGamma', flip(baseCell, CT + BETA_LEN), 'E_UNAUTHORIZED', 'A changed gamma fails the gamma check.'),
  cellCase('tamperedDelta', flip(baseCell, HEADER_LEN + 10), 'E_UNAUTHORIZED', 'A changed delta fails the gamma check, because gamma covers ct, beta and delta.'),
  cellCase('replayedCell', baseCell, 'E_REPLAY', 'A cell whose replayKey is already in the replay cache is dropped.', { seenReplayKeysHex: [base.replayKeyHex] }),
  cellCase('replayCheckPrecedesMac', flip(baseCell, CT + 5), 'E_REPLAY', 'The replay cache is consulted before the MAC: a cell with a cached ct is E_REPLAY even if beta is changed.', { seenReplayKeysHex: [base.replayKeyHex] }),
  cellCase('invalidHopType', badHopType.hops[0].cellHex, 'E_ONION_INVALID', 'A cell with a valid MAC whose decrypted hopType is neither 0x01 nor 0x02 is dropped.', { relayKemSeedHex: badHopType.hops[0].relayKemSeedHex }),
  cellCase('exitLengthExceedsAvailable', badLength.hops[0].cellHex, 'E_ONION_INVALID', 'An exit cell whose length field is one above len(delta) - 2 is dropped.', { relayKemSeedHex: badLength.hops[0].relayKemSeedHex }),
  fragCase('fragmentCountZero', [makeFragment(messageId, 0, 0, longPayload.subarray(0, 10))], 'count is 0.'),
  fragCase('fragmentIndexNotBelowCount', [fragments[0], makeFragment(messageId, fragCount, fragCount, longPayload.subarray(0, 10)), fragments[2]], 'An index equals count.'),
  fragCase('fragmentMessageIdMismatch', [fragments[0], makeFragment(otherId, 1, fragCount, longPayload.subarray(chunk, 2 * chunk)), fragments[2]], 'Fragments disagree on messageId.'),
  fragCase('fragmentCountMismatch', [fragments[0], makeFragment(messageId, 1, fragCount + 1, longPayload.subarray(chunk, 2 * chunk)), fragments[2]], 'Fragments disagree on count.'),
  fragCase('fragmentMissing', [fragments[0], fragments[2]], 'The fragment with index 1 is missing.'),
];

const sizes = [MIN_CELL, DEFAULT_CELL, MAX_CELL].map((size) => ({ cellSize: size, headerBytes: HEADER_LEN, deltaBytes: deltaLen(size), capacity: cellCapacity(size), fragmentDataBytes: cellCapacity(size) - FRAG_HEADER }));

const vectors = {
  specVersion: '0.7.0',
  description: 'onion/4 multi-hop relay cells (section 15): ML-KEM-1024 hop keys, Sphinx-style filler, 8192-byte default cell. Encapsulations, payload fill and tail padding are derived from fixed labels for reproducibility.',
  capability: 'onion/4',
  constants: {
    maxHops: MAX_HOPS,
    ctBytes: CT,
    idBytes: ID,
    macBytes: MAC,
    hopSlotBytes: HOP_SLOT,
    betaBytes: BETA_LEN,
    headerBytes: HEADER_LEN,
    lengthBytes: LEN,
    fragHeaderBytes: FRAG_HEADER,
    defaultCellSize: DEFAULT_CELL,
    minCellSize: MIN_CELL,
    maxCellSize: MAX_CELL,
    deltaBytes8192: deltaLen(DEFAULT_CELL),
    capacity8192: cellCapacity(DEFAULT_CELL),
    fragmentDataBytes8192: cellCapacity(DEFAULT_CELL) - FRAG_HEADER,
    kdfInfo: { rho: 'pal3-onion4-rho-v1', mu: 'pal3-onion4-mu-v1', pi: 'pal3-onion4-pi-v1', replay: 'pal3-onion4-replay-v1' },
  },
  sizes,
  threeHop,
  twoHop,
  oneHop,
  fullCapacity,
  fragmentation: {
    cellSize: fragCell,
    messageIdHex: hex(messageId),
    payloadLength: longPayload.length,
    payloadRule: 'byte i is i modulo 256',
    fragmentCount: fragCount,
    fragmentsHex: fragments.map(hex),
  },
  rejected,
};

writeFileSync(out || fileURLToPath(new URL('./pal3-v0.7-onion4-vectors.json', import.meta.url)), JSON.stringify(vectors, null, 2) + '\n');

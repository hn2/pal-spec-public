// Generates test-vectors/v3/pal3-v0.7-rekey-vectors.json (spec section 5.3, rekey) with @hn2/protocol/crypto.
// Run: node bin/generate-v0.6-rekey-vectors.mjs --pal-core <path to the hn2/pal-core checkout> [--out <file>]
// ML-KEM-1024 seeds and encapsulation messages are fixed, so two runs give byte-identical output. exporter_secret_0 is the one of
// pal3-v0.7-beacon-vectors.json (0x33 * 32). The epoch and rate decisions are written from the rules of 5.3.
import { resolve } from 'node:path';
import { loadCnsa2, palCoreArg } from './cnsa2-reference.mjs';
import { ascii, hex, u16, u64, vectorDir, writeVector } from './handshake-common.mjs';

const { palCore, out } = palCoreArg('node bin/generate-v0.6-rekey-vectors.mjs --pal-core <path> [--out <file>]');
const x = await loadCnsa2(palCore);
const c = x.crypto;

const DIRS = ['i2r', 'r2i'];
const MAX_EPOCH = 0xffff;
const WINDOW_MS = 60000;
const MAX_PER_WINDOW = 16;

function derivation({ description, epoch, prevExporterSecret, label, payload }) {
  const newEpoch = epoch + 1;
  const kem = x.kemKeyPair(`rekey-${label}`);
  const enc = x.encapsulate(kem.publicKey, `rekey-${label}`, kem.secretKey);
  const kemContext = Buffer.concat([c.hash(kem.publicKey), c.hash(enc.ciphertext)]);
  const ikm = Buffer.concat([enc.sharedSecret, kemContext]);
  const prk = c.hkdfExtract(prevExporterSecret, ikm);
  const info = (name, channelId) => Buffer.concat([ascii(name), u16(newEpoch), ...(channelId === undefined ? [] : [Buffer.from([channelId])])]);
  const recordKeys = [];
  for (let channelId = 0; channelId < 4; channelId++) {
    for (const dir of DIRS) {
      recordKeys.push({
        channelId, dir,
        keyHex: hex(c.hkdfExpand(prk, Buffer.concat([info('pal3-k-v1', channelId), ascii(dir)]), 32)),
        saltHex: hex(c.hkdfExpand(prk, Buffer.concat([info('pal3-s-v1', channelId), ascii(dir)]), 4)),
      });
    }
  }
  const c2PacketKeys = DIRS.map((dir) => ({
    dir,
    keyHex: hex(c.hkdfExpand(prk, Buffer.concat([info('pal3-c2-k-v1'), ascii(dir)]), 32)),
    ivHex: hex(c.hkdfExpand(prk, Buffer.concat([info('pal3-c2-iv-v1'), ascii(dir)]), 12)),
  }));
  const sealed = { type: 0x13, streamId: 1, channelSeq: 0 };
  const header = Buffer.alloc(20);
  header.writeUInt8(sealed.type, 0);
  header.writeUInt16BE(newEpoch, 2);
  header.writeUInt32BE(sealed.streamId, 4);
  header.writeBigUInt64BE(BigInt(sealed.channelSeq), 8);
  header.writeUInt32BE(payload.length, 16);
  const ch0 = recordKeys[0];
  const nonce = Buffer.concat([Buffer.from(ch0.saltHex, 'hex'), u64(sealed.channelSeq)]);
  const wire = Buffer.concat([header, c.aeadEncrypt(Buffer.from(ch0.keyHex, 'hex'), nonce, payload, header)]);
  return {
    description,
    epoch,
    newEpoch,
    prevExporterSecretHex: hex(prevExporterSecret),
    mlkem: {
      seedHex: hex(kem.secretKey),
      encapsulationKeyHex: hex(kem.publicKey),
      ciphertextHex: hex(enc.ciphertext),
      sharedSecretHex: hex(enc.sharedSecret),
    },
    kemContextHex: hex(kemContext),
    ikmHex: hex(ikm),
    prkNextHex: hex(prk),
    exporterSecretNextHex: hex(c.hkdfExpand(prk, Buffer.concat([ascii('pal3-exp-v1'), u16(newEpoch)]), 32)),
    recordKeys,
    c2PacketKeys,
    sealedRecord: {
      description: 'DATA record on channel 0, direction i2r, first record of the new epoch (channel_seq 0)',
      type: sealed.type,
      streamId: sealed.streamId,
      channelSeq: sealed.channelSeq,
      plaintextHex: hex(payload),
      wireHex: hex(wire),
    },
  };
}

// 5.3 limits: a receiver checks the epoch first (E_PAL3_INVALID_EPOCH), then the end of the u16 epoch space.
function epochDecision({ currentEpoch, action, initEpoch }) {
  if (action === 'send') return currentEpoch >= MAX_EPOCH ? 'E_PAL3_EPOCH_EXHAUSTED' : 'accepted';
  if (initEpoch !== currentEpoch + 1) return 'E_PAL3_INVALID_EPOCH';
  return initEpoch > MAX_EPOCH ? 'E_PAL3_EPOCH_EXHAUSTED' : 'accepted';
}
function epochCase(description, spec) {
  const expectedError = epochDecision(spec);
  return { description, ...spec, expectedError, sessionClosed: expectedError !== 'accepted' };
}

// 5.3: an init counts while it is at most 60,000 ms older than the one that arrives; the 17th inside the window is refused.
function peerRate(description, initAtMs, lastAtMs) {
  const accepted = [];
  const steps = [...initAtMs, lastAtMs].map((atMs) => {
    const inWindow = accepted.filter((t) => atMs - t <= WINDOW_MS).length;
    const result = inWindow >= MAX_PER_WINDOW ? 'E_PAL3_REKEY_RATE' : 'accepted';
    if (result === 'accepted') accepted.push(atMs);
    return { atMs, result };
  });
  return { description, windowMs: WINDOW_MS, maxPerWindow: MAX_PER_WINDOW, steps, sessionClosed: steps.some((s) => s.result === 'E_PAL3_REKEY_RATE') };
}
const sixteen = (stepMs, startMs = 0) => Array.from({ length: MAX_PER_WINDOW }, (_, i) => startMs + (i + 1) * stepMs);

const text = (s) => Buffer.from(s, 'ascii');
const first = derivation({
  description: 'First rekey, epoch 0 to 1, from the exporter_secret_0 of the pair beacon vector',
  epoch: 0, prevExporterSecret: Buffer.alloc(32, 0x33), label: 'one', payload: text('pal3 rekey epoch 1 record'),
});
const second = derivation({
  description: 'Second rekey, epoch 1 to 2, chained from exporter_secret_1 of the first case',
  epoch: 1, prevExporterSecret: Buffer.from(first.exporterSecretNextHex, 'hex'), label: 'two', payload: text('pal3 rekey epoch 2 record'),
});
const last = derivation({
  description: 'Rekey at the end of the epoch space, epoch 65534 to 65535 (the last usable epoch, u16be ffff in every label)',
  epoch: 65534, prevExporterSecret: Buffer.alloc(32, 0x55), label: 'three', payload: text('pal3 rekey epoch 65535 record'),
});

writeVector(out || resolve(vectorDir, 'pal3-v0.7-rekey-vectors.json'), {
  specVersion: '0.7.0',
  section: '5.3 rekey',
  description: 'Post-compromise rekey. prk_{e+1} = HKDF-Extract(salt = exporter_secret_e, ikm = mlkem_ss || kem_context) with kem_context = SHA-384(mlkem_ek) || SHA-384(mlkem_ct) (96 bytes, ikm 128 bytes), ML-KEM-1024. Every ML-KEM seed is a fixed test value; a validator decapsulates the ciphertext with the seed and re-derives kem_context, ikm, prk, exporter secret, record keys, C2 packet keys and the sealed record (AES-256-GCM). The epoch is a u16 and the last usable epoch is 65535; the error cases are decisions of the rules of 5.3.',
  rekeyDerivation: [first, second, last],
  epochLimits: [
    epochCase('A side that has reached epoch 65535 closes the session instead of sending a further rekey_init', { currentEpoch: MAX_EPOCH, action: 'send' }),
    epochCase('A rekey_init for epoch 65536 closes the session of the side that receives it', { currentEpoch: MAX_EPOCH, action: 'receive', initEpoch: MAX_EPOCH + 1 }),
    epochCase('A rekey_init that skips an epoch (current 5, init 7) is checked first and closes the session', { currentEpoch: 5, action: 'receive', initEpoch: 7 }),
    epochCase('A rekey_init that repeats the current epoch (current 5, init 5) closes the session', { currentEpoch: 5, action: 'receive', initEpoch: 5 }),
    epochCase('A rekey_init for current + 1 is accepted', { currentEpoch: 5, action: 'receive', initEpoch: 6 }),
    epochCase('A side below epoch 65535 may send a rekey_init', { currentEpoch: 65534, action: 'send' }),
  ],
  peerRekeyRate: [
    peerRate('The 17th peer-initiated rekey_init inside 60 s closes the session of the responder', sixteen(1000), 30000),
    peerRate('The 17th peer-initiated rekey_init after the 60 s window of the first 16 is accepted', sixteen(1000), 76001),
    peerRate('An init exactly 60,000 ms old still counts: 16 inits at 0 ms and a 17th at 60,000 ms is refused', sixteen(0), 60000),
    peerRate('An init 60,001 ms old no longer counts: 16 inits at 0 ms and a 17th at 60,001 ms is accepted', sixteen(0), 60001),
  ],
});

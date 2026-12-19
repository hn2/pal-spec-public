// Generates test-vectors/v3/pal3-v0.7-header-protection-vectors.json (spec section 3.2 and A.4, C2 packet protection and header
// protection with AES-256-GCM and an AES-256-ECB mask) with @hn2/protocol/crypto.
// Run: node bin/generate-v0.6-header-protection-vectors.mjs --pal-core <path to the hn2/pal-core checkout> [--out <file>]
// prk_0 is a fixed test value (0x66 * 48), prk_1 for the key-update case is 0x77 * 48. The packets are built from the text of 3.2 and A.4.
import { resolve } from 'node:path';
import { loadCnsa2, palCoreArg } from './cnsa2-reference.mjs';
import { ascii, hex, u16, unhex, vectorDir, writeVector } from './handshake-common.mjs';

const { palCore, out } = palCoreArg('node bin/generate-v0.6-header-protection-vectors.mjs --pal-core <path> [--out <file>]');
const c = (await loadCnsa2(palCore)).crypto;

const PRK0 = Buffer.alloc(48, 0x66);
const PRK1 = Buffer.alloc(48, 0x77);
const CONN_ID = unhex('01020304');
const DCID = unhex('a1a2a3a4a5a6a7a8');
const TAG = 16;

const expand = (prk, label, epoch, dir, length) => c.hkdfExpand(prk, Buffer.concat([ascii(label), u16(epoch), ascii(dir)]), length);
function keysOf({ epoch, dir }) {
  const prk = epoch === 0 ? PRK0 : PRK1;
  return { key: expand(prk, 'pal3-c2-k-v1', epoch, dir, 32), iv: expand(prk, 'pal3-c2-iv-v1', epoch, dir, 12), hp: expand(PRK0, 'pal3-c2-hp-v1', 0, dir, 32) };
}
// nonce = iv XOR (0^4 || u64be(pn))
function nonceOf(iv, pn) {
  const n = Buffer.from(iv);
  const p = Buffer.alloc(8);
  p.writeBigUInt64BE(BigInt(pn));
  for (let i = 0; i < 8; i++) n[4 + i] ^= p[i];
  return n;
}
const mask = (hp, sample) => c.headerMask(hp, sample).subarray(0, 4);

function protect({ type, cid, packetNumber, plaintext, keys }) {
  const aad = Buffer.concat([Buffer.from([type]), cid, Buffer.alloc(4)]);
  aad.writeUInt32BE(Number(BigInt(packetNumber) & 0xffffffffn), aad.length - 4);
  const body = c.aeadEncrypt(keys.key, nonceOf(keys.iv, packetNumber), plaintext, aad);
  const sample = body.subarray(0, 16);
  const m = mask(keys.hp, sample);
  const header = Buffer.from(aad);
  for (let i = 0; i < 4; i++) header[header.length - 4 + i] ^= m[i];
  return { aad, sample, mask: m, packet: Buffer.concat([header, body]) };
}

function reconstruct(largest, truncated) {
  const expected = BigInt(largest) + 1n;
  const win = 1n << 32n;
  const candidate = expected - (expected % win) + BigInt(truncated);
  if (candidate <= expected - win / 2n && candidate + win < (1n << 62n)) return candidate + win;
  if (candidate > expected + win / 2n && candidate >= win) return candidate - win;
  return candidate;
}
// Returns the plaintext, or null when the datagram is dropped silently (3.2, A.4).
function open({ packet, keys, largest, keyUpdateNegotiated = true, cidNegotiated = true }) {
  const type = packet[0];
  if (![0x02, 0x03, 0x04, 0x05].includes(type)) return null;
  if ((type === 0x03 || type === 0x05) && !keyUpdateNegotiated) return null;
  if (type >= 0x04 && !cidNegotiated) return null;
  const hdr = type <= 0x03 ? 9 : 13;
  if (packet.length < hdr + TAG + 1) return null;
  const m = mask(keys.hp, packet.subarray(hdr, hdr + 16));
  const aad = Buffer.from(packet.subarray(0, hdr));
  for (let i = 0; i < 4; i++) aad[hdr - 4 + i] ^= m[i];
  const pn = reconstruct(largest, aad.readUInt32BE(hdr - 4));
  try {
    return c.aeadDecrypt(keys.key, nonceOf(keys.iv, pn), packet.subarray(hdr), aad);
  } catch {
    return null;
  }
}

function positive({ description, form, epoch = 0, cid = false, packetNumber, largestReceivedPn = -1, plaintextHex }) {
  const plaintext = unhex(plaintextHex);
  if (plaintext.length === 0) throw new Error('a sender MUST NOT send a zero-length payload (3.2)');
  const keys = keysOf({ epoch, dir: 'i2r' });
  const type = (cid ? 0x04 : 0x02) + (epoch % 2);
  const p = protect({ type, cid: cid ? DCID : CONN_ID, packetNumber, plaintext, keys });
  const opened = open({ packet: p.packet, keys, largest: largestReceivedPn });
  if (!opened || !opened.equals(plaintext)) throw new Error(`${form}: the generated packet does not open`);
  return {
    description,
    form,
    epoch,
    direction: 'i2r',
    prk0Hex: hex(PRK0),
    ...(epoch > 0 ? { prkEpochHex: hex(PRK1) } : {}),
    ...(cid ? { dcidHex: hex(DCID) } : { connIdHex: hex(CONN_ID) }),
    packetNumber,
    largestReceivedPn,
    plaintextHex: hex(plaintext),
    keyHex: hex(keys.key),
    ivHex: hex(keys.iv),
    hpKeyHex: hex(keys.hp),
    unprotectedHeaderHex: hex(p.aad),
    sampleHex: hex(p.sample),
    maskHex: hex(p.mask),
    packetHex: hex(p.packet),
  };
}

// PATH_CHALLENGE (0x07 and 8 bytes) followed by 23 PADDING frames (0x01): 32 bytes of plaintext.
const longPlaintext = Buffer.concat([Buffer.from([0x07]), Buffer.from(Array.from({ length: 8 }, (_, i) => i * 17 + 1)), Buffer.alloc(23, 0x01)]);
const cases = [
  positive({ description: 'One PING frame (1 byte of plaintext, the minimum): the 16-byte sample is the ciphertext byte followed by the first 15 bytes of the tag', form: 'PKT_PROTECTED 0x02, 4-byte conn_id', packetNumber: 0, plaintextHex: '05' }),
  positive({ description: '32 bytes of plaintext (PATH_CHALLENGE and padding) and a packet number above 2^32: only the low 32 bits are on the wire and the nonce uses all 64', form: 'PKT_PROTECTED 0x02, 4-byte conn_id', packetNumber: 4294967297, largestReceivedPn: 4294967290, plaintextHex: hex(longPlaintext) }),
  positive({ description: 'Eight-byte connection ID form (c2-cid-v2): the 13-byte unprotected header is the AAD and the mask covers the last 4 header bytes', form: 'PKT_PROTECTED_CID 0x04, 8-byte dcid', cid: true, packetNumber: 3, plaintextHex: '0505' }),
  positive({ description: 'Odd packet key epoch (c2-key-update): type 0x03, key and IV of epoch 1, header protection key still from prk_0', form: 'PKT_PROTECTED_PHASE1 0x03, 4-byte conn_id', epoch: 1, packetNumber: 1000, largestReceivedPn: 999, plaintextHex: '0505' }),
];

function negative({ description, source, mutate = (p) => p, packet = null, wrongDirection = false, keyUpdateNegotiated, cidNegotiated = true, extra = {} }) {
  const src = cases[source];
  const bytes = mutate(Buffer.from(packet ?? src.packetHex, 'hex'));
  const keyUpdate = keyUpdateNegotiated ?? src.epoch > 0;
  const keys = keysOf({ epoch: src.epoch, dir: wrongDirection ? 'r2i' : 'i2r' });
  if (open({ packet: bytes, keys, largest: src.largestReceivedPn, keyUpdateNegotiated: keyUpdate, cidNegotiated })) throw new Error(`${description}: the model accepted the packet`);
  return {
    description,
    sourceCase: source,
    packetHex: hex(bytes),
    receiveDirection: wrongDirection ? 'r2i' : 'i2r',
    keyUpdateNegotiated: keyUpdate,
    cidNegotiated,
    expected: 'dropped silently',
    errorCode: null,
    ...extra,
  };
}
const flip = (index, bit = 0x01) => (p) => { p[index] ^= bit; return p; };

// 3.2 confidentiality limit: packetsSealed packets were sealed under the current send packet keys before the next one.
const PACKET_LIMIT = 2 ** 23;
const REKEY_FROM = 2 ** 22;
function limitCase(name, keyUpdateNegotiated, packetsSealed) {
  const seal = packetsSealed < PACKET_LIMIT;
  return {
    name, keyUpdateNegotiated, packetsSealed,
    seal, startRekey: seal && keyUpdateNegotiated && packetsSealed + 1 >= REKEY_FROM, errorCode: seal ? null : 'E_PAL3_C2_PACKET_LIMIT',
  };
}

// A zero-length payload authenticates, but the datagram is shorter than header + tag + 1 and is dropped (3.2 minimum datagram).
const zeroLength = protect({ type: 0x02, cid: CONN_ID, packetNumber: 7, plaintext: Buffer.alloc(0), keys: keysOf({ epoch: 0, dir: 'i2r' }) });

writeVector(out || resolve(vectorDir, 'pal3-v0.7-header-protection-vectors.json'), {
  specVersion: '0.7.0',
  section: '3.2 and A.4, C2 packet protection and header protection',
  description: 'PAL-UDP PROTECTED packets, AES-256-GCM. key = HKDF-Expand(prk, "pal3-c2-k-v1" || u16be(e) || dir, 32), iv = HKDF-Expand(prk, "pal3-c2-iv-v1" || u16be(e) || dir, 12), hp_key = HKDF-Expand(prk_0, "pal3-c2-hp-v1" || u16be(0) || dir, 32). The AAD is the unprotected header (type || conn_id or dcid || pn_low32). nonce = iv[0..4] || (iv[4..8] XOR hi32(pn)) || (iv[8..12] XOR lo32(pn)). sample = the first 16 bytes of ciphertext || tag, mask = AES-256-ECB(hp_key, sample)[0..4], protected_pn = pn_low32 XOR mask. The full packet number is rebuilt from the low 32 bits around the largest received (RFC 9000 A.3). A PROTECTED datagram is at least the header plus the 16-byte tag plus 1 byte. The specification defines no error code for a C2 packet that is dropped: it is dropped silently (3.2), so the negative cases carry errorCode null.',
  protectedPackets: cases,
  rejectedPackets: [
    negative({ description: 'One bit of the protected packet number is flipped: the unmasked pn changes, so the AAD and nonce no longer match', source: 1, mutate: flip(8) }),
    negative({ description: 'One ciphertext bit outside the sample is flipped: the mask is unchanged and the tag fails', source: 1, mutate: flip(9 + 24) }),
    negative({ description: 'One ciphertext bit inside the sample is flipped: the mask changes, so the packet number and the tag fail', source: 1, mutate: flip(9 + 2) }),
    negative({ description: 'The packet is opened with the keys of the opposite direction (hp_key and packet key of r2i)', source: 1, wrongDirection: true }),
    negative({ description: 'Type 0x03 without c2-key-update negotiated: a PROTECTED_PHASE1 packet MUST be dropped (3.2)', source: 0, mutate: flip(0, 0x01), keyUpdateNegotiated: false }),
    negative({ description: 'Type 0x04 without c2-cid-v2 negotiated: PROTECTED_CID is valid only when negotiated (A.4)', source: 2, cidNegotiated: false }),
    negative({
      description: 'Zero-length payload: the packet authenticates (authenticAead) but is shorter than header + 16-byte tag + 1 byte, so it is dropped (3.2 minimum datagram)',
      source: 0, packet: hex(zeroLength.packet), extra: { packetNumber: 7, plaintextHex: '', authenticAead: true },
    }),
    negative({ description: 'A datagram one byte below the minimum (header + tag + 1 byte, 26 bytes, cut to 25) is dropped', source: 0, mutate: (p) => p.subarray(0, p.length - 1) }),
  ],
  packetLimit: {
    description: 'Confidentiality limit (3.2, RFC 9001 6.6): at most 2^23 packets are sealed under the packet key of one epoch. packetsSealed counts the packets already sealed under the current send keys; the case is the next packet. seal: it is sent. startRekey: with c2-key-update negotiated, a packet that brings the count to 2^22 or more asks for a rekey (5.3). At the limit nothing more is sealed, not even a CLOSE, and the connection closes locally with errorCode. Switching the send epoch restarts the count at zero.',
    confidentialityLimit: PACKET_LIMIT,
    rekeyFrom: REKEY_FROM,
    cases: [
      limitCase('belowRekeyThreshold', true, REKEY_FROM - 2),
      limitCase('packetReachingRekeyThreshold', true, REKEY_FROM - 1),
      limitCase('pastThresholdEveryPacketAsks', true, REKEY_FROM + 12345),
      limitCase('lastPacketUnderTheseKeys', true, PACKET_LIMIT - 1),
      limitCase('limitReachedClosesSilently', true, PACKET_LIMIT),
      limitCase('withoutKeyUpdateNoRekey', false, PACKET_LIMIT - 1),
      limitCase('withoutKeyUpdateLimitCloses', false, PACKET_LIMIT),
    ],
  },
});

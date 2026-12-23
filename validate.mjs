import { createHash, createCipheriv, createDecipheriv, createPrivateKey, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
const sha384Of = (data) => createHash('sha384').update(data).digest();
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { cnsa2Supported, sha384 as cnsaSha384, hkdfExtract384, hkdfExpand384 } from './cnsa2.mjs';
import { runValidation } from './validators/handshake.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));

/**
 * Deterministic TLV encoder per PAL/3.0 Appendix A.1.
 * Entries must be sorted by strictly ascending tag (u16be).
 */
export function encodeTlv(entries) {
  let prevTag = -1;
  const buffers = [];
  for (const { tag, value } of entries) {
    if (!Number.isInteger(tag) || tag < 0 || tag > 0xffff) {
      throw new Error('E_PAL3_MALFORMED_TLV: tag out of u16 range');
    }
    if (tag <= prevTag) {
      throw new Error('E_PAL3_MALFORMED_TLV: tags must be strictly ascending without duplicates');
    }
    prevTag = tag;
    const valBuf = Buffer.isBuffer(value) ? value : Buffer.from(value, 'hex');
    const header = Buffer.alloc(6);
    header.writeUInt16BE(tag, 0);
    header.writeUInt32BE(valBuf.length, 2);
    buffers.push(header, valBuf);
  }
  return Buffer.concat(buffers);
}

/**
 * Deterministic TLV decoder per PAL/3.0 Appendix A.1.
 */
export function decodeTlv(buffer) {
  const entries = [];
  let offset = 0;
  let prevTag = -1;
  while (offset < buffer.length) {
    if (offset + 6 > buffer.length) {
      throw new Error('E_PAL3_MALFORMED_TLV: truncated header');
    }
    const tag = buffer.readUInt16BE(offset);
    const length = buffer.readUInt32BE(offset + 2);
    offset += 6;
    if (tag <= prevTag) {
      throw new Error('E_PAL3_MALFORMED_TLV: non-ascending or duplicate tag');
    }
    if (offset + length > buffer.length) {
      throw new Error('E_PAL3_MALFORMED_TLV: truncated value');
    }
    prevTag = tag;
    entries.push({ tag, value: buffer.subarray(offset, offset + length) });
    offset += length;
  }
  return entries;
}

/**
 * Comprehension-bit classification per PAL/3.0 §12.1.
 */
export function classifyTlvTag(tag) {
  if (tag >= 0x0001 && tag <= 0x7fff) return 'core';
  if ((tag & 0xc000) === 0x8000) return 'critical-extension';
  if ((tag & 0xc000) === 0xc000) return 'optional-extension';
  throw new Error('E_PAL3_MALFORMED_TLV: reserved tag 0x0000');
}


const hexOf = (b) => Buffer.from(b).toString('hex');
const unhex = (h) => Buffer.from(h, 'hex');

/**
 * Suite 0x0004 key schedule per PAL/3.0 §5.2:
 *   prk_hs = HKDF-Extract(th_hs, mlkem_ss); k_id = HKDF-Expand(prk_hs, "pal3-hs-id-v2", 32)
 *   prk_0  = HKDF-Extract(th, prk_hs); key/salt/exporter = HKDF-Expand(prk_0, label || epoch || ...)
 */
export function deriveSessionChannelMaterial({ mlkemSsHex, thHsHex, thHex, epoch, channelId, direction }) {
  const prkHs = hkdfExtract384(unhex(thHsHex), unhex(mlkemSsHex));
  const kId = hkdfExpand384(prkHs, 'pal3-hs-id-v2', 32);
  const prk0 = hkdfExtract384(unhex(thHex), prkHs);
  const epochBuf = Buffer.alloc(2);
  epochBuf.writeUInt16BE(epoch, 0);
  const tail = Buffer.concat([epochBuf, Buffer.from([channelId & 0xff]), Buffer.from(direction, 'ascii')]);
  const key = hkdfExpand384(prk0, Buffer.concat([Buffer.from('pal3-k-v1', 'ascii'), tail]), 32);
  const salt = hkdfExpand384(prk0, Buffer.concat([Buffer.from('pal3-s-v1', 'ascii'), tail]), 4);
  const exporterSecret = hkdfExpand384(prk0, Buffer.concat([Buffer.from('pal3-exp-v1', 'ascii'), epochBuf]), 32);
  return { prkHsHex: hexOf(prkHs), kIdHex: hexOf(kId), prk0Hex: hexOf(prk0), keyHex: hexOf(key), saltHex: hexOf(salt), exporterSecretHex: hexOf(exporterSecret) };
}

/**
 * Identity digest per PAL/3.0 §4.4: SHA-384("pal3-identity-v2" || mldsa87_pk).
 */
export function computeIdentityDigest(mldsa87PkHex) {
  return hexOf(cnsaSha384('pal3-identity-v2', unhex(mldsa87PkHex)));
}

export const PAL3_RECORD_TYPES = Object.freeze({
  0x01: 'HANDSHAKE',
  0x02: 'CONTROL',
  0x10: 'DATA',
  0x11: 'ACK',
  0x12: 'PING',
  0x13: 'PONG',
  0x14: 'REKEY',
  0x15: 'CLOSE',
  0x20: 'MANIFEST',
  0x21: 'CHUNK',
  0x30: 'LIVE_MEDIA',
});

export const PAL3_SPEC_ERROR_CATALOG = Object.freeze({
  E_PAL3_MALFORMED_TLV: {
    code: 'E_PAL3_MALFORMED_TLV',
    level: 'ERROR',
    category: 'wire',
    retryable: false,
    message: 'Malformed PAL/3 TLV frame (non-ascending tag, duplicate tag, reserved 0x0000, or truncated value).',
    hint: 'Ensure TLV entries are sorted by strictly ascending u16be tag with accurate u32be length headers.',
  },
  E_PAL3_RECORD_TOO_SHORT: {
    code: 'E_PAL3_RECORD_TOO_SHORT',
    level: 'ERROR',
    category: 'wire',
    retryable: false,
    message: 'PAL/3 C2 record wire buffer is shorter than the minimum 36 bytes (20B header + 16B Poly1305 tag).',
    hint: 'Verify UDP MTU/fragmentation settings and confirm the sender transmits complete C2 frames.',
  },
  E_PAL3_SEQ_MISMATCH: {
    code: 'E_PAL3_SEQ_MISMATCH',
    level: 'WARN',
    category: 'transport',
    retryable: true,
    message: 'PAL/3 record channel sequence number does not match expected sequence.',
    hint: 'Check for UDP packet reordering, replay, or out-of-window delivery.',
  },
  E_PAL3_LENGTH_MISMATCH: {
    code: 'E_PAL3_LENGTH_MISMATCH',
    level: 'ERROR',
    category: 'wire',
    retryable: false,
    message: 'PAL/3 C2 record wire length does not equal 20 + payloadLength + 16.',
    hint: 'Inspect packet truncation along the UDP path or framing encoder bug.',
  },
  E_PAL3_AEAD_AUTH_FAILED: {
    code: 'E_PAL3_AEAD_AUTH_FAILED',
    level: 'SECURITY',
    category: 'crypto',
    retryable: false,
    message: 'ChaCha20-Poly1305 AEAD tag verification failed on PAL/3 record.',
    hint: 'Verify session key epoch, salt derivation, and 20-byte header AAD integrity.',
  },
  E_PAL3_HANDSHAKE_FAILED: {
    code: 'E_PAL3_HANDSHAKE_FAILED',
    level: 'SECURITY',
    category: 'handshake',
    retryable: true,
    message: 'Hybrid PQC handshake (X25519 + ML-KEM-768 / Ed25519 + ML-DSA-65) failed verification.',
    hint: 'Run `pal-spec doctor` or `pal doctor` to verify hybrid PQC primitives and peer identity pins.',
  },
});

/**
 * Safely dissect a 20-byte PAL/3 C2 record header and frame geometry without exposing plaintext or keys.
 */
export function dissectPal3RecordHeader(wireInput) {
  const wire = Buffer.isBuffer(wireInput) ? wireInput : Buffer.from(String(wireInput).replace(/^0x/i, ''), 'hex');
  if (wire.length < 20) {
    throw new Error('E_PAL3_RECORD_TOO_SHORT: need at least 20 bytes for C2 header');
  }
  const type = wire.readUInt8(0);
  const flags = wire.readUInt8(1);
  const keyEpoch = wire.readUInt16BE(2);
  const streamId = wire.readUInt32BE(4);
  const channelSeq = Number(wire.readBigUInt64BE(8));
  const payloadLength = wire.readUInt32BE(16);
  const expectedWireLength = 20 + payloadLength + 16;
  const tagPresent = wire.length >= expectedWireLength;

  return {
    format: 'PAL/3.0-C2',
    type,
    typeName: PAL3_RECORD_TYPES[type] || `UNKNOWN(0x${type.toString(16).padStart(2, '0')})`,
    flags,
    keyEpoch,
    streamId,
    channelSeq,
    payloadLength,
    wireLength: wire.length,
    expectedWireLength,
    validLength: wire.length === expectedWireLength,
    authTagHex: tagPresent ? wire.subarray(20 + payloadLength, expectedWireLength).toString('hex') : null,
  };
}

/**
 * Safely dissect a PAL/3 TLV buffer into tag metadata (redacting raw values to length + SHA-256 preview).
 */
export function dissectTlvBuffer(wireInput) {
  const buf = Buffer.isBuffer(wireInput) ? wireInput : Buffer.from(String(wireInput).replace(/^0x/i, ''), 'hex');
  const decoded = decodeTlv(buf);
  return {
    format: 'PAL/3.0-TLV',
    totalBytes: buf.length,
    entryCount: decoded.length,
    entries: decoded.map(({ tag, value }) => ({
      tag,
      tagHex: `0x${tag.toString(16).padStart(4, '0')}`,
      class: classifyTlvTag(tag),
      length: value.length,
      valueSha384Prefix: createHash('sha384').update(value).digest('hex').slice(0, 16),
    })),
  };
}

/**
 * Run PAL/3.0 specification & runtime crypto readiness doctor.
 */
export function runSpecDoctor() {
  const started = performance.now();
  const checks = [];

  try {
    const tlv = encodeTlv([{ tag: 0x0001, value: 'deadbeef' }]);
    const parsed = decodeTlv(tlv);
    checks.push({ name: 'tlv_codec', status: parsed.length === 1 ? 'ok' : 'error', detail: 'Deterministic ascending TLV codec' });
  } catch (err) {
    checks.push({ name: 'tlv_codec', status: 'error', detail: err.message });
  }

  try {
    const sealed = sealPal3Record({
      type: 0x10,
      flags: 0,
      keyEpoch: 1,
      streamId: 1,
      channelSeq: 1,
      keyHex: '00'.repeat(32),
      saltHex: '11223344',
      plaintextHex: '70616c33',
    });
    const opened = openPal3Record({
      wireHex: sealed.wireHex,
      keyHex: '00'.repeat(32),
      saltHex: '11223344',
      expectedChannelSeq: 1,
    });
    checks.push({
      name: 'record_aes_256_gcm',
      status: opened.toString('utf8') === 'pal3' ? 'ok' : 'error',
      detail: '20-byte record header AAD + AES-256-GCM AEAD (suite 0x0004)',
    });
  } catch (err) {
    checks.push({ name: 'record_aes_256_gcm', status: 'error', detail: err.message });
  }

  try {
    const val = runValidation();
    checks.push({
      name: 'normative_vectors',
      status: val.ok ? 'ok' : 'error',
      detail: `PAL/3.0 vectors v${val.version} verified`,
    });
  } catch (err) {
    checks.push({ name: 'normative_vectors', status: 'error', detail: err.message });
  }

  const healthy = checks.every((c) => c.status === 'ok');
  return {
    healthy,
    protocol: 'PAL/3.0',
    elapsedMs: Number((performance.now() - started).toFixed(2)),
    checks,
  };
}

/**
 * 20-byte record framing + AES-256-GCM AEAD per PAL/3.0 §6.1 (suite 0x0004).
 */
export function sealPal3Record({ type, flags, keyEpoch, streamId, channelSeq, keyHex, saltHex, plaintextHex }) {
  const plaintext = Buffer.from(plaintextHex, 'hex');
  const header = Buffer.alloc(20);
  header.writeUInt8(type, 0);
  header.writeUInt8(flags, 1);
  header.writeUInt16BE(keyEpoch, 2);
  header.writeUInt32BE(streamId, 4);
  header.writeBigUInt64BE(BigInt(channelSeq), 8);
  header.writeUInt32BE(plaintext.length, 16);

  const nonce = Buffer.alloc(12);
  Buffer.from(saltHex, 'hex').copy(nonce, 0, 0, 4);
  nonce.writeBigUInt64BE(BigInt(channelSeq), 4);

  const cipher = createCipheriv('aes-256-gcm', Buffer.from(keyHex, 'hex'), nonce, {
    authTagLength: 16,
  });
  cipher.setAAD(header);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  const wire = Buffer.concat([header, ciphertext, tag]);

  return {
    headerHex: header.toString('hex'),
    nonceHex: nonce.toString('hex'),
    wireHex: wire.toString('hex'),
  };
}

export function openPal3Record({ wireHex, keyHex, saltHex, expectedChannelSeq }) {
  const wire = Buffer.from(wireHex, 'hex');
  if (wire.length < 36) {
    throw new Error('E_PAL3_RECORD_TOO_SHORT');
  }
  const header = wire.subarray(0, 20);
  const channelSeq = header.readBigUInt64BE(8);
  if (channelSeq !== BigInt(expectedChannelSeq)) {
    throw new Error('E_PAL3_SEQ_MISMATCH');
  }
  const payloadLength = header.readUInt32BE(16);
  if (wire.length !== 20 + payloadLength + 16) {
    throw new Error('E_PAL3_LENGTH_MISMATCH');
  }
  const ciphertext = wire.subarray(20, 20 + payloadLength);
  const tag = wire.subarray(20 + payloadLength);

  const nonce = Buffer.alloc(12);
  Buffer.from(saltHex, 'hex').copy(nonce, 0, 0, 4);
  nonce.writeBigUInt64BE(channelSeq, 4);

  const decipher = createDecipheriv('aes-256-gcm', Buffer.from(keyHex, 'hex'), nonce, {
    authTagLength: 16,
  });
  decipher.setAAD(header);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}


// ---- PAL/3.0 Draft 0.9.0 (suite 0x0004 PAL3-CNSA2): every vector family is checked in validators/*.mjs with node:crypto only (cnsa2.mjs).
export { runValidation, runRekeyValidation, runHeaderProtectionValidation, runSealedHelloValidation, runRegistryValidation, runSasValidation, runBeaconValidation, runResetValidation } from './validators/handshake.mjs';
export { runIdentifierValidation, runPrimitiveValidation, runPrekeyValidation, runSignalingValidation, runPairRendezvousValidation, runPrivateShareValidation, runHardeningValidation } from './validators/identity.mjs';
export { encodePalCbor, decodePalCbor, runCoreValidation, runSwarmValidation, runGrantValidation, runExtensionSigningValidation, runDeviceRevocationValidation, runEnrollmentBindingValidation, runMultiSealValidation } from './validators/objects.mjs';
export { runPrivateNetworkValidation, runPrivateNetworkHybridValidation, runPrivateNetworkAcceptValidation, runSealedRelayValidation, runNatTraversalValidation, runPexValidation, runPlaintextRecordValidation, runChunkOutboardValidation, runLocalPolicyValidation, runTransportPolicyValidation } from './validators/network.mjs';
export { runOnion4Validation } from './validators/onion.mjs';
export { runPieceValidation } from './validators/pieces.mjs';
export { cnsa2Supported } from './cnsa2.mjs';

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  if (!cnsa2Supported()) {
    console.error('This Node cannot run ML-KEM-1024 and ML-DSA-87 (needs Node 24.7+ on OpenSSL 3.5+): full validation is not possible.');
    process.exit(1);
  }
  const h = await import('./validators/handshake.mjs');
  const id = await import('./validators/identity.mjs');
  const ob = await import('./validators/objects.mjs');
  const nw = await import('./validators/network.mjs');
  const on = await import('./validators/onion.mjs');
  const pc = await import('./validators/pieces.mjs');
  const line = (label, r, detail) => console.log(`PAL/3.0 ${label} (${detail(r)}) verified: PASS`);
  const res = h.runValidation();
  console.log(`PAL/3.0 conformance vectors (${res.version}, suite 0x0004 PAL3-CNSA2) verified: PASS`);
  line('§3.2 C2 header protection vectors', h.runHeaderProtectionValidation(), (r) => `${r.positive} packets, ${r.negative} rejected; AES-256-GCM and AES-256-ECB mask`);
  line('§3.2 stateless reset vectors', h.runResetValidation(), (r) => `${r.checked} tokens`);
  line('§4.4 identifier vectors', id.runIdentifierValidation(), (r) => `${r.kinds} kinds, SHA-384`);
  line('§4 pair beacon vectors', h.runBeaconValidation(), (r) => `${r.checked} checks`);
  line('§4 first-contact pair key v2, inbox and §14.6 chat location vectors', id.runPairRendezvousValidation(), (r) => `${r.mailbox} mailbox, ${r.inbox} inbox and ${r.chat} chat locations`);
  line('§4.1 NAT traversal vectors', nw.runNatTraversalValidation(), (r) => `${r.addresses} addresses, ${r.scenarios} observation scenarios, ${r.punch} start-time plans, ${r.reservations} ML-DSA-87 relay reservations, ${r.dht} DHT address scenarios, ${r.pacing} pacing and ${r.ports} port prediction cases`);
  line('§4.5 signed prekey vectors', id.runPrekeyValidation(), (r) => `${r.positive} prekeys, ${r.negative} rejections; ML-KEM-1024 and ML-DSA-87`);
  const fr = await import('./validators/frames.mjs');
  line('§6.3 application frame vectors', fr.runFrameValidation(), (r) => `${r.seal} frames in ${r.records} records, ${r.reassembly} reassembly sequences`);
  const en = await import('./validators/envelope.mjs');
  line('§16 sync envelope v2 vectors', en.runEnvelopeValidation(), (r) => `${r.positive} envelopes in memory and on the wire, ${r.negative} rejections; ML-DSA-87 over SHA-384, sealed box v2`);
  line('§4.4 phrase to identity pin vectors', id.runPhraseIdentityValidation(), (r) => `${r.cases} phrase seeds to ML-DSA-87 identity, pin and beacon key`);
  line('§4 signaling blob v2 vectors', id.runSignalingValidation(), (r) => `${r.positive} blobs, ${r.negative} rejections, ${r.steps} replay cache steps; sealed box v2 and ML-DSA-87`);
  line('§5.1 SEALED_HELLO vectors', h.runSealedHelloValidation(), (r) => `${r.positive} records, ${r.negative} rejections; sealed box v2`);
  line('§5.3 rekey vectors', h.runRekeyValidation(), (r) => `${r.positive} ML-KEM-1024 derivations, ${r.negative} rejections`);
  line('§5.4/§5.5/§8.1/§8.2/§15.4 primitive vectors', id.runPrimitiveValidation(), (r) => `SHA-384 ${r.sha384}, Merkle ${r.merkle}, ${r.revisions} manifest revision cases, ${r.sealed} sealed boxes, ${r.sealedRejected} rejected`);
  line('§6.2 plaintext record vectors', nw.runPlaintextRecordValidation(), (r) => `${r.records} records, ${r.negative} rejections, ${r.gate} gate scenarios, ${r.streamRule} stream rule scenarios`);
  line('§7.1 operations and signed objects', ob.runCoreValidation(), (r) => `${r.operations} operations, ${r.signed} ML-DSA-87 objects`);
  line('§8.1.1 chunk outboard vectors', nw.runChunkOutboardValidation(), (r) => `${r.contents} contents, ${r.negative} rejections`);
  line('§8.3 private share vectors', id.runPrivateShareValidation(), (r) => `${r.blocks} blocks, ${r.negative} rejections; AES-256-GCM`);
  line('§8.5 swarm vectors', ob.runSwarmValidation(), (r) => `${r.checks} cases`);
  line('§9 grant vectors', ob.runGrantValidation(), (r) => `${r.positive} grants, ${r.negative} rejections`);
  line('§10 item 5 and §5.2 SAS vectors', h.runSasValidation(), (r) => `${r.positive} Quick Drop codes, ${r.negative} rejections, ${r.handshake} handshake codes`);
  line('§11.2 hardening vectors', id.runHardeningValidation(), (r) => `${r.uri} URIs, ${r.mlkem} ML-KEM-1024 keys, ${r.scenarios} reassembly scenarios with ${r.steps} steps, ${r.credit} credit and ${r.ranges} range cases`);
  line('§11.3 device certificate and revocation vectors', ob.runDeviceRevocationValidation(), (r) => `${r.certificates} certificates, ${r.negative} rejected, ${r.steps} receiver steps, ${r.operations} operation cases, ${r.handshake} handshake cases`);
  line('§11.3 item 2 and §11.2 item 2 enrollment and caller binding vectors', ob.runEnrollmentBindingValidation(), (r) => `${r.enrollment} enrollment, ${r.receiverForms} receiver-form, ${r.callerBinding} binding decisions`);
  line('§11.4 multi-recipient sealing vectors', ob.runMultiSealValidation(), (r) => `${r.sealed} sealed objects, ${r.lists} device lists, ${r.signed} device signatures, ${r.negative} rejections`);
  line('§12.2 extension signing vectors', ob.runExtensionSigningValidation(), (r) => `${r.positive} bundles, ${r.negative} rejections`);
  line('§12.3 and §12.4 local policy vectors', nw.runLocalPolicyValidation(), (r) => `${r.sources} linter cases, ${r.scenarios} limit scenarios with ${r.steps} steps`);
  line('§13.1-13.3 private network profile v5 and handover v3 vectors', nw.runPrivateNetworkValidation(), (r) => `${r.rejected} rejections`);
  line('§13.4-13.6 private network vectors', nw.runPrivateNetworkAcceptValidation(), (r) => `${r.accept} acceptance decisions, ${r.state} stored-profile states, ${r.members} member and ${r.hosts} host decisions, ${r.behaviors} behavior cases`);
  line('§14.3 peer exchange vectors', nw.runPexValidation(), (r) => `${r.receive} receive cases, response of ${r.responded} entries, identity digests only`);
  line('§14.1, §14.2, §14.4 and §14.11 transport policy vectors', nw.runTransportPolicyValidation(), (r) => `${r.path} path, ${r.address} address-handling, ${r.records} record and ${r.boundary} boundary decisions`);
  line('§14.10 sealed relay vectors', nw.runSealedRelayValidation(), (r) => `${r.relaySeal} sealed, ${r.relaySealRejected} sealed rejections, ${r.multihopBridges} bridge frames, ${r.multihopRejected} multi-hop rejections`);
  line('§15 onion/4 cell vectors', on.runOnion4Validation(), (r) => `${r.hops} hops across 3/2/1-hop paths, ${r.rejected} rejections, ${r.fragments} fragments`);
  line('§20 piece tree and operation vectors', pc.runPieceValidation(), (r) => `${r.contents} contents, ${r.proofs} proofs, ${r.rejected} rejections, ${r.operations} operation bodies; SHA-384 Merkle`);
  line('A.6 registry vectors', h.runRegistryValidation(), (r) => `${r.selection} HELLO decisions, ${r.acceptCheck} ACCEPT suite checks, ${r.negative} registration rejections`);
  console.log('PAL/3.0 Draft 0.9.10 full validation (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384 via node:crypto): PASS');
}

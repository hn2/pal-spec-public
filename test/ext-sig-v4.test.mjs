import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

// Independent check of test-vectors/ext/ext-sig-v4-vectors.json (spec/ext/EXT-SIG-V4.md).
const v = JSON.parse(readFileSync(new URL('../test-vectors/ext/ext-sig-v4-vectors.json', import.meta.url), 'utf8'));
const sha384 = (...parts) => { const h = createHash('sha384'); for (const p of parts) h.update(p); return h.digest(); };
const hex = (s) => Buffer.from(s, 'hex');
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const lp = (s) => { const b = Buffer.from(s, 'utf8'); return Buffer.concat([u32(b.length), b]); };
const ctx = (s) => ({ context: Buffer.from(s, 'ascii') });
const canonicalJson = (x) => Array.isArray(x) ? `[${x.map(canonicalJson).join(',')}]`
  : x && typeof x === 'object' ? `{${Object.keys(x).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(x[k])}`).join(',')}}` : JSON.stringify(x);

function canonical({ name, version, bundleHash }) {
  return Buffer.concat([Buffer.from('PAL-EXT-SIG-V3-MARKETPLACE\n'), lp(name), lp(version), lp(bundleHash)]);
}
const transcript = (f) => Buffer.concat([Buffer.from('pal3-ext-sig-v3'), sha384(canonical(f))]);
function verifySig(fields, sigHex, pkHex) {
  const sig = hex(sigHex);
  if (sig.length !== 4628 || sig[0] !== 0x04) return false;
  return ml_dsa87.verify(sig.subarray(1), transcript(fields), hex(pkHex), ctx('pal3-ext-sig-v4'));
}

test('keys and pins', () => {
  assert.equal(Buffer.from(ml_dsa87.keygen(hex(v.keys.teamSeed)).publicKey).toString('hex'), v.keys.teamPublicKey);
  assert.equal(sha384(hex(v.keys.teamPublicKey)).toString('hex'), v.keys.teamKeyPin);
  assert.equal(sha384(hex(v.keys.publisherPublicKey)).toString('hex'), v.keys.publisherKeyPin);
});

test('directory and archive digests', () => {
  const files = v.directoryDigest.files.map((f) => ({ path: f.path, bytes: hex(f.bytesHex) })).sort((a, b) => (a.path < b.path ? -1 : 1));
  const parts = [Buffer.from('PAL-EXT-BUNDLE-V4\n'), u32(files.length)];
  for (const f of files) parts.push(Buffer.from(`${f.path}\n`));
  parts.push(Buffer.from([0]));
  for (const f of files) parts.push(Buffer.from(f.path), Buffer.from([0]), u64(f.bytes.length), f.bytes, Buffer.from([0]));
  assert.equal(sha384(...parts).toString('hex'), v.directoryDigest.bundleHash);
  assert.equal(sha384(hex(v.archiveDigest.bytesHex)).toString('hex'), v.archiveDigest.bundleHash);
});

test('manifest signature', () => {
  assert.equal(canonical(v.manifest.fields).toString('hex'), v.manifest.canonicalBytesHex);
  assert.equal(transcript(v.manifest.fields).toString('hex'), v.manifest.transcriptHex);
  assert.equal(verifySig(v.manifest.fields, v.manifest.signatureHex, v.manifest.publicKey), true);
  for (const n of v.manifestNegative) assert.equal(verifySig(n.fields, n.signatureHex, n.publicKey), false, n.reason);
});

test('publisher certificate and revocation list', () => {
  const { signature, ...body } = v.publisherCertificate.certificate;
  const certBytes = Buffer.from(`PAL-EXT-PUBCERT-V4\n${canonicalJson(body)}`);
  assert.equal(certBytes.toString('hex'), v.publisherCertificate.signedBytesHex);
  assert.equal(ml_dsa87.verify(hex(signature), certBytes, hex(v.publisherCertificate.teamPublicKey), ctx('pal3-ext-cert-v4')), true);
  const { signature: listSig, ...list } = v.revocationList.list;
  const listBytes = Buffer.from(`PAL-EXT-REVOKED-V4\n${canonicalJson(list)}`);
  assert.equal(ml_dsa87.verify(hex(listSig), listBytes, hex(v.revocationList.rootPublicKey), ctx('pal3-ext-revoke-v4')), true);
  assert.deepEqual(list.revoked, [v.keys.publisherKeyPin]);
});

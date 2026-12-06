// Draft 0.7.6 sync envelope v2 vectors (spec 16, hn2/pal-spec#143).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runEnvelopeValidation, receive } from '../validators/envelope.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const vectors = () => JSON.parse(readFileSync(join(root, 'test-vectors', 'v3', 'pal3-v0.7-envelope-vectors.json'), 'utf8'));
const clone = (o) => JSON.parse(JSON.stringify(o));

test('envelope_vectors_validate', () => {
  const r = runEnvelopeValidation();
  assert.equal(r.version, '0.7.6');
  assert.ok(r.positive >= 2 && r.negative >= 14);
});

test('envelope_hexWireForm_isInvalidBeforeTheSignatureIsChecked', () => {
  const v = vectors();
  const { inMemory, wire } = v.positive[0];
  assert.equal(receive(wire, v.context), 'ok');
  assert.equal(receive(inMemory, v.context), 'E_INVALID');
  assert.equal(receive({ ...wire, from: inMemory.from }, v.context), 'E_INVALID');
});

test('envelope_wireSizes_matchTheSpecification', () => {
  const v = vectors();
  for (const p of v.positive) {
    assert.equal(p.wire.from.length, 3456);
    assert.equal(p.wire.sig.length, 6170);
    assert.equal(p.inMemory.from.length, 5184);
    assert.equal(p.inMemory.sig.length, 9254);
  }
  assert.equal(v.positive.find((p) => p.name === 'sealed').wire.payload._b64, true);
});

test('envelope_signedFieldChangedAfterSigning_isUnauthorized', () => {
  const v = vectors();
  const w = clone(v.positive[0].wire);
  w.ts = '2026-12-06T10:00:01.000Z';
  assert.equal(receive(w, v.context), 'E_UNAUTHORIZED');
  assert.equal(receive({ ...v.positive[0].wire, v: 1 }, v.context), 'E_VERSION_MISMATCH');
});

test('envelope_rejectedCaseWithAnotherCode_isRejectedByTheValidator', () => {
  const v = clone(vectors());
  v.rejected.find((r) => r.name === 'hexWireForm').expectedError = 'E_UNAUTHORIZED';
  assert.throws(() => runEnvelopeValidation(v), /hexWireForm/);
});

test('envelope_tamperedSigningHash_isRejectedByTheValidator', () => {
  const v = clone(vectors());
  const h = v.positive[0].signingHashHex;
  v.positive[0].signingHashHex = `${h[0] === '0' ? '1' : '0'}${h.slice(1)}`;
  assert.throws(() => runEnvelopeValidation(v), /signing hash/);
});

test('envelope_kemDerivationOfAnotherLabel_isRejectedByTheValidator', () => {
  const v = clone(vectors());
  v.kemDerivation.label = 'pal2-envelope-kem-v1';
  assert.throws(() => runEnvelopeValidation(v), /kem seed/);
});

const palCore = process.env.PAL_CORE_PATH;

test('envelope_generator_twoRuns_areByteIdenticalAndMatchTheCommittedFile', { skip: palCore ? false : 'set PAL_CORE_PATH to a hn2/pal-core checkout, or an unpacked @hn2/protocol 11.2.0 laid out as packages/protocol/lib with node_modules, with dependencies installed' }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'pal-spec-vectors-'));
  try {
    const run = (out) => {
      execFileSync(process.execPath, [join(root, 'bin', 'generate-v0.7-envelope-vectors.mjs'), '--pal-core', palCore, '--out', join(dir, out)], { stdio: 'pipe' });
      return readFileSync(join(dir, out));
    };
    const first = run('first.json');
    assert.ok(first.equals(run('second.json')), 'two runs differ');
    const committed = readFileSync(join(root, 'test-vectors', 'v3', 'pal3-v0.7-envelope-vectors.json'));
    assert.ok(first.equals(Buffer.from(committed.toString('latin1').replaceAll('\r\n', '\n'), 'latin1')), 'committed file differs from a fresh run');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

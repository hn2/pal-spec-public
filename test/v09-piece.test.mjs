import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runPieceValidation } from '../validators/pieces.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const FILE = 'pal3-v0.9-piece-vectors.json';
const load = () => JSON.parse(readFileSync(join(root, 'test-vectors', 'v3', FILE), 'utf8'));
const flipLastHex = (h) => h.slice(0, -1) + (h.endsWith('0') ? '1' : '0');

test('piece_vectors_validateAgainstTheCommittedFile', () => {
  const r = runPieceValidation();
  assert.equal(r.ok, true);
  assert.ok(r.contents >= 5 && r.proofs >= 20 && r.rejected >= 9 && r.operations >= 7);
});

test('piece_merkleRootChanged_isRejected', () => {
  const v = load();
  v.contents[3].merkleRoot = flipLastHex(v.contents[3].merkleRoot);
  assert.throws(() => runPieceValidation(v));
});

test('piece_proofEntryChanged_isRejected', () => {
  const v = load();
  v.contents[3].proofsHex[2][0] = flipLastHex(v.contents[3].proofsHex[2][0]);
  assert.throws(() => runPieceValidation(v));
});

test('piece_rejectedExpectationChanged_isRejected', () => {
  const v = load();
  v.rejected[0].expected = 'ok';
  assert.throws(() => runPieceValidation(v));
});

test('piece_operationBodyNotCanonical_isRejected', () => {
  const v = load();
  v.operations[0].bodyHex = `${v.operations[0].bodyHex}00`;
  assert.throws(() => runPieceValidation(v));
});

test('piece_acceptedMessageTypeMadeInvalid_isRejected', () => {
  const v = load();
  v.acceptedMessageTypes.push('Bad Type');
  assert.throws(() => runPieceValidation(v));
});

test('bin/generate-v0.9-piece-vectors.mjs_run_matchesTheCommittedFile', () => {
  const dir = mkdtempSync(join(tmpdir(), 'pal-piece-'));
  try {
    const out = join(dir, FILE);
    execFileSync(process.execPath, [join(root, 'bin/generate-v0.9-piece-vectors.mjs'), '--out', out], { stdio: 'pipe' });
    assert.equal(readFileSync(out, 'utf8'), readFileSync(join(root, 'test-vectors', 'v3', FILE), 'utf8'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

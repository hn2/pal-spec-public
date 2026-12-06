import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runOnion4Validation } from '../validators/onion.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const load = () => JSON.parse(readFileSync(join(root, 'test-vectors', 'v3', 'pal3-v0.7-onion4-vectors.json'), 'utf8'));
const flipHex = (h, offset) => { const b = Buffer.from(h, 'hex'); b[offset] ^= 1; return b.toString('hex'); };

test('onion4_vectors_validateWithoutPalCore', () => {
  const r = runOnion4Validation();
  assert.equal(r.ok, true);
  assert.equal(r.version, '0.7.0');
  assert.equal(r.hops, 8);
  assert.equal(r.fragments, 3);
  assert.ok(r.rejected >= 15);
});

test('onion4_constants_match_section_15_2', () => {
  const k = load().constants;
  assert.equal(k.hopSlotBytes, 1665);
  assert.equal(k.betaBytes, 4995);
  assert.equal(k.headerBytes, 6611);
  assert.equal(k.capacity8192, 1579);
  assert.equal(k.fragmentDataBytes8192, 1567);
});

test('onion4_tamperedDeltaInSentCell_isRejectedByValidator', () => {
  const v = load();
  v.threeHop.hops[0].cellHex = flipHex(v.threeHop.hops[0].cellHex, 6611 + 10);
  assert.throws(() => runOnion4Validation(v), /sender recomputation differs|E_UNAUTHORIZED/);
});

test('onion4_forwardedCellThatDiffers_isRejectedByValidator', () => {
  const v = load();
  v.twoHop.hops[0].forwardedCellHex = flipHex(v.twoHop.hops[0].forwardedCellHex, 100);
  assert.throws(() => runOnion4Validation(v), /forwarded cell/);
});

test('onion4_wrongExpectedError_isRejectedByValidator', () => {
  const v = load();
  v.rejected.find((c) => c.name === 'replayedCell').expectedError = 'E_UNAUTHORIZED';
  assert.throws(() => runOnion4Validation(v), /replayedCell/);
});

test('onion4_fragmentSetWithGap_isRejectedByValidator', () => {
  const v = load();
  v.fragmentation.fragmentsHex.splice(1, 1);
  assert.throws(() => runOnion4Validation(v), /fragmentation/);
});

const palCore = process.env.PAL_CORE_PATH;

test('onion4_generator_twoRuns_areByteIdenticalAndMatchTheCommittedFile', { skip: palCore ? false : 'set PAL_CORE_PATH to a hn2/pal-core checkout with dependencies installed' }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'pal-spec-vectors-'));
  try {
    const run = (out) => {
      execFileSync(process.execPath, [join(root, 'test-vectors', 'v3', 'pal3-v0.7-onion4-generate.mjs'), '--pal-core', palCore, '--out', join(dir, out)], { stdio: 'pipe' });
      return readFileSync(join(dir, out));
    };
    const first = run('first.json');
    assert.ok(first.equals(run('second.json')), 'two runs differ');
    const committed = readFileSync(join(root, 'test-vectors', 'v3', 'pal3-v0.7-onion4-vectors.json'));
    assert.ok(first.equals(Buffer.from(committed.toString('latin1').replaceAll('\r\n', '\n'), 'latin1')), 'committed file differs from a fresh run');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

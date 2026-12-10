import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { vectorFile } from '../validators/network.mjs';
import { runDgramValidation } from '../validators/dgram.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const FILE = 'pal3-v0.8-dgram-vectors.json';
const load = () => structuredClone(vectorFile(FILE));
const flipLastHex = (h) => h.slice(0, -1) + (h.endsWith('0') ? '1' : '0');

test('dgram_vectors_validateAgainstTheCommittedFile', () => {
  const r = runDgramValidation();
  assert.equal(r.ok, true);
  assert.ok(r.seal >= 3 && r.receive >= 9 && r.delivered > 0 && r.dropped > 0 && r.errors > 0);
});

test('dgram_sealedWireDigestFlipped_isRejected', () => {
  const v = load();
  v.seal[0].wireSha384Hex = flipLastHex(v.seal[0].wireSha384Hex);
  assert.throws(() => runDgramValidation(v));
});

test('dgram_expectedOutcomeChanged_isRejected', () => {
  const v = load();
  const e = v.receive.flatMap((s) => s.events).find((x) => x.delivered);
  e.delivered.channelSeq += 1;
  assert.throws(() => runDgramValidation(v));
});

test('dgram_replayWindowConstantChanged_isRejected', () => {
  const v = load();
  v.limits.replayWindow = 1023;
  assert.throws(() => runDgramValidation(v));
});

test('dgram_requiredScenarioRemoved_isRejected', () => {
  const v = load();
  v.receive = v.receive.filter((s) => s.name !== 'windowEdge');
  assert.throws(() => runDgramValidation(v));
});

const palCore = process.env.PAL_CORE_PATH;
test('bin/generate-v0.8-dgram-vectors.mjs_twoRuns_areByteIdenticalAndMatchTheCommittedFile', { skip: palCore ? false : 'set PAL_CORE_PATH to a hn2/pal-core checkout with dependencies installed' }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'pal-spec-vectors-'));
  try {
    const run = (out) => {
      execFileSync(process.execPath, [join(root, 'bin/generate-v0.8-dgram-vectors.mjs'), '--pal-core', palCore, '--out', join(dir, out)], { stdio: 'pipe' });
      return readFileSync(join(dir, out));
    };
    const first = run('first.json');
    assert.ok(first.equals(run('second.json')), 'two runs differ');
    const committed = readFileSync(join(root, 'test-vectors', 'v3', FILE));
    assert.ok(first.equals(Buffer.from(committed.toString('latin1').replaceAll('\r\n', '\n'), 'latin1')), 'committed file differs from a fresh run');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

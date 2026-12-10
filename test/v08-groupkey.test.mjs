import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { vectorFile } from '../validators/network.mjs';
import { runGroupkeyValidation } from '../validators/groupkey.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const FILE = 'pal3-v0.8-groupkey-vectors.json';
const load = () => structuredClone(vectorFile(FILE));
const flipLastHex = (h) => h.slice(0, -1) + (h.endsWith('0') ? '1' : '0');
const flipFirstHex = (h) => (h.startsWith('0') ? '1' : '0') + h.slice(1);

test('groupkey_vectors_validateAgainstTheCommittedFile', () => {
  const r = runGroupkeyValidation();
  assert.equal(r.ok, true);
  assert.ok(r.merkle >= 8 && r.commits >= 15 && r.messages >= 15 && r.scenarios >= 30 && r.accepted > 0 && r.errors > 0);
});

test('groupkey_merkleRootFlipped_isRejected', () => {
  const v = load();
  v.merkle[2].rootHex = flipLastHex(v.merkle[2].rootHex);
  assert.throws(() => runGroupkeyValidation(v));
});

test('groupkey_inclusionPathFlipped_isRejected', () => {
  const v = load();
  v.merkle[4].paths[1].pathHex[0] = flipLastHex(v.merkle[4].paths[1].pathHex[0]);
  assert.throws(() => runGroupkeyValidation(v));
});

test('groupkey_commitHashFlipped_isRejected', () => {
  const v = load();
  v.commits[0].commitHashHex = flipLastHex(v.commits[0].commitHashHex);
  assert.throws(() => runGroupkeyValidation(v));
});

test('groupkey_wrapOfAnAcceptedCommitFlipped_isRejected', () => {
  const v = load();
  const c = v.commits.find((x) => x.name === 'c0');
  c.wrapsHex[1] = flipFirstHex(c.wrapsHex[1]);
  assert.throws(() => runGroupkeyValidation(v));
});

test('groupkey_adminSignatureFlipped_isRejected', () => {
  const v = load();
  const c = v.commits.find((x) => x.name === 'c1');
  c.adminSigsHex[0] = flipLastHex(c.adminSigsHex[0]);
  assert.throws(() => runGroupkeyValidation(v));
});

test('groupkey_messageKeyFlipped_isRejected', () => {
  const v = load();
  v.messages[1].keyHex = flipLastHex(v.messages[1].keyHex);
  assert.throws(() => runGroupkeyValidation(v));
});

test('groupkey_expectedOutcomeChanged_isRejected', () => {
  const v = load();
  v.scenarios.find((s) => s.name === 'chainOfEpochs').steps[2].expected = { status: 'accepted', epoch: '0' };
  assert.throws(() => runGroupkeyValidation(v));
});

test('groupkey_limitChanged_isRejected', () => {
  const v = load();
  v.limits.maxAhead = 999;
  assert.throws(() => runGroupkeyValidation(v));
});

test('groupkey_requiredScenarioRemoved_isRejected', () => {
  const v = load();
  v.scenarios = v.scenarios.filter((s) => s.name !== 'nMoreThanAThousandAheadIsRefused');
  assert.throws(() => runGroupkeyValidation(v));
});

const palCore = process.env.PAL_CORE_PATH;
test('bin/generate-v0.8-groupkey-vectors.mjs_twoRuns_areByteIdenticalAndMatchTheCommittedFile', { skip: palCore ? false : 'set PAL_CORE_PATH to a hn2/pal-core checkout with dependencies installed' }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'pal-spec-vectors-'));
  try {
    const run = (out) => {
      execFileSync(process.execPath, [join(root, 'bin/generate-v0.8-groupkey-vectors.mjs'), '--pal-core', palCore, '--out', join(dir, out)], { stdio: 'pipe' });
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

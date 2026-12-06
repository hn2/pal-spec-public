import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runPal2EnvelopeValidation, runPal2RatchetValidation } from '../validate.mjs';
import { secretboxOpen, secretboxSeal } from '../pal2-legacy.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const load = (name) => JSON.parse(readFileSync(join(root, 'test-vectors', 'v2', name), 'utf8'));
const flip = (hex, index) => hex.slice(0, index) + (hex[index] === '0' ? '1' : '0') + hex.slice(index + 1);

test('the envelope vector file validates', () => {
  const r = runPal2EnvelopeValidation();
  assert.equal(r.ok, true);
  assert.ok(r.positive >= 3 && r.negative >= 4);
});

test('the ratchet vector file validates', () => {
  const r = runPal2RatchetValidation();
  assert.equal(r.ok, true);
  assert.ok(r.messages >= 6 && r.rejected >= 2);
});

test('a modified envelope signature fails validation', () => {
  const v = load('pal2-envelope-vectors.json');
  v.positive[0].envelope.sig = flip(v.positive[0].envelope.sig, 40);
  assert.throws(() => runPal2EnvelopeValidation(v), /signature/);
});

test('every hex character of an envelope signature is checked', () => {
  const sig = load('pal2-envelope-vectors.json').positive[0].envelope.sig;
  for (let i = 0; i < sig.length; i++) {
    const v = load('pal2-envelope-vectors.json');
    v.positive[0].envelope.sig = flip(sig, i);
    assert.throws(() => runPal2EnvelopeValidation(v), /signature|verify/, `character ${i}`);
  }
});

test('a modified envelope ciphertext fails validation', () => {
  const v = load('pal2-envelope-vectors.json');
  const c = v.positive.find((p) => p.decrypt);
  c.envelope.payload._cipher = flip(c.envelope.payload._cipher, 80);
  assert.throws(() => runPal2EnvelopeValidation(v), /canonical signing input|sealed box/);
});

test('a modified ratchet ciphertext fails validation', () => {
  const v = load('pal2-ratchet-vectors.json');
  v.messages[2].payload.ciphertext = flip(v.messages[2].payload.ciphertext, 50);
  assert.throws(() => runPal2RatchetValidation(v), /ciphertext/);
});

test('every hex character of a ratchet ciphertext is checked', () => {
  const clean = load('pal2-ratchet-vectors.json').messages[1].payload.ciphertext;
  for (let i = 0; i < clean.length; i++) {
    const v = load('pal2-ratchet-vectors.json');
    v.messages[1].payload.ciphertext = flip(clean, i);
    assert.throws(() => runPal2RatchetValidation(v), /ciphertext|result|plaintext/, `character ${i}`);
  }
});

test('a negative envelope case whose mutation was edited fails validation', () => {
  const v = load('pal2-envelope-vectors.json');
  const c = v.negative.find((n) => n.id === 'env-neg-bad-signature');
  c.envelope.sig = flip(c.envelope.sig, 5);
  assert.throws(() => runPal2EnvelopeValidation(v), /recorded mutation/);
});

test('a ratchet rejection that the model accepts fails validation', () => {
  const v = load('pal2-ratchet-vectors.json');
  const c = v.rejected.find((n) => n.id === 'ratchet-neg-replayed-message');
  c.afterDeliveries = [];
  assert.throws(() => runPal2RatchetValidation(v), /ratchet-neg-replayed-message/);
});

test('every vector case has a unique id', () => {
  const env = load('pal2-envelope-vectors.json');
  const envIds = [...env.positive, ...env.negative].map((c) => c.id);
  assert.equal(new Set(envIds).size, envIds.length);
  const rat = load('pal2-ratchet-vectors.json');
  const ratIds = [...rat.rootChain, ...rat.messages, ...rat.deliveries, ...rat.rejected].map((c) => c.id);
  assert.equal(new Set(ratIds).size, ratIds.length);
  env.negative[0].id = env.positive[0].id;
  assert.throws(() => runPal2EnvelopeValidation(env), /duplicate case id/);
});

test('both files record the pal-core commit they were generated against', () => {
  for (const name of ['pal2-envelope-vectors.json', 'pal2-ratchet-vectors.json']) {
    assert.match(load(name).palCoreCommit, /^[0-9a-f]{40}$/);
  }
});

test('secretbox_roundTrip_rejectsATamperedTag', () => {
  const key = Buffer.alloc(32, 1);
  const nonce = Buffer.alloc(24, 2);
  const box = secretboxSeal(Buffer.from('round trip'), nonce, key);
  assert.equal(box.length, 10 + 16);
  assert.equal(secretboxOpen(box, nonce, key).toString(), 'round trip');
  box[0] ^= 1;
  assert.equal(secretboxOpen(box, nonce, key), null);
});

const palCore = process.env.PAL_CORE_PATH;
// The PAL/2.0 (Ed25519) vectors come from the pal-core commit recorded in them, before the CNSA 2.0 cutover. That commit is
// checked out into a temporary worktree of PAL_CORE_PATH, with this repository's devDependencies (sodium-native,
// @noble/post-quantum) linked in, so the test does not depend on what current pal-core looks like.
const committedFile = (f) => readFileSync(join(root, 'test-vectors', 'v2', f));
const skipReason = !palCore ? 'set PAL_CORE_PATH to a hn2/pal-core checkout that contains the recorded commit'
  : !existsSync(join(root, 'node_modules', 'sodium-native')) ? 'run npm install: the legacy reference needs sodium-native' : false;
test('v2LegacyGenerator_twoRuns_areByteIdenticalAndMatchTheCommittedFiles', { skip: skipReason }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'pal-spec-v2-vectors-'));
  const legacyCore = join(dir, 'pal-core-legacy');
  const sha = JSON.parse(committedFile('pal2-envelope-vectors.json')).palCoreCommit;
  execFileSync('git', ['-C', palCore, 'worktree', 'add', '--detach', legacyCore, sha], { stdio: 'pipe' });
  symlinkSync(join(root, 'node_modules'), join(legacyCore, 'node_modules'), 'junction');
  try {
    const run = (sub) => {
      execFileSync(process.execPath, [join(root, 'bin', 'generate-v2-legacy-vectors.mjs'), '--pal-core', legacyCore, '--out-dir', join(dir, sub)], { stdio: 'pipe' });
      return ['pal2-envelope-vectors.json', 'pal2-ratchet-vectors.json'].map((f) => readFileSync(join(dir, sub, f)));
    };
    const first = run('a');
    const second = run('b');
    first.forEach((b, i) => assert.ok(b.equals(second[i]), 'two runs differ'));
    const committed = ['pal2-envelope-vectors.json', 'pal2-ratchet-vectors.json'].map(committedFile);
    assert.equal(JSON.parse(first[0]).palCoreCommit, sha);
    const lf = (buf) => buf.toString().split(String.fromCharCode(13, 10)).join(String.fromCharCode(10));
    first.forEach((buf, i) => assert.ok(lf(buf) === lf(committed[i]), 'committed file differs from a fresh run'));
  } finally {
    try { execFileSync('git', ['-C', palCore, 'worktree', 'remove', '--force', legacyCore], { stdio: 'pipe' }); } catch { /* removed with the directory below */ }
    rmSync(dir, { recursive: true, force: true });
  }
});

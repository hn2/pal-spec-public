import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  runCoreValidation, runSwarmValidation, runGrantValidation, runExtensionSigningValidation, runDeviceRevocationValidation, runEnrollmentBindingValidation, runMultiSealValidation,
} from '../validators/objects.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const load = (name) => JSON.parse(readFileSync(join(root, 'test-vectors', 'v3', `pal3-v0.7-${name}.json`), 'utf8'));
const flip = (h) => h.slice(0, -2) + (h.endsWith('00') ? '01' : '00');

test('core_vectors_validate', () => {
  const r = runCoreValidation();
  assert.equal(r.ok, true);
  assert.equal(r.version, '0.7.0');
  assert.equal(r.mldsaChecked, true);
});

test('core_tamperedReceiptBody_isRejected', () => {
  const v = load('core-vectors');
  v.objects[1].bodyHex = flip(v.objects[1].bodyHex);
  assert.throws(() => runCoreValidation(v, load('core-operations')));
});

test('swarm_vectors_validate', () => {
  const r = runSwarmValidation();
  assert.equal(r.ok, true);
  assert.equal(r.version, '0.7.0');
  assert.ok(r.checks >= 20);
});

test('swarm_tamperedPassBody_isRejected', () => {
  const v = load('swarm-vectors');
  v.swarmPass.bodyHex = flip(v.swarmPass.bodyHex);
  assert.throws(() => runSwarmValidation(v));
});

test('grant_vectors_validate', () => {
  const r = runGrantValidation();
  assert.equal(r.ok, true);
  assert.ok(r.positive >= 3 && r.negative >= 10);
});

test('grant_rejectedCaseThatIsActuallyValid_isRejectedByTheValidator', () => {
  const v = load('grant-vectors');
  v.rejected[0] = { ...v.objects[0], name: v.rejected[0].name, expectedError: v.rejected[0].expectedError };
  assert.throws(() => runGrantValidation(v));
});

test('extensionSigning_vectors_validate', () => {
  const r = runExtensionSigningValidation();
  assert.equal(r.ok, true);
  assert.ok(r.positive >= 3 && r.negative >= 10);
});

test('extensionSigning_tamperedBundle_isRejected', () => {
  const v = load('extension-signing-vectors');
  v.bundles[0].sigMldsa87Hex = flip(v.bundles[0].sigMldsa87Hex);
  assert.throws(() => runExtensionSigningValidation(v));
});

test('deviceRevocation_vectors_validate', () => {
  const r = runDeviceRevocationValidation();
  assert.equal(r.ok, true);
  assert.ok(r.certificates >= 3 && r.negative >= 12 && r.operations >= 25);
});

test('deviceRevocation_tamperedCertificate_isRejected', () => {
  const v = load('device-revocation-vectors');
  v.certificates[0].certHex = flip(v.certificates[0].certHex);
  assert.throws(() => runDeviceRevocationValidation(v));
});

test('deviceRevocation_wrongExpectedCode_isRejected', () => {
  const v = load('device-revocation-vectors');
  v.operations[0].expected = { error: 'E_BUSY' };
  assert.throws(() => runDeviceRevocationValidation(v));
});

test('enrollmentBinding_vectors_validate', () => {
  const r = runEnrollmentBindingValidation();
  assert.equal(r.enrollment, 6);
  assert.equal(r.callerBinding, 4);
});

test('enrollmentBinding_classicalLengthIdentity_isRejected', () => {
  const v = load('enrollment-binding-vectors');
  v.callerBinding[0].input.claimedIdentity = 'ab'.repeat(32);
  assert.throws(() => runEnrollmentBindingValidation(v));
});

test('multiSeal_vectors_validate', () => {
  const r = runMultiSealValidation();
  assert.equal(r.ok, true);
  assert.ok(r.sealed >= 4 && r.negative >= 40);
});

test('multiSeal_tamperedSealedContent_isRejected', () => {
  const v = load('multi-seal-vectors');
  v.sealedContent[0].sealedHex = flip(v.sealedContent[0].sealedHex);
  assert.throws(() => runMultiSealValidation(v));
});

test('multiSeal_tamperedDeviceList_isRejected', () => {
  const v = load('multi-seal-vectors');
  v.deviceLists[1].listHex = flip(v.deviceLists[1].listHex);
  assert.throws(() => runMultiSealValidation(v));
});

const palCore = process.env.PAL_CORE_PATH;
const skip = palCore ? false : 'set PAL_CORE_PATH to a hn2/pal-core checkout with dependencies installed';
const single = ['grant', 'extension-signing', 'device-revocation', 'enrollment-binding', 'multi-seal'];

function withTemp(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'pal-spec-objects-'));
  try { return fn(dir); } finally { rmSync(dir, { recursive: true, force: true }); }
}
const lf = (buf) => Buffer.from(buf.toString('latin1').replaceAll('\r\n', '\n'), 'latin1');

for (const name of single) {
  test(`${name}_generator_twoRuns_areByteIdenticalAndMatchTheCommittedFile`, { skip }, () => withTemp((dir) => {
    const run = (out) => {
      execFileSync(process.execPath, [join(root, 'bin', `generate-v0.6-${name}-vectors.mjs`), '--pal-core', palCore, '--out', join(dir, out)], { stdio: 'pipe' });
      return readFileSync(join(dir, out));
    };
    const first = run('first.json');
    assert.ok(first.equals(run('second.json')), 'two runs differ');
    assert.ok(first.equals(lf(readFileSync(join(root, 'test-vectors', 'v3', `pal3-v0.7-${name}-vectors.json`)))), 'committed file differs from a fresh run');
  }));
}

test('coreAndSwarm_generator_twoRuns_areByteIdenticalAndMatchTheCommittedFiles', { skip }, () => withTemp((dir) => {
  const files = ['core-vectors', 'core-operations', 'swarm-vectors'].map((n) => `pal3-v0.7-${n}.json`);
  const run = (out) => {
    execFileSync(process.execPath, [join(root, 'bin', 'generate-v0.7-core-swarm-vectors.mjs'), '--pal-core', palCore, '--out', join(dir, out)], { stdio: 'pipe' });
    return files.map((f) => readFileSync(join(dir, out, f)));
  };
  const first = run('first');
  const second = run('second');
  files.forEach((f, i) => {
    assert.ok(first[i].equals(second[i]), `${f}: two runs differ`);
    assert.ok(first[i].equals(lf(readFileSync(join(root, 'test-vectors', 'v3', f)))), `${f}: committed file differs from a fresh run`);
  });
}));

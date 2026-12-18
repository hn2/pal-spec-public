// Conformance kit (hn2/pal-spec#215).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { runConformance, formatReport, signReport, verifyReport } from '../bin/conformance.mjs';
import { OPS } from '../conformance/cases.mjs';

const REFERENCE = fileURLToPath(new URL('../conformance/reference-adapter.mjs', import.meta.url));
const node = (file) => `"${process.execPath}" "${file}"`;

// An adapter that delegates to the reference one, with a twist.
function wrapped(dir, body) {
  const file = join(dir, 'adapter.mjs');
  writeFileSync(file, `import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
const ref = spawn(process.execPath, [${JSON.stringify(REFERENCE)}], { stdio: ['pipe', 'pipe', 'inherit'] });
const twist = ${body};
createInterface({ input: ref.stdout }).on('line', (line) => process.stdout.write(JSON.stringify(twist(JSON.parse(line))) + '\\n'));
createInterface({ input: process.stdin }).on('line', (line) => ref.stdin.write(line + '\\n')).on('close', () => ref.stdin.end());
`);
  return node(file);
}

test('reference adapter passes every case', async () => {
  const report = await runConformance({ adapter: node(REFERENCE) });
  assert.equal(report.total.fail, 0, formatReport(report));
  assert.equal(report.total.skip, 0);
  assert.ok(report.total.pass >= 89);
  assert.equal(report.verdict, 'conformant (all cases)');
  assert.match(report.vectorSetSha384, /^[0-9a-f]{96}$/);
  assert.deepEqual(Object.keys(report.byOp), OPS);
});

test('ops an adapter does not offer are skipped, never passed', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'conf-'));
  try {
    const adapter = wrapped(dir, `(m) => (m.output?.ops ? { ...m, output: { ...m.output, ops: ['sha384'] } } : m)`);
    const report = await runConformance({ adapter });
    assert.equal(report.total.fail, 0);
    assert.equal(report.byOp['merkle.root'].pass, 0);
    assert.ok(report.byOp['merkle.root'].skip > 0);
    assert.equal(report.verdict, 'no failures (some ops not implemented)');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a wrong answer and an accepted bad sealed box are failures', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'conf-'));
  try {
    const adapter = wrapped(dir, `(m) => {
      if (m.output?.digestHex) return { id: m.id, output: { digestHex: '00' + m.output.digestHex.slice(2) } };
      if (m.error !== undefined) return { id: m.id, output: { plaintextHex: '' } };
      return m;
    }`);
    const report = await runConformance({ adapter });
    assert.equal(report.byOp.sha384.fail, report.byOp.sha384.pass + report.byOp.sha384.fail);
    assert.equal(report.byOp['sealedBox.open'].fail, 5);
    assert.ok(report.failures.some((f) => f.reason === 'accepted input that must be rejected'));
    assert.ok(report.failures.some((f) => f.reason === 'digestHex differs'));
    assert.equal(report.verdict, 'not conformant');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('wrong key schedule, accepted bad records and accepted bad descriptors are failures (#216)', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'conf-'));
  try {
    const adapter = wrapped(dir, `(m) => {
      if (m.output?.thHsHex) return { id: m.id, output: { ...m.output, thHsHex: '00' + m.output.thHsHex.slice(2) } };
      if (m.error !== undefined) return { id: m.id, output: {} };
      return m;
    }`);
    const report = await runConformance({ adapter });
    assert.equal(report.byOp['handshake.keySchedule'].fail, 3);
    assert.equal(report.byOp['record.open'].fail, 6);
    assert.equal(report.byOp['record.keys'].fail, 0);
    assert.ok(report.byOp['descriptor.validate'].fail >= 30);
    assert.ok(report.failures.some((f) => f.op === 'handshake.keySchedule' && f.reason === 'thHsHex differs'));
    assert.equal(report.verdict, 'not conformant');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a changed descriptor normalization is a failure', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'conf-'));
  try {
    const adapter = wrapped(dir, `(m) => (m.output?.normalized ? { id: m.id, output: { normalized: { ...m.output.normalized, extra: 1 } } } : m)`);
    const report = await runConformance({ adapter });
    assert.equal(report.byOp['descriptor.validate'].fail, 6);
    assert.ok(report.failures.some((f) => f.op === 'descriptor.validate' && f.reason === 'normalized differs'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('signed report verifies, and any change breaks the signature', async () => {
  const report = signReport(await runConformance({ adapter: node(REFERENCE) }), Buffer.alloc(32, 7));
  assert.equal(report.signature.context, 'pal3-conformance-report-v1');
  assert.ok(verifyReport(report));
  assert.ok(!verifyReport({ ...report, total: { ...report.total, fail: 1 } }));
  assert.ok(!verifyReport({ ...report, signature: undefined }));
});

test('CLI signs with --sign-seed-file and checks with --verify-report', () => {
  const dir = mkdtempSync(join(tmpdir(), 'conf-'));
  try {
    const cli = fileURLToPath(new URL('../bin/conformance.mjs', import.meta.url));
    const seedFile = join(dir, 'seed.hex');
    writeFileSync(seedFile, '07'.repeat(32));
    const out = execFileSync(process.execPath, [cli, '--adapter', node(REFERENCE), '--json', '--sign-seed-file', seedFile], { encoding: 'utf8' });
    const reportFile = join(dir, 'report.json');
    writeFileSync(reportFile, out);
    assert.match(execFileSync(process.execPath, [cli, '--verify-report', reportFile], { encoding: 'utf8' }), /valid/);
    const report = JSON.parse(out);
    writeFileSync(reportFile, JSON.stringify({ ...report, verdict: 'conformant (all cases) ' }));
    assert.throws(() => execFileSync(process.execPath, [cli, '--verify-report', reportFile], { stdio: 'pipe' }));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

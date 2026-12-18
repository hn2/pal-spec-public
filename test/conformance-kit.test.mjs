// Conformance kit (hn2/pal-spec#215).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runConformance, formatReport } from '../bin/conformance.mjs';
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
  assert.ok(report.total.pass >= 24);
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

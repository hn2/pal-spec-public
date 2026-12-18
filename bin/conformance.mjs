#!/usr/bin/env node
// PAL/3 conformance kit (hn2/pal-spec#215): runs the public vectors against an implementation through an adapter.
//   node bin/conformance.mjs --adapter "<command>" [--json] [--vectors <dir>]
// The adapter protocol is in conformance/ADAPTER.md. Exit 0: no failure; 1: at least one failure; 2: usage or adapter error.
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { OPS, buildCases, loadVectors } from '../conformance/cases.mjs';

export const KIT_VERSION = 'pal3-conformance/1';
const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const CASE_TIMEOUT_MS = 60000;

function specDraft() {
  const m = /Status: \*\*Draft (\d+\.\d+\.\d+)\*\*/.exec(readFileSync(join(root, 'spec', 'PAL3-PROTOCOL.md'), 'utf8'));
  return m ? m[1] : 'unknown';
}

function startAdapter(command) {
  const child = spawn(command, { shell: true, stdio: ['pipe', 'pipe', 'inherit'] });
  const pending = new Map();
  const failAll = (err) => { for (const { reject } of pending.values()) reject(err); pending.clear(); };
  createInterface({ input: child.stdout }).on('line', (line) => {
    let msg;
    try { msg = JSON.parse(line); } catch { return; } // adapters may log other lines to stdout; only JSON lines count
    const waiter = pending.get(msg?.id);
    if (waiter) { pending.delete(msg.id); waiter.resolve(msg); }
  });
  child.on('exit', (code) => failAll(new Error(`adapter exited with code ${code}`)));
  child.on('error', failAll);
  let next = 0;
  return {
    call(op, input) {
      const id = next++;
      return new Promise((resolvePromise, reject) => {
        const timer = setTimeout(() => { pending.delete(id); reject(new Error(`no answer to ${op} within ${CASE_TIMEOUT_MS} ms`)); }, CASE_TIMEOUT_MS);
        pending.set(id, { resolve: (m) => { clearTimeout(timer); resolvePromise(m); }, reject: (e) => { clearTimeout(timer); reject(e); } });
        child.stdin.write(`${JSON.stringify({ id, op, input })}\n`);
      });
    },
    close() { child.stdin.end(); child.kill(); },
  };
}

function judge(c, answer) {
  if (c.expect.error) return answer.error !== undefined ? null : 'accepted input that must be rejected';
  if (answer.error !== undefined) return `refused: ${String(answer.error).slice(0, 200)}`;
  for (const [field, want] of Object.entries(c.expect.output)) {
    const got = answer.output?.[field];
    if (typeof got !== 'string' || got.toLowerCase() !== want) return `${field} differs`;
  }
  return null;
}

export async function runConformance({ adapter, vectorsDir = join(root, 'test-vectors', 'v3') }) {
  const vectors = loadVectors(vectorsDir);
  const cases = buildCases(vectors);
  const impl = startAdapter(adapter);
  try {
    const hello = await impl.call('hello', {});
    const offered = new Set(Array.isArray(hello.output?.ops) ? hello.output.ops : []);
    const byOp = Object.fromEntries(OPS.map((op) => [op, { pass: 0, fail: 0, skip: 0 }]));
    const failures = [];
    for (const c of cases) {
      if (!offered.has(c.op)) { byOp[c.op].skip += 1; continue; }
      const reason = judge(c, await impl.call(c.op, c.input));
      if (reason) { byOp[c.op].fail += 1; failures.push({ area: c.area, name: c.name, op: c.op, reason }); } else byOp[c.op].pass += 1;
    }
    const total = Object.values(byOp).reduce((t, r) => ({ pass: t.pass + r.pass, fail: t.fail + r.fail, skip: t.skip + r.skip }), { pass: 0, fail: 0, skip: 0 });
    return {
      kit: KIT_VERSION,
      specDraft: specDraft(),
      vectorSetSha384: vectors.vectorSetSha384,
      implementation: { name: String(hello.output?.implementation ?? 'unknown'), version: String(hello.output?.version ?? 'unknown') },
      total,
      byOp,
      failures,
      verdict: total.fail === 0 ? (total.skip === 0 ? 'conformant (all cases)' : 'no failures (some ops not implemented)') : 'not conformant',
    };
  } finally {
    impl.close();
  }
}

export function formatReport(r) {
  const lines = [`${r.kit}  PAL/3 Draft ${r.specDraft}  ${r.implementation.name} ${r.implementation.version}`, `vector set SHA-384 ${r.vectorSetSha384}`, ''];
  for (const [op, c] of Object.entries(r.byOp)) lines.push(`${op.padEnd(18)} pass ${c.pass}  fail ${c.fail}  skip ${c.skip}`);
  for (const f of r.failures) lines.push(`FAIL ${f.area}: ${f.name} (${f.op}): ${f.reason}`);
  lines.push('', `${r.verdict}: ${r.total.pass} passed, ${r.total.fail} failed, ${r.total.skip} skipped`);
  return lines.join('\n');
}

async function main(argv) {
  const opt = (name) => { const i = argv.indexOf(name); return i === -1 ? null : argv[i + 1]; };
  const adapter = opt('--adapter');
  if (!adapter) {
    console.error('Usage: node bin/conformance.mjs --adapter "<command>" [--json] [--vectors <dir>]  (see conformance/ADAPTER.md)');
    return 2;
  }
  const vectorsDir = opt('--vectors');
  const report = await runConformance({ adapter, ...(vectorsDir && { vectorsDir: resolve(vectorsDir) }) });
  console.log(argv.includes('--json') ? JSON.stringify(report, null, 2) : formatReport(report));
  return report.total.fail === 0 ? 0 : 1;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then((code) => { process.exitCode = code; }, (err) => { console.error(`conformance: ${err.message}`); process.exitCode = 2; });
}

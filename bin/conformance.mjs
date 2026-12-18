#!/usr/bin/env node
// PAL/3 conformance kit (hn2/pal-spec#215): runs the public vectors against an implementation through an adapter.
//   node bin/conformance.mjs --adapter "<command>" [--json] [--vectors <dir>] [--sign-seed-file <file>]
//   node bin/conformance.mjs --verify-report <report.json>
// The adapter protocol is in conformance/ADAPTER.md. Exit 0: no failure; 1: at least one failure; 2: usage or adapter error.
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { dsaPublicKey, dsaSign, dsaVerify } from '../cnsa2.mjs';
import { OPS, buildCases, loadVectors } from '../conformance/cases.mjs';

export const KIT_VERSION = 'pal3-conformance/1';
export const REPORT_CONTEXT = 'pal3-conformance-report-v1';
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

// JSON with object keys sorted, so that equal values give equal bytes.
export const canonicalJson = (value) => JSON.stringify(value, (_, v) => (v && typeof v === 'object' && !Array.isArray(v) ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, v[k]])) : v));

function judge(c, answer) {
  if (c.expect.error) return answer.error !== undefined ? null : 'accepted input that must be rejected';
  if (answer.error !== undefined) return `refused: ${String(answer.error).slice(0, 200)}`;
  for (const [field, want] of Object.entries(c.expect.output)) {
    const got = answer.output?.[field];
    const same = typeof want === 'string' ? typeof got === 'string' && got.toLowerCase() === want : canonicalJson(got) === canonicalJson(want);
    if (!same) return `${field} differs`;
  }
  return null;
}

// A signed report: ML-DSA-87 over the canonical JSON of the report without its signature field.
const reportMessage = (report) => {
  const { signature, ...body } = report;
  return Buffer.from(canonicalJson(body), 'utf8');
};

export function signReport(report, seed) {
  const signatureHex = dsaSign(seed, reportMessage(report), REPORT_CONTEXT).toString('hex');
  return { ...report, signature: { alg: 'ML-DSA-87', context: REPORT_CONTEXT, publicKeyHex: dsaPublicKey(seed).toString('hex'), signatureHex } };
}

export function verifyReport(report) {
  const s = report?.signature;
  if (!s || s.alg !== 'ML-DSA-87' || s.context !== REPORT_CONTEXT) return false;
  return dsaVerify(Buffer.from(String(s.signatureHex), 'hex'), reportMessage(report), Buffer.from(String(s.publicKeyHex), 'hex'), REPORT_CONTEXT);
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
  for (const [op, c] of Object.entries(r.byOp)) lines.push(`${op.padEnd(22)} pass ${c.pass}  fail ${c.fail}  skip ${c.skip}`);
  for (const f of r.failures) lines.push(`FAIL ${f.area}: ${f.name} (${f.op}): ${f.reason}`);
  lines.push('', `${r.verdict}: ${r.total.pass} passed, ${r.total.fail} failed, ${r.total.skip} skipped`);
  if (r.signature) lines.push(`signed with ML-DSA-87 key ${r.signature.publicKeyHex.slice(0, 32)}... (SHA-384 ${createHash('sha384').update(Buffer.from(r.signature.publicKeyHex, 'hex')).digest('hex')})`);
  return lines.join('\n');
}

async function main(argv) {
  const opt = (name) => { const i = argv.indexOf(name); return i === -1 ? null : argv[i + 1]; };
  const reportFile = opt('--verify-report');
  if (reportFile) {
    const ok = verifyReport(JSON.parse(readFileSync(reportFile, 'utf8')));
    console.log(ok ? 'report signature: valid' : 'report signature: INVALID or missing');
    return ok ? 0 : 1;
  }
  const adapter = opt('--adapter');
  if (!adapter) {
    console.error('Usage: node bin/conformance.mjs --adapter "<command>" [--json] [--vectors <dir>] [--sign-seed-file <file>]\n       node bin/conformance.mjs --verify-report <report.json>  (see conformance/ADAPTER.md)');
    return 2;
  }
  const vectorsDir = opt('--vectors');
  const seedFile = opt('--sign-seed-file');
  const seed = seedFile && Buffer.from(readFileSync(seedFile, 'utf8').trim(), 'hex');
  if (seed && seed.length !== 32) {
    console.error('--sign-seed-file must hold a 32-byte ML-DSA-87 seed as 64 hex characters');
    return 2;
  }
  let report = await runConformance({ adapter, ...(vectorsDir && { vectorsDir: resolve(vectorsDir) }) });
  if (seed) report = signReport(report, seed);
  console.log(argv.includes('--json') ? JSON.stringify(report, null, 2) : formatReport(report));
  return report.total.fail === 0 ? 0 : 1;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then((code) => { process.exitCode = code; }, (err) => { console.error(`conformance: ${err.message}`); process.exitCode = 2; });
}

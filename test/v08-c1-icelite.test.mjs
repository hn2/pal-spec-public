import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { vectorFile } from '../validators/network.mjs';
import { runC1Validation } from '../validators/c1.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const FILE = 'pal3-v0.8-c1-icelite-vectors.json';
const load = () => structuredClone(vectorFile(FILE));

test('c1_vectors_validateAgainstTheCommittedFile', () => {
  const r = runC1Validation();
  assert.equal(r.ok, true);
  assert.ok(r.fingerprint >= 3 && r.descriptor >= 5 && r.rejected >= 20 && r.addresses >= 30);
});

test('c1_fingerprintDigestChanged_isRejected', () => {
  const v = load();
  v.fingerprint[0].fingerprint = v.fingerprint[0].fingerprint.replace(/.$/, (c) => (c === '0' ? '1' : '0'));
  assert.throws(() => runC1Validation(v));
});

test('c1_answerSdpAttributeChanged_isRejected', () => {
  const v = load();
  v.answerSdp[0].sdp = v.answerSdp[0].sdp.replace('a=setup:passive', 'a=setup:active');
  assert.throws(() => runC1Validation(v));
});

test('c1_rejectedDescriptorTurnedValid_isRejected', () => {
  const v = load();
  v.descriptorRejected.find((d) => d.name === 'pwd21').descriptor.endpoints[0].ice.pwd = 'x'.repeat(22);
  assert.throws(() => runC1Validation(v));
});

test('c1_addressClassChanged_isRejected', () => {
  const v = load();
  v.addressRule.find((r) => r.address === '100.64.0.1').nonPublic = false;
  assert.throws(() => runC1Validation(v));
});

test('c1_dialOutcomeChanged_isRejected', () => {
  const v = load();
  v.dial[0].error = null;
  assert.throws(() => runC1Validation(v));
});

test('c1_dgramChannelParametersChanged_isRejected', () => {
  const v = load();
  v.dataChannels.withDgram[4].maxRetransmits = 1;
  assert.throws(() => runC1Validation(v));
});

test('c1_maxMessageSizeBelowTheRecord_isRejected', () => {
  const v = load();
  v.limits.maxMessageSize = 65535;
  assert.throws(() => runC1Validation(v));
});

const palCore = process.env.PAL_CORE_PATH;
test('bin/generate-v0.8-c1-icelite-vectors.mjs_twoRuns_areByteIdenticalAndMatchTheCommittedFile', { skip: palCore ? false : 'set PAL_CORE_PATH to a hn2/pal-core checkout with dependencies installed' }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'pal-spec-vectors-'));
  try {
    const run = (out) => {
      execFileSync(process.execPath, [join(root, 'bin/generate-v0.8-c1-icelite-vectors.mjs'), '--pal-core', palCore, '--out', join(dir, out)], { stdio: 'pipe' });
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

test('c1_untrustedCarrier_valuesAreNeverInputsOrAuthentication', () => {
  const v = load();
  assert.equal(runC1Validation(v).ok, true);
  const w = load();
  w.untrustedCarrier.notInputsToPal3 = w.untrustedCarrier.notInputsToPal3.filter((x) => x !== 'dtls-exporter-secret');
  assert.throws(() => runC1Validation(w), /dtls-exporter-secret/);
  const x = load();
  x.untrustedCarrier.notAuthentication = [];
  assert.throws(() => runC1Validation(x));
  const y = load();
  y.untrustedCarrier.sameServerOtherCarrierValues.descriptorB.id = 'cd'.repeat(48);
  assert.throws(() => runC1Validation(y), /same pin/);
});

test('spec_c1IsAnUntrustedCarrier_andNoDtlsValueFeedsPal3', () => {
  const text = readFileSync(new URL('../spec/PAL3-PROTOCOL.md', import.meta.url), 'utf8');
  assert.match(text, /\*\*C1 is an untrusted byte transport, and no security property of PAL\/3 depends on it\*\*/);
  assert.doesNotMatch(text, /record header is inside DTLS/);
});

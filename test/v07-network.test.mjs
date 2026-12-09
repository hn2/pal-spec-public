import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  vectorFile, runPrivateNetworkValidation, runPrivateNetworkHybridValidation, runPrivateNetworkAcceptValidation, runMailboxValidation, runMailboxV2Validation,
  runSealedRelayValidation, runNatTraversalValidation, runPexValidation, runTransportPolicyValidation, runLocalPolicyValidation, runPlaintextRecordValidation,
  runChunkOutboardValidation,
} from '../validators/network.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const load = (name) => vectorFile(`pal3-v0.7-${name}-vectors.json`);
const flipLastHex = (h) => h.slice(0, -1) + (h.endsWith('0') ? '1' : '0');

test('network_vectors_validateAgainstTheCommittedFiles', () => {
  assert.equal(runPrivateNetworkValidation().rejected, 39);
  assert.equal(runPrivateNetworkHybridValidation, runPrivateNetworkValidation);
  assert.equal(runPrivateNetworkAcceptValidation().accept, 31);
  assert.equal(runMailboxValidation().rejected, 13);
  assert.equal(runMailboxV2Validation, runMailboxValidation);
  assert.equal(runSealedRelayValidation().relaySeal, 3);
  assert.equal(runNatTraversalValidation().reservations, 15);
  assert.equal(runPexValidation().receive, 9);
  assert.equal(runTransportPolicyValidation().path, 14);
  assert.equal(runLocalPolicyValidation().scenarios, 12);
  assert.equal(runPlaintextRecordValidation().records, 4);
  assert.equal(runChunkOutboardValidation().contents, 6);
});

test('network_vectors_allCarrySpecVersion070', () => {
  for (const n of ['private-network', 'private-network-accept', 'transport', 'sealed-relay', 'nat-traversal', 'pex', 'transport-policy', 'local-policy', 'plaintext-record', 'chunk-outboard']) {
    assert.equal(load(n).specVersion, '0.7.0', n);
  }
});

test('privateNetwork_profileSignatureFlipped_isRejected', () => {
  const v = load('private-network');
  v.profile.object.signature = flipLastHex(v.profile.object.signature);
  assert.throws(() => runPrivateNetworkValidation(v));
});

test('privateNetwork_rejectedCaseWithWrongExpectedError_isRejected', () => {
  const v = load('private-network');
  v.rejected[0].expectedError = 'E_NOT_THE_ERROR';
  assert.throws(() => runPrivateNetworkValidation(v));
});

test('privateNetworkAccept_acceptedDecisionFlipped_isRejected', () => {
  const v = load('private-network-accept');
  v.accept[0].expected = { decision: 'E_PRIVATE_NETWORK_BAD_SIGNATURE' };
  assert.throws(() => runPrivateNetworkAcceptValidation(v));
});

test('mailbox_timestampChangedAfterSigning_isRejected', () => {
  const v = load('transport');
  v.mailboxBlobV3.object.timestamp += 1;
  assert.throws(() => runMailboxValidation(v));
});

test('mailbox_locationKeyFlipped_isRejected', () => {
  const v = load('transport');
  v.mailboxLocationKey.locationKeyHex = flipLastHex(v.mailboxLocationKey.locationKeyHex);
  assert.throws(() => runMailboxValidation(v));
});

test('sealedRelay_relayTokenFlipped_isRejected', () => {
  const v = load('sealed-relay');
  v.relaySeal[0].relayTokenHex = flipLastHex(v.relaySeal[0].relayTokenHex);
  assert.throws(() => runSealedRelayValidation(v));
});

test('sealedRelay_signatureFlipped_isRejected', () => {
  const v = load('sealed-relay');
  v.relaySeal[0].sigMldsa87Hex = flipLastHex(v.relaySeal[0].sigMldsa87Hex);
  assert.throws(() => runSealedRelayValidation(v));
});

test('natTraversal_reservationTokenFlipped_isRejected', () => {
  const v = load('nat-traversal');
  v.relay.reservations[0].tokenHex = flipLastHex(v.relay.reservations[0].tokenHex);
  assert.throws(() => runNatTraversalValidation(v));
});

test('pex_peerIdOfWrongLength_isRejected', () => {
  const v = load('pex');
  v.respond.response.peers[0].peerId = v.respond.response.peers[0].peerId.slice(0, 64);
  assert.throws(() => runPexValidation(v));
});

test('transportPolicy_pathDecisionFlipped_isRejected', () => {
  const v = load('transport-policy');
  v.pathPolicy[0].expected.decision = 'relayed';
  assert.throws(() => runTransportPolicyValidation(v));
});

test('localPolicy_servingDecisionFlipped_isRejected', () => {
  const v = load('local-policy');
  v.scenarios[0].steps[0].expected.serving = false;
  assert.throws(() => runLocalPolicyValidation(v));
});

test('plaintextRecord_sealedRecordTagFlipped_isRejected', () => {
  const v = load('plaintext-record');
  const r = v.records.find((x) => !x.plaintext);
  r.wireHex = flipLastHex(r.wireHex);
  assert.throws(() => runPlaintextRecordValidation(v));
});

test('plaintextRecord_keyNotFromTheKeySchedule_isRejected', () => {
  const v = load('plaintext-record');
  v.records[0].keyHex = flipLastHex(v.records[0].keyHex);
  assert.throws(() => runPlaintextRecordValidation(v));
});

test('chunkOutboard_chunkRootFlipped_isRejected', () => {
  const v = load('chunk-outboard');
  v.contents[0].chunkRootHex = flipLastHex(v.contents[0].chunkRootHex);
  assert.throws(() => runChunkOutboardValidation(v));
});

const palCore = process.env.PAL_CORE_PATH;
const generators = [
  ['test-vectors/v3/pal3-v0.7-private-network-generate.mjs', 'pal3-v0.7-private-network-vectors.json'],
  ['test-vectors/v3/pal3-v0.7-transport-generate.mjs', 'pal3-v0.7-transport-vectors.json'],
  ...['private-network-accept', 'sealed-relay', 'nat-traversal', 'pex', 'transport-policy', 'local-policy', 'plaintext-record', 'chunk-outboard']
    .map((n) => [`bin/generate-v0.6-${n}-vectors.mjs`, `pal3-v0.7-${n}-vectors.json`]),
];

for (const [script, file] of generators) {
  test(`${script}_twoRuns_areByteIdenticalAndMatchTheCommittedFile`, { skip: palCore ? false : 'set PAL_CORE_PATH to a hn2/pal-core checkout with dependencies installed' }, () => {
    const dir = mkdtempSync(join(tmpdir(), 'pal-spec-vectors-'));
    try {
      const run = (out) => {
        execFileSync(process.execPath, [join(root, script), '--pal-core', palCore, '--out', join(dir, out)], { stdio: 'pipe' });
        return readFileSync(join(dir, out));
      };
      const first = run('first.json');
      const second = run('second.json');
      assert.ok(first.equals(second), 'two runs differ');
      const committed = readFileSync(join(root, 'test-vectors', 'v3', file));
      const committedLf = Buffer.from(committed.toString('latin1').replaceAll('\r\n', '\n'), 'latin1');
      assert.ok(first.equals(committedLf), 'committed file differs from a fresh run');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
}

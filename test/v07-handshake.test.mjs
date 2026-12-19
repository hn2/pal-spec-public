import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  runBeaconValidation, runHeaderProtectionValidation, runRegistryValidation, runRekeyValidation, runResetValidation,
  runSasValidation, runSealedHelloValidation, runValidation,
} from '../validators/handshake.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const load = (name) => JSON.parse(readFileSync(join(root, 'test-vectors', 'v3', name), 'utf8'));
const flipHex = (h, offset) => { const b = Buffer.from(h, 'hex'); b[offset] ^= 1; return b.toString('hex'); };

test('handshake_committedVectors_validateWithoutPalCore', () => {
  assert.deepEqual(runValidation(), { ok: true, version: '0.7.0' });
  const rekey = runRekeyValidation();
  assert.equal(rekey.positive, 3);
  assert.equal(rekey.negative, 10);
  assert.deepEqual(runHeaderProtectionValidation(), { positive: 4, negative: 8 });
  assert.deepEqual(runSealedHelloValidation(), { positive: 3, negative: 19 });
  assert.deepEqual(runRegistryValidation(), { selection: 12, acceptCheck: 6, negative: 12 });
  assert.deepEqual(runSasValidation(), { positive: 5, negative: 7, handshake: 4 });
  assert.equal(runBeaconValidation().checked, 4);
  assert.equal(runResetValidation().checked, 2);
});

test('handshake_everyFile_declaresSpecVersion070', () => {
  for (const name of ['pal3-v0.5-vectors.json', 'pal3-v0.7-rekey-vectors.json', 'pal3-v0.7-header-protection-vectors.json', 'pal3-v0.7-sealed-hello-vectors.json', 'pal3-v0.7-registry-vectors.json', 'pal3-v0.7-sas-vectors.json', 'pal3-v0.7-reset-vectors.json', 'pal3-v0.7-beacon-vectors.json']) {
    assert.equal(load(name).specVersion, '0.7.0', name);
  }
});

test('handshake_wordlist_matchesSection52OfTheSpecification', () => {
  const spec = readFileSync(join(root, 'spec', 'v3', 'PAL-3.0.md'), 'utf8');
  const words = [...spec.matchAll(/^\s*-\s+\d+ to\s+\d+: (.+)$/gm)].flatMap((m) => [...m[1].matchAll(/`([a-z]+)`/g)].map((w) => w[1]));
  assert.deepEqual(load('pal3-v0.7-sas-vectors.json').wordlist, words);
});

test('v05_tamperedChannelKey_isRejected', () => {
  const v = load('pal3-v0.5-vectors.json');
  v.keySchedule.expected.channelKeys[3].keyHex = flipHex(v.keySchedule.expected.channelKeys[3].keyHex, 0);
  assert.throws(() => runValidation(v), /key mismatch/);
});

test('v05_ciphertextThatDoesNotDecapsulateToTheSharedSecret_isRejected', () => {
  const v = load('pal3-v0.5-vectors.json');
  v.keySchedule.input.mlkemCtHex = flipHex(v.keySchedule.input.mlkemCtHex, 5);
  assert.throws(() => runValidation(v), /shared secret mismatch/);
});

test('v05_tamperedPhraseDigest_isRejected', () => {
  const v = load('pal3-v0.5-vectors.json');
  v.phraseKeys[0].identityDigestHex = flipHex(v.phraseKeys[0].identityDigestHex, 0);
  assert.throws(() => runValidation(v), /identity digest mismatch/);
});

test('v05_wrongSpecVersion_isRejected', () => {
  const v = load('pal3-v0.5-vectors.json');
  v.specVersion = '0.6.24';
  assert.throws(() => runValidation(v), /specVersion/);
});

test('rekey_tamperedKemContext_isRejected', () => {
  const v = load('pal3-v0.7-rekey-vectors.json');
  v.rekeyDerivation[0].kemContextHex = flipHex(v.rekeyDerivation[0].kemContextHex, 0);
  assert.throws(() => runRekeyValidation(v), /kem_context mismatch/);
});

test('rekey_brokenChain_isRejected', () => {
  const v = load('pal3-v0.7-rekey-vectors.json');
  v.rekeyDerivation[1].prevExporterSecretHex = flipHex(v.rekeyDerivation[1].prevExporterSecretHex, 0);
  assert.throws(() => runRekeyValidation(v), /not chained|prk mismatch/);
});

test('rekey_initExactly60000msOld_stillCountsInTheRateWindow', () => {
  const v = load('pal3-v0.7-rekey-vectors.json');
  const exact = v.peerRekeyRate.find((r) => r.steps.at(-1).atMs === 60000);
  assert.equal(exact.steps.at(-1).result, 'E_PAL3_REKEY_RATE');
  exact.steps.at(-1).result = 'accepted';
  assert.throws(() => runRekeyValidation(v), /rate case/);
});

test('rekey_wrongEpochErrorCode_isRejected', () => {
  const v = load('pal3-v0.7-rekey-vectors.json');
  v.epochLimits[2].expectedError = 'E_PAL3_EPOCH_EXHAUSTED';
  assert.throws(() => runRekeyValidation(v), /epoch case 2/);
});

test('headerProtection_tamperedPacket_isRejected', () => {
  const v = load('pal3-v0.7-header-protection-vectors.json');
  v.protectedPackets[1].packetHex = flipHex(v.protectedPackets[1].packetHex, 30);
  assert.throws(() => runHeaderProtectionValidation(v), /packet mismatch|does not open/);
});

test('headerProtection_rejectedPacketThatIsAcceptable_isRejected', () => {
  const v = load('pal3-v0.7-header-protection-vectors.json');
  v.rejectedPackets[0].packetHex = v.protectedPackets[1].packetHex;
  assert.throws(() => runHeaderProtectionValidation(v), /accepted/);
});

test('headerProtection_zeroLengthAuthenticPacket_authenticatesButIsDropped', () => {
  const v = load('pal3-v0.7-header-protection-vectors.json');
  const zero = v.rejectedPackets.find((r) => r.authenticAead === true);
  assert.equal(zero.plaintextHex, '');
  zero.authenticAead = false;
  assert.throws(() => runHeaderProtectionValidation(v), /authenticAead claim/);
});

test('headerProtection_packetPastTheConfidentialityLimitClaimedSealable_isRejected', () => {
  const v = load('pal3-v0.7-header-protection-vectors.json');
  const closing = v.packetLimit.cases.find((c) => !c.keyUpdateNegotiated && !c.seal);
  closing.seal = true;
  closing.errorCode = null;
  assert.throws(() => runHeaderProtectionValidation(v), /packetLimit withoutKeyUpdateLimitCloses/);
});

test('headerProtection_rekeyClaimedWithoutKeyUpdate_isRejected', () => {
  const v = load('pal3-v0.7-header-protection-vectors.json');
  v.packetLimit.cases.find((c) => c.name === 'withoutKeyUpdateNoRekey').startRekey = true;
  assert.throws(() => runHeaderProtectionValidation(v), /packetLimit withoutKeyUpdateNoRekey/);
});

test('sealedHello_tamperedSharedSecret_isRejected', () => {
  const v = load('pal3-v0.7-sealed-hello-vectors.json');
  v.sealedHello[0].mlkemSharedSecretHex = flipHex(v.sealedHello[0].mlkemSharedSecretHex, 0);
  assert.throws(() => runSealedHelloValidation(v), /shared secret mismatch/);
});

test('sealedHello_tamperedRecord_isRejected', () => {
  const v = load('pal3-v0.7-sealed-hello-vectors.json');
  v.sealedHello[1].recordHex = flipHex(v.sealedHello[1].recordHex, 100);
  assert.throws(() => runSealedHelloValidation(v), /record mismatch|not accepted/);
});

test('sealedHello_tamperedHelloMac_isRejected', () => {
  const v = load('pal3-v0.7-sealed-hello-vectors.json');
  v.sealedHello[0].helloMacHex = flipHex(v.sealedHello[0].helloMacHex, 0);
  assert.throws(() => runSealedHelloValidation(v), /hello_mac mismatch/);
});

test('sealedHello_helloKeyThatIsNotAContactKey_isRejected', () => {
  const v = load('pal3-v0.7-sealed-hello-vectors.json');
  v.sealedHello[2].contactKeysHex = [v.sealedHello[0].helloKeyHex];
  assert.throws(() => runSealedHelloValidation(v), /not a contact key/);
});

test('sealedHello_wrongExpectedErrorForARejectedRecord_isRejected', () => {
  const v = load('pal3-v0.7-sealed-hello-vectors.json');
  v.sealedHelloRejected[0].expectedError = 'E_PAL3_HANDSHAKE_INVALID';
  assert.throws(() => runSealedHelloValidation(v), /rejected case 0/);
});

test('registry_withdrawnSuiteSelected_isRejected', () => {
  const v = load('pal3-v0.7-registry-vectors.json');
  const s = v.selection.find((x) => x.name === 'suiteListWithOnlyTheWithdrawnHybridSuite');
  assert.equal(s.expected.error, 'E_PAL3_DOWNGRADE');
  s.expected = { selectedVersion: 3, selectedSuite: 1 };
  assert.throws(() => runRegistryValidation(v), /selection suiteListWithOnlyTheWithdrawnHybridSuite/);
});

test('registry_registrationOfSuiteFourAgain_withAnotherCode_isRejected', () => {
  const v = load('pal3-v0.7-registry-vectors.json');
  v.registrationRejected.find((r) => r.name === 'suiteFourAgain').expectedError = 'E_PAL3_SUITE_REJECTED';
  assert.throws(() => runRegistryValidation(v), /registration suiteFourAgain/);
});

test('registry_acceptCheckThatAcceptsAnUnofferedSuite_isRejected', () => {
  const v = load('pal3-v0.7-registry-vectors.json');
  v.acceptCheck[1].expected = { accepted: true };
  assert.throws(() => runRegistryValidation(v), /accept check/);
});

test('sas_tamperedCode_isRejected', () => {
  const v = load('pal3-v0.7-sas-vectors.json');
  v.quickDropSas[0].expectedSas = '00000000';
  assert.throws(() => runSasValidation(v), /case 0/);
});

test('sas_commitmentMismatchReportedAsInvalid_isRejected', () => {
  const v = load('pal3-v0.7-sas-vectors.json');
  v.quickDropSasRejected[0].expectedError = 'E_PAL3_SAS_INVALID';
  assert.throws(() => runSasValidation(v), /rejected case 0/);
});

test('sas_tamperedHandshakeWords_isRejected', () => {
  const v = load('pal3-v0.7-sas-vectors.json');
  v.handshakeSas[0].expectedWords = [...v.handshakeSas[0].expectedWords].reverse();
  assert.throws(() => runSasValidation(v), /handshake case 0/);
});

test('beacon_tamperedLanTag_isRejected', () => {
  const v = load('pal3-v0.7-beacon-vectors.json');
  v.pairBeacon[0].lanTag[0].tagHex = flipHex(v.pairBeacon[0].lanTag[0].tagHex, 0);
  assert.throws(() => runBeaconValidation(v), /LAN tag mismatch/);
});

test('reset_tamperedToken_isRejected', () => {
  const v = load('pal3-v0.7-reset-vectors.json');
  v.statelessResetToken[1].tokenHex = flipHex(v.statelessResetToken[1].tokenHex, 0);
  assert.throws(() => runResetValidation(v), /token 1 mismatch/);
});

const palCore = process.env.PAL_CORE_PATH;
const skip = palCore ? false : 'set PAL_CORE_PATH to a hn2/pal-core checkout with dependencies installed';
const lf = (buffer) => Buffer.from(buffer.toString('latin1').replaceAll('\r\n', '\n'), 'latin1');

for (const name of ['rekey', 'header-protection', 'sealed-hello', 'registry', 'sas']) {
  test(`${name}_generator_twoRuns_areByteIdenticalAndMatchTheCommittedFile`, { skip }, () => {
    const dir = mkdtempSync(join(tmpdir(), 'pal-spec-handshake-'));
    try {
      const run = (out) => {
        execFileSync(process.execPath, [join(root, 'bin', `generate-v0.6-${name}-vectors.mjs`), '--pal-core', palCore, '--out', join(dir, out)], { stdio: 'pipe' });
        return readFileSync(join(dir, out));
      };
      const first = run('first.json');
      assert.ok(first.equals(run('second.json')), 'two runs differ');
      assert.ok(first.equals(lf(readFileSync(join(root, 'test-vectors', 'v3', `pal3-v0.7-${name}-vectors.json`)))), 'committed file differs from a fresh run');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
}

test('miscGenerator_twoRuns_areByteIdenticalAndMatchTheCommittedV05BeaconAndResetFiles', { skip }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'pal-spec-handshake-'));
  try {
    const files = ['pal3-v0.5-vectors.json', 'pal3-v0.7-beacon-vectors.json', 'pal3-v0.7-reset-vectors.json'];
    const run = (sub) => {
      execFileSync(process.execPath, [join(root, 'bin', 'generate-v0.7-handshake-misc-vectors.mjs'), '--pal-core', palCore, '--out-dir', join(dir, sub)], { stdio: 'pipe' });
      return files.map((f) => readFileSync(join(dir, sub, f)));
    };
    const first = run('a');
    const second = run('b');
    files.forEach((f, i) => {
      assert.ok(first[i].equals(second[i]), `${f}: two runs differ`);
      assert.ok(first[i].equals(lf(readFileSync(join(root, 'test-vectors', 'v3', f)))), `${f}: committed file differs from a fresh run`);
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

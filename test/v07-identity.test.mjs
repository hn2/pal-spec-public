// Draft 0.7.0 identity, primitive, prekey, pair-rendezvous, private-share and hardening vectors (pal-spec#119).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  runIdentifierValidation, runPrimitiveValidation, runPrekeyValidation, runSignalingValidation, runPhraseIdentityValidation, runPairRendezvousValidation, runPrivateShareValidation,
  runHardeningValidation, decodePalCbor, openSignalingModel,
} from '../validators/identity.mjs';
import { runFrameValidation } from '../validators/frames.mjs';
import { phraseToEntropy, anyLengthPhraseToEntropy } from '../validators/bip39.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const vectors = (name) => JSON.parse(readFileSync(join(root, 'test-vectors', 'v3', name), 'utf8'));
const clone = (o) => JSON.parse(JSON.stringify(o));
const flipHex = (h, at) => `${h.slice(0, at)}${h[at] === '0' ? '1' : '0'}${h.slice(at + 1)}`;

test('identifier_vectors_validate', () => {
  const r = runIdentifierValidation();
  assert.equal(r.kinds, 5);
  assert.equal(r.version, '0.7.0');
});

test('identifier_peerIdOfAnotherKey_isRejected', () => {
  const v = clone(vectors('pal3-v0.7-identifier-vectors.json'));
  v.peer.idHex = v.group.idHex;
  assert.throws(() => runIdentifierValidation(v), /peer id/);
});

test('identifier_networkIdUnderTheOldDomain_isRejected', () => {
  const v = clone(vectors('pal3-v0.7-identifier-vectors.json'));
  v.network.domain = 'pal3-id-network-v1';
  assert.throws(() => runIdentifierValidation(v), /network id/);
});

test('primitive_vectors_validate', () => {
  const r = runPrimitiveValidation();
  assert.ok(r.sha384 >= 3 && r.merkle >= 6 && r.revisions >= 9 && r.sealed >= 2 && r.sealedRejected >= 4 && r.cookieRetry === 2);
});

test('primitive_sealedBoxPositiveWithFlippedTag_isRejectedByTheValidator', () => {
  const v = clone(vectors('pal3-v0.7-primitive-vectors.json'));
  const good = v.sealedBox.positive[0];
  v.sealedBox.positive[0].sealedHex = flipHex(good.sealedHex, good.sealedHex.length - 3);
  assert.throws(() => runPrimitiveValidation(v), /does not open/);
});

test('primitive_sealedBoxRejectedCaseThatOpens_isRejectedByTheValidator', () => {
  const v = clone(vectors('pal3-v0.7-primitive-vectors.json'));
  const wrongAad = v.sealedBox.rejected.find((c) => c.name === 'wrongAad');
  wrongAad.aadHex = v.sealedBox.positive[0].aadHex;
  assert.throws(() => runPrimitiveValidation(v), /wrongAad/);
});

test('primitive_cookieWithAnotherPort_isRejected', () => {
  const v = clone(vectors('pal3-v0.7-primitive-vectors.json'));
  v.cookie.port += 1;
  assert.throws(() => runPrimitiveValidation(v), /cookie/);
});

test('primitive_cookieRetryHashOverTheBinder_isRejected', () => {
  const v = clone(vectors('pal3-v0.7-primitive-vectors.json'));
  v.helloCookieRetry.helloWithoutCookieHex = v.helloCookieRetry.firstTryHelloHex;
  assert.throws(() => runPrimitiveValidation(v), /HELLO without cookie/);
});

test('primitive_cookieRetryWithTheFirstTryBinder_isRejected', () => {
  const v = clone(vectors('pal3-v0.7-primitive-vectors.json'));
  const cr = v.helloCookieRetry;
  const at = (h) => h.indexOf('000a00000030') + 12;
  const firstBinder = cr.firstTryHelloHex.slice(at(cr.firstTryHelloHex), at(cr.firstTryHelloHex) + 96);
  cr.retryHelloHex = cr.retryHelloHex.slice(0, at(cr.retryHelloHex)) + firstBinder + cr.retryHelloHex.slice(at(cr.retryHelloHex) + 96);
  assert.throws(() => runPrimitiveValidation(v), /retry: psk binder/);
});

test('prekey_vectors_validate', () => {
  const r = runPrekeyValidation();
  assert.ok(r.positive >= 3 && r.negative >= 9);
});

test('prekey_tamperedSignedPrekey_isRejected', () => {
  const v = clone(vectors('pal3-v0.7-prekey-vectors.json'));
  const at = v.signedPrekey[0].signedHex.length - 40;
  v.signedPrekey[0].signedHex = flipHex(v.signedPrekey[0].signedHex, at);
  assert.throws(() => runPrekeyValidation(v), /validAtCreation/);
});

test('prekey_rejectedCaseWithAnotherCode_isRejectedByTheValidator', () => {
  const v = clone(vectors('pal3-v0.7-prekey-vectors.json'));
  v.rejected.find((c) => c.name === 'ekFailsTheModulusCheck').expectedError = 'E_PAL3_PREKEY_INVALID';
  assert.throws(() => runPrekeyValidation(v), /ekFailsTheModulusCheck/);
});

test('phraseIdentity_bip39_checksum_uses_sha256_without_changing_seed', () => {
  const phrase = `${'abandon '.repeat(23)}art`;
  assert.deepEqual(phraseToEntropy(phrase), Buffer.alloc(32));
  assert.equal(phraseToEntropy(`${'abandon '.repeat(24).trim()}`), null);
});

test('phraseIdentity_vectors_validate_and_pin_the_24_word_seed', () => {
  const r = runPhraseIdentityValidation();
  assert.ok(r.cases >= 4 && r.rejected >= 6);
  const v = vectors('pal3-v0.7-phrase-identity-vectors.json');
  const nine = v.cases.find((c) => c.name === 'words24AllNine');
  assert.equal(nine.phraseSeedHex, '09'.repeat(32));
  assert.equal(nine.identityDigestHex, 'c6a7b9d44d547d871da2140d94fa8987f41fb0b611d7d408a87947ba2f4c9dc0239cbebef94d74a16826d1bd7cd28eba');
  assert.ok(v.cases.every((c) => c.words === 24 && c.seedPath === 'entropyAsSeed'));
  assert.equal(v.wrongPathForTwentyFourWords, undefined);
});

test('phraseIdentity_shortPhrases_12_15_18_21_words_areRejectedEvenWithAValidChecksum', () => {
  const v = vectors('pal3-v0.7-phrase-identity-vectors.json');
  assert.deepEqual(v.shortPhrases.map((r) => r.words), [12, 15, 18, 21]);
  for (const r of v.shortPhrases) {
    assert.ok(anyLengthPhraseToEntropy(r.phrase), `${r.name} is well formed`);
    assert.equal(phraseToEntropy(r.phrase), null, `${r.name} is rejected`);
    assert.ok(r.entropyBits < 256);
  }
});

test('phraseIdentity_tamperedDigestOrSeedPath_isRejected', () => {
  const v = clone(vectors('pal3-v0.7-phrase-identity-vectors.json'));
  v.cases[0].identityDigestHex = v.cases[1].identityDigestHex;
  assert.throws(() => runPhraseIdentityValidation(v), /identity digest/);
  const w = clone(vectors('pal3-v0.7-phrase-identity-vectors.json'));
  w.cases[0].phraseSeedHex = '00'.repeat(32);
  assert.throws(() => runPhraseIdentityValidation(w), /seed/);
  const x = clone(vectors('pal3-v0.7-phrase-identity-vectors.json'));
  x.rejected = x.rejected.filter((r) => r.entropyBytes >= 16);
  assert.throws(() => runPhraseIdentityValidation(x), /short-entropy/);
  const y = clone(vectors('pal3-v0.7-phrase-identity-vectors.json'));
  y.cases[0].seedPath = 'sha384First32';
  assert.throws(() => runPhraseIdentityValidation(y), /seedPath/);
  const z = clone(vectors('pal3-v0.7-phrase-identity-vectors.json'));
  z.shortPhrases = z.shortPhrases.filter((r) => r.words !== 12);
  assert.throws(() => runPhraseIdentityValidation(z), /12-word/);
});

test('spec_hasNoLegacyPbkdf2Import_andRequires24Words', () => {
  const text = readFileSync(new URL('../spec/PAL3-PROTOCOL.md', import.meta.url), 'utf8');
  assert.doesNotMatch(text, /palexplorer-mobile-v1|PBKDF2-HMAC-SHA-256|Legacy import exception/);
  assert.match(text, /exactly 24 words/);
  assert.match(text, /first 8 bits of SHA-256 of the 32-byte entropy/);
  assert.match(text, /checksum is not part of the seed or an input to the PAL\/3 key schedule/);
  assert.doesNotMatch(text, /single exception to the hash rule/);
  assert.equal(readFileSync(new URL('../spec/v3/PAL-3.0.md', import.meta.url), 'utf8'), text);
});

test('frames_vectors_validate_and_cover_a_256_KiB_frame_in_five_records', () => {
  const r = runFrameValidation();
  assert.ok(r.seal >= 6 && r.reassembly >= 11);
  assert.equal(vectors('pal3-v0.7-frame-vectors.json').seal.find((c) => c.name === 'merkleBlock256KiB').records.length, 5);
});

test('frames_tamperedRecordHashOrExpectedError_isRejected', () => {
  const v = clone(vectors('pal3-v0.7-frame-vectors.json'));
  v.seal[1].records[0].wireSha384Hex = flipHex(v.seal[1].records[0].wireSha384Hex, 0);
  assert.throws(() => runFrameValidation(v), /wire/);
  const w = clone(vectors('pal3-v0.7-frame-vectors.json'));
  w.reassembly.find((r) => r.name === 'ninthOpenFrame').error = 'E_PAL3_FRAME_INVALID';
  assert.throws(() => runFrameValidation(w), /ninthOpenFrame/);
  const x = clone(vectors('pal3-v0.7-frame-vectors.json'));
  x.seal.find((c) => c.name === 'merkleBlock256KiB').records.pop();
  assert.throws(() => runFrameValidation(x), /256 KiB case/);
});

test('signaling_vectors_validate', () => {
  const r = runSignalingValidation();
  assert.ok(r.positive >= 2 && r.negative >= 14 && r.steps >= 10);
});

test('signaling_tamperedBlob_isRejected', () => {
  const v = clone(vectors('pal3-v0.7-signaling-vectors.json'));
  v.positive[0].blobHex = flipHex(v.positive[0].blobHex, v.positive[0].blobHex.length - 40);
  assert.throws(() => runSignalingValidation(v), /staticKey/);
});

test('signaling_rejectedCaseWithAnotherCode_isRejectedByTheValidator', () => {
  const v = clone(vectors('pal3-v0.7-signaling-vectors.json'));
  v.rejected.find((c) => c.name === 'badSignature').expectedError = 'E_PAL3_SIGNAL_DECRYPT_FAILED';
  assert.throws(() => runSignalingValidation(v), /badSignature/);
});

test('signaling_memberDeviceSignedByTheIdentityKeyInsteadOfTheDeviceKey_isRejected', () => {
  const v = clone(vectors('pal3-v0.7-signaling-vectors.json'));
  const member = v.positive.find((c) => c.name === 'memberDevice');
  member.blobHex = v.rejected.find((c) => c.name === 'memberDeviceWrongKey').blobHex;
  assert.throws(() => runSignalingValidation(v), /memberDevice: E_PAL3_SIGNAL_AUTH_FAILED/);
});

test('signaling_memberDeviceRevokedWithoutTheStatement_isAcceptedSoTheCaseNeedsIt', () => {
  const v = clone(vectors('pal3-v0.7-signaling-vectors.json'));
  delete v.rejected.find((c) => c.name === 'memberDeviceRevoked').revocationStatementHex;
  assert.throws(() => runSignalingValidation(v), /memberDeviceRevoked: expected E_PAL3_DEVICE_REVOKED, got accepted/);
});

test('signaling_replayStepWithTheWrongDecision_isRejectedByTheValidator', () => {
  const v = clone(vectors('pal3-v0.7-signaling-vectors.json'));
  v.replay[0].steps[1].expected = 'accept';
  assert.throws(() => runSignalingValidation(v), /sameBlobAgain/);
});

test('signaling_missingOrInvalidRecipientSeed_isSignalInvalidNotAThrow', () => {
  const v = vectors('pal3-v0.7-signaling-vectors.json');
  const blob = Buffer.from(v.positive[0].blobHex, 'hex');
  const nowMs = v.positive[0].verifyAtUnixMs;
  const recipientDigest = Buffer.from(v.recipientIdentityDigestHex, 'hex');
  for (const kemSeed of [undefined, null, Buffer.alloc(3)]) {
    assert.deepEqual(openSignalingModel(blob, { kemSeed, recipientDigest, nowMs }), { error: 'E_PAL3_SIGNAL_INVALID' });
  }
  const viaPrekey = Buffer.from(v.positive.find((c) => c.usesPrekey).blobHex, 'hex');
  const prekeys = [{ prekeyId: Buffer.from(v.prekey.prekeyIdHex, 'hex'), kemSeed: undefined, expiresAtMs: v.prekey.expiresAtMs }];
  assert.deepEqual(openSignalingModel(viaPrekey, { kemSeed: undefined, recipientDigest, prekeys, nowMs }), { error: 'E_PAL3_SIGNAL_INVALID' });
});

test('signaling_fractionalFloatPayload_isAccepted_and_floatOuterVersionIsRejected', () => {
  const v = vectors('pal3-v0.7-signaling-vectors.json');
  const c = v.positive.find((x) => x.name === 'fractionalFloatPayload');
  assert.equal(c.payload.quality, 0.5);
  const got = openSignalingModel(Buffer.from(c.blobHex, 'hex'), { kemSeed: Buffer.from(v.recipientStaticKemSeedHex, 'hex'), recipientDigest: Buffer.from(v.recipientIdentityDigestHex, 'hex'), nowMs: c.verifyAtUnixMs });
  assert.equal(got.ok, true);
  assert.equal(got.payload.weights[1], -1.5);
  const r = v.rejected.find((x) => x.name === 'outerVersionFloat');
  assert.throws(() => decodePalCbor(Buffer.from(r.blobHex, 'hex')), /E_PAL3_MALFORMED_BODY/);
});

test('signaling_compressedInputs_areRejectedNotInflated', () => {
  const v = vectors('pal3-v0.7-signaling-vectors.json');
  for (const name of ['compressedOuter', 'compressedPlaintext', 'compressedInner']) {
    const c = v.rejected.find((x) => x.name === name);
    const got = openSignalingModel(Buffer.from(c.blobHex, 'hex'), { kemSeed: Buffer.from(c.recipientKemSeedHex, 'hex'), recipientDigest: Buffer.from(c.recipientDigestHex, 'hex'), nowMs: c.verifyAtUnixMs });
    assert.deepEqual(got, { error: 'E_PAL3_SIGNAL_INVALID' }, name);
  }
});

test('pairRendezvous_vectors_validate', () => {
  const r = runPairRendezvousValidation();
  assert.equal(r.mailbox, 6);
  assert.equal(r.inbox, 3);
  assert.equal(r.chat, 6);
});

test('pairRendezvous_chatLocationOfThePlainRecipient_isRejected', () => {
  const v = clone(vectors('pal3-v0.7-pair-rendezvous-vectors.json'));
  v.chatMailboxLocationsToB.locations = v.mailboxLocationsToB.locations;
  assert.throws(() => runPairRendezvousValidation(v), /chat mailbox locations/);
});

test('pairRendezvous_pairKeyOfAnotherValue_isRejected', () => {
  const v = clone(vectors('pal3-v0.7-pair-rendezvous-vectors.json'));
  v.pairKey.keyHex = flipHex(v.pairKey.keyHex, 0);
  assert.throws(() => runPairRendezvousValidation(v), /pair key/);
});

test('pairRendezvous_inboxLocationOfAnotherEpoch_isRejected', () => {
  const v = clone(vectors('pal3-v0.7-pair-rendezvous-vectors.json'));
  v.inboxLocations.unixTimeMs += 900000;
  assert.throws(() => runPairRendezvousValidation(v), /inbox locations/);
});

test('privateShare_vectors_validate', () => {
  const r = runPrivateShareValidation();
  assert.ok(r.blocks >= 6 && r.negative >= 8);
});

test('privateShare_blockCiphertextBitFlipped_isRejected', () => {
  const v = clone(vectors('pal3-v0.7-private-share-vectors.json'));
  v.blocks[3].ciphertextHex = flipHex(v.blocks[3].ciphertextHex, 4);
  assert.throws(() => runPrivateShareValidation(v), /ciphertext/);
});

test('hardening_vectors_validate', () => {
  const r = runHardeningValidation();
  assert.ok(r.uri >= 15 && r.mlkem >= 5 && r.lengths >= 9 && r.scenarios >= 12 && r.credit >= 8 && r.ranges >= 6);
});

test('hardening_modulusDecisionFlipped_isRejected', () => {
  const v = clone(vectors('pal3-v0.7-hardening-vectors.json'));
  v.mlkem.cases.find((c) => c.name === 'firstCoefficient3329').decision = 'accepted';
  assert.throws(() => runHardeningValidation(v), /firstCoefficient3329/);
});

test('hardening_ekLengthDecisionFlipped_isRejected', () => {
  const v = clone(vectors('pal3-v0.7-hardening-vectors.json'));
  v.mlkem.lengths.cases.find((c) => c.name === 'ekOneShort').decision = 'accepted';
  assert.throws(() => runHardeningValidation(v), /ekOneShort/);
});

const palCore = process.env.PAL_CORE_PATH;
const generators = [
  ['generate-v0.7-primitive-vectors.mjs', 'pal3-v0.7-primitive-vectors.json'],
  ['generate-v0.7-identifier-vectors.mjs', 'pal3-v0.7-identifier-vectors.json'],
  ['generate-v0.7-prekey-vectors.mjs', 'pal3-v0.7-prekey-vectors.json'],
  ['generate-v0.7-signaling-vectors.mjs', 'pal3-v0.7-signaling-vectors.json'],
  ['generate-v0.7-phrase-identity-vectors.mjs', 'pal3-v0.7-phrase-identity-vectors.json'],
  ['generate-v0.7-frame-vectors.mjs', 'pal3-v0.7-frame-vectors.json'],
  ['generate-v0.7-pair-rendezvous-vectors.mjs', 'pal3-v0.7-pair-rendezvous-vectors.json'],
  ['generate-v0.6-private-share-vectors.mjs', 'pal3-v0.7-private-share-vectors.json'],
  ['generate-v0.6-hardening-vectors.mjs', 'pal3-v0.7-hardening-vectors.json'],
];
for (const [script, file] of generators) {
  test(`${script}_twoRuns_areByteIdenticalAndMatchTheCommittedFile`, { skip: palCore ? false : 'set PAL_CORE_PATH to a hn2/pal-core checkout with dependencies installed' }, () => {
    const dir = mkdtempSync(join(tmpdir(), 'pal-spec-vectors-'));
    try {
      const run = (out) => {
        execFileSync(process.execPath, [join(root, 'bin', script), '--pal-core', palCore, '--out', join(dir, out)], { stdio: 'pipe' });
        return readFileSync(join(dir, out));
      };
      const first = run('first.json');
      assert.ok(first.equals(run('second.json')), 'two runs differ');
      const committed = readFileSync(join(root, 'test-vectors', 'v3', file));
      const committedLf = Buffer.from(committed.toString('latin1').replaceAll('\r\n', '\n'), 'latin1');
      assert.ok(first.equals(committedLf), 'committed file differs from a fresh run');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
}

// Generates test-vectors/v3/pal3-v0.6-registry-vectors.json (spec appendix A.6 and sections 5.1, 12.5 item 4).
// Run: node bin/generate-v0.6-registry-vectors.mjs --pal-core <path to the hn2/pal-core checkout> [--out <file>]
// The decisions are written from the rules of A.6 and 5.1 (one registered suite, 0x0004), nothing random reaches the file.
import { resolve } from 'node:path';
import { palCoreArg } from './cnsa2-reference.mjs';
import { ascii, hex, vectorDir, writeVector } from './handshake-common.mjs';

const { out } = palCoreArg('node bin/generate-v0.6-registry-vectors.mjs --pal-core <path> [--out <file>]');

const SUITE = 0x0004;
const ids = (listHex) => Array.from({ length: listHex.length / 4 }, (_, i) => parseInt(listHex.slice(i * 4, i * 4 + 4), 16));

// 5.1: the responder selects the first entry of suite_list that it supports; the registry holds only 0x0004.
function respond({ versionListHex, suiteListHex, responderSuites }) {
  if (versionListHex.length < 4 || versionListHex.length % 4 !== 0 || suiteListHex.length < 4 || suiteListHex.length % 4 !== 0) return { error: 'E_PAL3_HANDSHAKE_INVALID' };
  const supportsV3 = ids(versionListHex).includes(3);
  const selected = ids(suiteListHex).find((id) => id === SUITE && (responderSuites === null || responderSuites.includes(id)));
  if (!supportsV3 || selected === undefined) return { error: 'E_PAL3_DOWNGRADE' };
  return { selectedVersion: 3, selectedSuite: selected };
}
const selection = [];
function select(name, description, { versionListHex, suiteListHex, responderSuites = null }) {
  selection.push({ name, description, versionListHex, suiteListHex, responderSuites, registeredSuites: [SUITE], expected: respond({ versionListHex, suiteListHex, responderSuites }) });
}
select('versionThreeSuiteFour', 'The one registered version and suite', { versionListHex: '0003', suiteListHex: '0004' });
select('versionListOffersAnOldAndTheCurrentVersion', 'A future-proof initiator offers 0x0002 and 0x0003', { versionListHex: '00020003', suiteListHex: '0004' });
select('suiteListPrefersAnUnregisteredSuite', 'Preference order: the unassigned 0x0003 is skipped, the first registered suite is taken', { versionListHex: '0003', suiteListHex: '00030004' });
select('suiteListPrefersTheWithdrawnHybridSuite', 'The withdrawn hybrid suite 0x0001 is skipped even when it comes first, 0x0004 is taken', { versionListHex: '0003', suiteListHex: '00010004' });
select('suiteListWithOnlyUnregisteredSuites', 'No offered suite is registered: abort with the one code of 12.5 item 4', { versionListHex: '0003', suiteListHex: '00020003' });
select('suiteListWithOnlyTheWithdrawnHybridSuite', 'A Draft 0.6.x initiator offers only 0x0001: MUST NOT be accepted, abort', { versionListHex: '0003', suiteListHex: '0001' });
select('reservedSuiteZero', 'Suite 0x0000 is reserved and never selected', { versionListHex: '0003', suiteListHex: '0000' });
select('versionListWithoutThree', 'No supported version', { versionListHex: '0002', suiteListHex: '0004' });
select('responderAcceptsOnlySuiteFour', 'The responder configuration narrows the choice to suite 0x0004', { versionListHex: '0003', suiteListHex: '0004', responderSuites: [SUITE] });
select('responderConfiguredForTheWithdrawnSuite', 'A responder configured for 0x0001 cannot accept it: the suite is withdrawn, so no suite is supported', { versionListHex: '0003', suiteListHex: '00010004', responderSuites: [1] });
select('versionListOddLength', 'version_list of 3 bytes is malformed', { versionListHex: '000300', suiteListHex: '0004' });
select('suiteListEmpty', 'An empty suite_list is malformed', { versionListHex: '0003', suiteListHex: '' });

// 5.1: the initiator aborts with E_PAL3_DOWNGRADE when ACCEPT names a suite it did not offer, and never accepts a suite other than 0x0004.
const acceptCheck = [];
function check(name, description, offeredSuiteListHex, acceptSuite) {
  const accepted = ids(offeredSuiteListHex).includes(acceptSuite) && acceptSuite === SUITE;
  acceptCheck.push({ name, description, offeredSuiteListHex, acceptSuite, expected: accepted ? { accepted: true } : { error: 'E_PAL3_DOWNGRADE' } });
}
check('acceptNamesTheOfferedSuite', 'ACCEPT echoes the one offered suite 0x0004', '0004', 4);
check('acceptNamesASuiteNotOffered', 'ACCEPT names 0x0002, which the initiator did not offer', '0004', 2);
check('acceptNamesTheWithdrawnHybridSuite', 'ACCEPT names the withdrawn 0x0001, which the initiator did not offer', '0004', 1);
check('acceptNamesAnUnassignedSuite', 'ACCEPT names the unassigned 0x0003', '0004', 3);
check('acceptNamesTheReservedSuite', 'ACCEPT names the reserved 0x0000', '0004', 0);
check('acceptNamesTheWithdrawnSuiteThatWasOffered', 'Even if a broken initiator offered 0x0001, ACCEPT naming it is refused: 0x0001 MUST NOT be accepted', '00010004', 1);

// Capability tokens: sorted bytewise, unique, comma-separated.
const canonical = (tokens) => [...new Set(tokens)].sort((a, b) => Buffer.compare(ascii(a), ascii(b)));
const capabilityEncoding = [
  ['sortedAndUniqueOnTheWire', 'Tokens are sorted bytewise and de-duplicated before they are sent', ['stream.v1', 'core.v1', 'grants.v1', 'core.v1']],
  ['defaultSet', 'The set an initiator advertises by default: the core tokens, pad.v1 and the two default C2 capabilities', ['core.v1', 'stream.v1', 'grants.v1', 'pad.v1', 'c2-key-update', 'c2-cid-v2']],
  ['optionalBulkPlaintextToken', 'The optional c2-bulk-plaintext-record token sorts among the others', ['c2-key-update', 'core.v1', 'c2-bulk-plaintext-record', 'swarm.v1']],
].map(([name, description, input]) => {
  const text = canonical(input).join(',');
  return { name, description, input, capabilitiesHex: hex(ascii(text)), capabilitiesAscii: text };
});
const capabilityIntersection = [
  [['core.v1', 'stream.v1', 'grants.v1', 'c2-key-update', 'pad.v1'], ['core.v1', 'stream.v1', 'swarm.v1', 'pad.v1']],
  [['core.v1', 'c2-bulk-plaintext-record'], ['core.v1', 'c2-key-update']],
  [['core.v1'], []],
].map(([local, remote]) => ({ local, remote, expected: canonical(local.filter((t) => remote.includes(t))) }));

// A.6: a new suite MUST name only CNSA 2.0 algorithms. The id is checked first (E_PAL3_SUITE_INVALID), then the algorithms
// (E_PAL3_SUITE_REJECTED), then whether the id is taken (E_PAL3_SUITE_INVALID).
const CNSA2 = { kemName: 'ML-KEM-1024', sigName: 'ML-DSA-87', aeadName: 'AES-256-GCM', hashName: 'SHA-384' };
function registrationError(r) {
  if (!Number.isInteger(r.suiteId) || r.suiteId < 1 || r.suiteId > 0xffff) return 'E_PAL3_SUITE_INVALID';
  if (r.kemName !== CNSA2.kemName || r.sigName !== CNSA2.sigName || r.aeadName !== CNSA2.aeadName || r.hashName !== CNSA2.hashName) return 'E_PAL3_SUITE_REJECTED';
  if (r.suiteId === SUITE) return 'E_PAL3_SUITE_INVALID';
  return null;
}
const registrationRejected = [
  ['suiteZero', 'The reserved id 0x0000, even with CNSA 2.0 algorithms', { suiteId: 0, ...CNSA2 }],
  ['suiteFourAgain', 'The registered id 0x0004 cannot be registered again', { suiteId: 4, ...CNSA2 }],
  ['withdrawnHybridSuiteOne', 'The old hybrid suite 0x0001 (X25519 + ML-KEM-768, Ed25519 + ML-DSA-65, ChaCha20-Poly1305)', { suiteId: 1, kemName: 'X25519+ML-KEM-768', sigName: 'Ed25519+ML-DSA-65', aeadName: 'ChaCha20-Poly1305-IETF', hashName: 'SHA-384' }],
  ['classicalOnlySuite', 'A classical-only suite', { suiteId: 0x0100, kemName: 'X25519', sigName: 'Ed25519', aeadName: 'ChaCha20-Poly1305-IETF', hashName: 'SHA-256' }],
  ['hybridKemWithPureSignature', 'A hybrid KEM (X25519 + ML-KEM-1024) is not CNSA 2.0', { suiteId: 0x0101, ...CNSA2, kemName: 'X25519+ML-KEM-1024' }],
  ['lowerSecurityLevelKem', 'ML-KEM-768 is not the CNSA 2.0 parameter set', { suiteId: 0x0102, ...CNSA2, kemName: 'ML-KEM-768' }],
  ['lowerSecurityLevelSignature', 'ML-DSA-65 is not the CNSA 2.0 parameter set', { suiteId: 0x0103, ...CNSA2, sigName: 'ML-DSA-65' }],
  ['hashBasedSignature', 'SLH-DSA may not be used in PAL/3', { suiteId: 0x0104, ...CNSA2, sigName: 'SLH-DSA-SHA2-256s' }],
  ['preHashedSignature', 'HashML-DSA may not be used in PAL/3', { suiteId: 0x0105, ...CNSA2, sigName: 'HashML-DSA-87' }],
  ['chachaAead', 'ChaCha20-Poly1305 is not a CNSA 2.0 algorithm', { suiteId: 0x0106, ...CNSA2, aeadName: 'ChaCha20-Poly1305-IETF' }],
  ['otherHash', 'SHA-256 is not the hash of the suite', { suiteId: 0x0107, ...CNSA2, hashName: 'SHA-256' }],
  ['idAboveU16', 'A suite id above 0xffff', { suiteId: 0x10000, ...CNSA2 }],
].map(([name, description, r]) => {
  const expectedError = registrationError(r);
  if (!expectedError) throw new Error(`${name} is not rejected`);
  return { name, description, ...r, expectedError };
});

writeVector(out || resolve(vectorDir, 'pal3-v0.6-registry-vectors.json'), {
  specVersion: '0.7.0',
  section: 'A.6',
  description: 'Protocol version and suite registry: the HELLO version_list and suite_list decision (the single E_PAL3_DOWNGRADE of 12.5 item 4), the initiator check of the ACCEPT suite (5.1), capability token encoding and intersection, and the registration rules of cipher suites (a new suite names only CNSA 2.0 algorithms). Suite 0x0004 is the only registered suite; 0x0001 is withdrawn and 0x0002, 0x0003 are not assigned.',
  generatedBy: 'bin/generate-v0.6-registry-vectors.mjs',
  wireProtocolVersion: 3,
  registry: {
    suite4: { id: 4, name: 'PAL3-CNSA2', kem: 'ML-KEM-1024', signature: 'ML-DSA-87', aead: 'AES-256-GCM', headerProtection: 'AES-256-ECB', stream: 'AES-256-CTR', hash: 'SHA-384', mac: 'HMAC-SHA-384', kdf: 'HKDF-SHA-384', passwordKdf: 'PBKDF2-HMAC-SHA-384' },
    reservedIds: [0],
    withdrawnIds: [1],
    unregisteredIds: [2, 3],
  },
  selection,
  acceptCheck,
  capabilityEncoding,
  capabilityIntersection,
  registrationRejected,
});

// Generates test-vectors/v3/pal3-v0.6-pex-vectors.json (spec sections 14.3 and 8.4, peer exchange), Draft 0.7.0.
// Run: node bin/generate-v0.6-pex-vectors.mjs [--out <file>]   (no crypto; --pal-core is accepted and ignored)
// A peer is named by its identity digest (96 lowercase hexadecimal characters, 4.4). The expected result of every case is written here by hand from the
// specification text; validators/network.mjs checks it with a separate model.
import { writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const args = process.argv.slice(2);
const opt = (name) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : null; };
const out = opt('--out') || resolve(dirname(fileURLToPath(import.meta.url)), '../test-vectors/v3/pal3-v0.6-pex-vectors.json');

const MAX_PEX_PEERS = 32;
const MAX_UNVERIFIED = 16;
const k = (n) => n.toString(16).padStart(2, '0').repeat(48);
const ROOT = 'ab'.repeat(48);
const REPORTER = k(0xa1);
const OTHER_REPORTER = k(0xa2);
const FIELDS = ['peerId', 'reporter', 'verified'];

const unverified = (ids, reporter = REPORTER) => ids.map((peerId) => ({ peerId, verified: false, reporter }));
function learn(name, description, { response, reporterId = REPORTER, before = [], learned, stored }) {
  return {
    name, description, rootHashHex: ROOT, reporterId, before, response,
    expected: { learned, storedPeerIds: [...stored].sort(), storedFieldNames: stored.length ? FIELDS : [] },
  };
}
const first16 = (ids) => ids.slice(0, MAX_UNVERIFIED);
const thirtyTwo = Array.from({ length: MAX_PEX_PEERS }, (_, i) => k(0x10 + i));
const twenty = Array.from({ length: 20 }, (_, i) => k(0x40 + i));

const cases = [
  learn('plainIdsAreLearned', 'Three entries with a peer id only', { response: { peers: [{ peerId: k(1) }, { peerId: k(2) }, { peerId: k(3) }] }, learned: unverified([k(1), k(2), k(3)]), stored: [k(1), k(2), k(3)] }),
  learn('addressFieldsAreIgnored', 'host and port in an entry are ignored and never stored', {
    response: { peers: [{ peerId: k(1), host: '203.0.113.7', port: 52474 }, { peerId: k(2), host: 'example.org', port: 1 }] }, learned: unverified([k(1), k(2)]), stored: [k(1), k(2)] }),
  learn('upperCaseIdIsRegisteredLowerCase', 'The id is registered in lower case', { response: { peers: [{ peerId: k(0xab).toUpperCase() }] }, learned: unverified([k(0xab)]), stored: [k(0xab)] }),
  learn('malformedEntriesAreSkipped', 'A short id, a 64-character value, a non-hex id, a missing id and a non-object entry are skipped; the valid one is kept', {
    response: { peers: [{ peerId: 'ab'.repeat(47) }, { peerId: 'ab'.repeat(32) }, { peerId: 'zz'.repeat(48) }, {}, null, { peerId: k(5) }] }, learned: unverified([k(5)]), stored: [k(5)] }),
  learn('entriesBeyondTheThirtySecondAreNotRead', 'The 33rd entry is the reporter itself and would be verified if it were read; it is not read', {
    response: { peers: [...thirtyTwo.map((peerId) => ({ peerId })), { peerId: REPORTER }] }, learned: unverified(first16(thirtyTwo)), stored: first16(thirtyTwo) }),
  learn('responseThatIsNotAnArrayLearnsNothing', 'peers is an object', { response: { peers: { peerId: k(1) } }, learned: [], stored: [] }),
  learn('reporterAnnouncingItselfIsVerified', 'An entry equal to the authenticated reporter is marked verified; third-party entries are not', {
    response: { peers: [{ peerId: REPORTER }, { peerId: k(7) }] }, learned: [{ peerId: REPORTER, verified: true, reporter: REPORTER }, ...unverified([k(7)])], stored: [REPORTER, k(7)] }),
  learn('oneReporterCannotFillTheSwarm', 'At most 16 unverified entries per reporter', { response: { peers: twenty.map((peerId) => ({ peerId })) }, learned: unverified(first16(twenty)), stored: first16(twenty) }),
  learn('thirdPartyReportNeverOverwritesAKnownPeer', 'The peer is already known from another reporter and stays so', {
    response: { peers: [{ peerId: k(9) }] }, reporterId: OTHER_REPORTER, before: [{ peerId: k(9), reporterId: REPORTER }], learned: unverified([k(9)], REPORTER), stored: [k(9)] }),
];

// The responder side: only ids leave, even when the table holds more.
const registeredIds = Array.from({ length: 40 }, (_, i) => k(0x70 + i + 1));
const responder = {
  rootHashHex: ROOT, registered: registeredIds.length, registeredIds, response: { peers: registeredIds.slice(0, MAX_PEX_PEERS).map((peerId) => ({ peerId })) },
  expected: { peerCount: MAX_PEX_PEERS, entryFieldNames: ['peerId'], invalidRootHashError: 'E_PAL3_PEX_INVALID', otherOperation: 'not handled' },
};

const doc = {
  specVersion: '0.7.0',
  section: '14.3',
  description: 'Peer exchange without addresses: what a receiver learns from a pex.exchange response and what a responder sends. A peer is named by its identity digest (peerId, 96 hexadecimal characters).',
  generatedBy: 'bin/generate-v0.6-pex-vectors.mjs',
  limits: { maxEntries: MAX_PEX_PEERS, maxUnverifiedPerReporter: MAX_UNVERIFIED, peerIdHexLength: 96, rootHashHexLength: 96 },
  receive: cases,
  respond: responder,
};
writeFileSync(out, `${JSON.stringify(doc, null, 2)}\n`);
console.log(`wrote ${out}: ${cases.length} receive cases`);

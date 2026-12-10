// Generates test-vectors/v3/pal3-v0.7-nat-traversal-vectors.json (spec section 4.1: N1 global unicast, N3 observations, N6 relay reservation, buddy.intro start times).
// Run: node bin/generate-v0.6-nat-traversal-vectors.mjs --pal-core <path to the hn2/pal-core checkout> [--out <file>]
// Draft 0.7.0: the relay reservation is built here from the specification text (PAL-CBOR { body, sigMldsa87 }, ML-DSA-87, context pal3-relay-v2, deterministic mode
// of bin/cnsa2-reference.mjs) and its decisions come from the model in this file; the pure non-crypto parts (addresses, observations, punch plans, pacing,
// ports, DHT address rule, quota meter) still come from the pal-core reference.
import { writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { loadCnsa2 } from './cnsa2-reference.mjs';

const args = process.argv.slice(2);
const opt = (name) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : null; };
const palCore = opt('--pal-core');
if (!palCore) { console.error('usage: node bin/generate-v0.6-nat-traversal-vectors.mjs --pal-core <path> [--out <file>]'); process.exit(2); }
const out = opt('--out') || resolve(dirname(fileURLToPath(import.meta.url)), '../test-vectors/v3/pal3-v0.7-nat-traversal-vectors.json');
const cn = await loadCnsa2(palCore);
const ref = { lib: cn.lib };
const rv = await ref.lib('pal3/rendezvous.js');
const mp = await ref.lib('pal3/multipath.js');
const { encodeValue, decodeValue } = cn;

const hex = (b) => Buffer.from(b).toString('hex');
const code = (fn) => { try { return { value: fn() }; } catch (err) { return { error: /^(E_[A-Z0-9_]+)/.exec(err.message)?.[1] ?? err.message }; } };

// N1 and N3: which addresses count as global unicast.
const addresses = [
  ['ipv4Public', '8.8.8.8'], ['ipv4PublicHighOctet', '223.255.255.254'], ['ipv4This', '0.1.2.3'], ['ipv4Private10', '10.1.2.3'], ['ipv4Loopback', '127.0.0.1'],
  ['ipv4LinkLocal', '169.254.1.1'], ['ipv4Private172Low', '172.16.0.1'], ['ipv4Private172High', '172.31.255.255'], ['ipv4Public172Outside', '172.32.0.1'],
  ['ipv4Private192', '192.168.1.1'], ['ipv4CgnatLow', '100.64.0.1'], ['ipv4CgnatHigh', '100.127.255.255'], ['ipv4Public100Outside', '100.128.0.1'],
  ['ipv4Multicast', '224.0.0.1'], ['ipv4Reserved', '240.0.0.1'], ['ipv4Broadcast', '255.255.255.255'], ['ipv4OctetAbove255', '999.1.1.1'],
  ['ipv4MappedPublic', '::ffff:8.8.8.8'], ['ipv4MappedPrivate', '::ffff:10.0.0.1'],
  ['ipv6Global', '2606:4700:4700::1111'], ['ipv6GlobalLowEdge', '2000::1'], ['ipv6GlobalHighEdge', '3fff:1000::1'],
  ['ipv6Unspecified', '::'], ['ipv6Loopback', '::1'], ['ipv6LinkLocal', 'fe80::1'], ['ipv6UniqueLocal', 'fd00::1'], ['ipv6Multicast', 'ff02::1'],
  ['ipv6Documentation2001Db8', '2001:db8::1'], ['ipv6Documentation3fff', '3fff::1'], ['ipv6DocumentationLastOf3fff', '3fff:0fff:ffff::1'],
  ['ipv6OutsideTwoThousandSlash3', '4000::1'], ['ipv6BracketedGlobal', '[2606:4700:4700::1111]'], ['notAnAddress', 'example.org'],
].map(([name, ip]) => ({ name, ip, globalUnicast: rv.isGlobalUnicastIp(ip) }));

// N3: the observation table.
const id = (n) => n.toString(16).padStart(2, '0').repeat(32);
const rec = (atMs, observer, observerIp, observedIp, observedPort) => ({ atMs, observer, observerIp, observedIp, observedPort });
function scenario(name, description, steps, options = {}) {
  const tracker = new rv.ReflexiveAddressTracker(options);
  const recorded = steps.map((s) => {
    const r = tracker.recordObservation({ observerIdentityEdPk: id(s.observer), observerRemoteIp: s.observerIp, observedIp: s.observedIp, observedPort: s.observedPort, nowMs: s.atMs });
    const sum = r.accepted ? r.summary : null;
    return { ...s, expected: r.accepted ? { accepted: true, quorumMet: Boolean(sum.quorumMet), verifiedIp: sum.verifiedIp ?? null, verifiedPort: sum.verifiedPort ?? null, observers: tracker.observations.size } : { accepted: false, reason: r.reason } };
  });
  return { name, description, options, steps: recorded };
}
const T0 = 1763985600000;
const PUBLIC = '8.8.8.8';
const observations = [
  scenario('singleObservationIsNeverConfirmed', 'One observer is not a quorum', [rec(T0, 1, '192.0.2.5', PUBLIC, 40000)]),
  scenario('twoObserversOnDifferentPrefixesAgree', 'Two observers on different /24 prefixes that report the same address confirm it', [
    rec(T0, 1, '192.0.2.5', PUBLIC, 40000), rec(T0 + 1, 2, '198.51.100.5', PUBLIC, 40000)]),
  scenario('twoObserversThatDisagreeConfirmNothing', 'Different reported addresses', [rec(T0, 1, '192.0.2.5', PUBLIC, 40000), rec(T0 + 1, 2, '198.51.100.5', '8.8.4.4', 40000)]),
  scenario('oneObserverPerIdentity', 'The same identity reports twice from two places: it still counts once', [
    rec(T0, 1, '192.0.2.5', PUBLIC, 40000), rec(T0 + 1, 1, '198.51.100.5', PUBLIC, 40000)]),
  scenario('oneObserverPerSourcePrefix', 'Two identities on one /24: only the later one is kept', [
    rec(T0, 1, '192.0.2.5', PUBLIC, 40000), rec(T0 + 1, 2, '192.0.2.77', PUBLIC, 40000)]),
  scenario('observationsExpireAfterTenMinutes', 'The first observation is gone after 10 minutes, so the second is alone', [
    rec(T0, 1, '192.0.2.5', PUBLIC, 40000), rec(T0 + 600000, 2, '198.51.100.5', PUBLIC, 40000)]),
  scenario('observationJustBeforeExpiryStillCounts', '599999 ms', [rec(T0, 1, '192.0.2.5', PUBLIC, 40000), rec(T0 + 599999, 2, '198.51.100.5', PUBLIC, 40000)]),
  scenario('privateAddressIsNotAccepted', 'A reported private address', [rec(T0, 1, '192.0.2.5', '192.168.1.5', 40000)]),
  scenario('documentationIpv6IsNotAccepted', 'A reported 3fff::/20 address', [rec(T0, 1, '192.0.2.5', '3fff::1', 40000)]),
  scenario('portZeroAndAbove65535AreNotAccepted', 'Ports outside 1..65535', [rec(T0, 1, '192.0.2.5', PUBLIC, 0), rec(T0 + 1, 2, '198.51.100.5', PUBLIC, 65536), rec(T0 + 2, 3, '45.36.1.5', PUBLIC, 65535)]),
  scenario('portsAreNotConfirmedByAnIpQuorumAlone', 'Same IP, different ports (symmetric NAT): the IP is confirmed, the port is the last one seen', [
    rec(T0, 1, '192.0.2.5', PUBLIC, 40000), rec(T0 + 1, 2, '198.51.100.5', PUBLIC, 40002)]),
  scenario('tableHoldsAtMostSixtyFourObservers', 'The 65th observer on a new prefix drops the oldest', Array.from({ length: 65 }, (_, i) => rec(T0 + i, i + 1, `${20 + Math.floor(i / 200)}.${i}.0.1`, PUBLIC, 40000))),
];

// buddy.intro start times.
const punch = [[40, 40], [100, 300], [300, 100], [2000, 2000], [5000, 100], [0, 0], [10, 2000]].map(([ri, rt]) => {
  const p = mp.createBuddyHolePunchPlan({ buddyPk: null, initiatorPk: id(1), initiatorEndpoint: { host: '203.0.113.1', port: 1 }, targetPk: id(2), targetEndpoint: { host: '203.0.113.2', port: 2 }, initiatorRttMs: ri, targetRttMs: rt, nowMs: T0 });
  return { initiatorRttMs: ri, targetRttMs: rt, initiatorStartInMs: p.forInitiator.startInMs, targetStartInMs: p.forTarget.startInMs };
});
const punchWithoutRtt = (() => {
  const p = mp.createBuddyHolePunchPlan({ buddyPk: null, initiatorPk: id(1), initiatorEndpoint: { host: '203.0.113.1', port: 1 }, targetPk: id(2), targetEndpoint: { host: '203.0.113.2', port: 2 }, nowMs: T0 });
  return { hasStartInMs: 'startInMs' in p.forInitiator, punchAtMs: p.punchAtMs - T0 };
})();

// N6: relay reservation (Draft 0.7.0): body { v: 2, sessionId, relayPk, clientDigest, issuedAtMs, expiresAtMs, maxBytes, maxBandwidthBps }, envelope { body, sigMldsa87 },
// msg = ascii('pal3-relay-v2') || SHA-384(body), ML-DSA-87 with context pal3-relay-v2.
const RELAY_CONTEXT = 'pal3-relay-v2';
const mk = (label) => { const id = cn.identity(label); return { dsaSeed: id.signing.secretKey, dsaPublicKey: Buffer.from(id.signing.publicKey), identityDigest: Buffer.from(id.identityDigest), seedHex: hex(cn.seed(`identity-${label}`)) }; };
const relay = mk('nat-relay'); const client = mk('nat-client'); const thief = mk('nat-thief');
const pin = (i) => i.identityDigest;
const SESSION = Buffer.alloc(16, 0x5e);
const NOW = T0;
function token({ sessionId = SESSION, issuedAtMs = NOW - 1000, durationMs = 15 * 60 * 1000, maxBytes = 256 * 1024 * 1024, maxBandwidthBps = 2 * 1024 * 1024, clientId = client, signWith = relay } = {}) {
  const body = Buffer.from(encodeValue({
    v: 2, sessionId: Buffer.from(sessionId), relayPk: relay.dsaPublicKey, clientDigest: pin(clientId),
    issuedAtMs: BigInt(issuedAtMs), expiresAtMs: BigInt(issuedAtMs + durationMs), maxBytes: BigInt(maxBytes), maxBandwidthBps: Number(maxBandwidthBps),
  }));
  const msg = Buffer.concat([Buffer.from(RELAY_CONTEXT, 'ascii'), createHash('sha384').update(body).digest()]);
  return { body, sigMldsa87: cn.sign(msg, signWith.dsaSeed, RELAY_CONTEXT) };
}
const encoded = (t) => Buffer.from(encodeValue({ body: t.body, sigMldsa87: t.sigMldsa87 }));
const flip = (bytes) => { const c = Buffer.from(bytes); c[c.length - 1] ^= 1; return c; };

// The verification of N6, written from the specification: the checks run in this order.
function verifyReservation(tokenBytes, { expectedRelay, presenter, sessionId, now }) {
  const fail = (code) => { throw new Error(code); };
  if (!sessionId || sessionId.length !== 16) fail('E_PAL3_RELAY_INVALID');
  const env = decodeValue(tokenBytes);
  const body = decodeValue(env.body);
  if (body.v !== 2 || !Buffer.isBuffer(body.relayPk) || body.relayPk.length !== 2592 || !Buffer.isBuffer(body.clientDigest) || body.clientDigest.length !== 48 || !Buffer.isBuffer(env.sigMldsa87)) fail('E_PAL3_RELAY_INVALID');
  if (!Buffer.from(cn.crypto.identityDigest(body.relayPk)).equals(pin(expectedRelay))) fail('E_PAL3_RELAY_ISSUER_MISMATCH');
  if (!body.clientDigest.equals(pin(presenter))) fail('E_PAL3_RELAY_CLIENT_MISMATCH');
  if (!Buffer.from(body.sessionId).equals(sessionId)) fail('E_PAL3_RELAY_SESSION_MISMATCH');
  if (BigInt(now) >= body.expiresAtMs) fail('E_PAL3_RELAY_EXPIRED');
  if (body.issuedAtMs > BigInt(now + 300000)) fail('E_PAL3_RELAY_INVALID');
  const msg = Buffer.concat([Buffer.from(RELAY_CONTEXT, 'ascii'), createHash('sha384').update(env.body).digest()]);
  if (!cn.crypto.verify(env.sigMldsa87, msg, body.relayPk, RELAY_CONTEXT)) fail('E_PAL3_RELAY_AUTH_FAILED');
  return body;
}
const reservationCases = [
  ['valid', encoded(token()), {}],
  ['wrongPresentingClient', encoded(token()), { presenter: thief }],
  ['wrongRelayPin', encoded(token()), { expectedRelay: thief }],
  ['wrongSession', encoded(token()), { sessionId: Buffer.alloc(16, 1) }],
  ['sessionNotGiven', encoded(token()), { sessionId: null }],
  ['sessionOfWrongLength', encoded(token()), { sessionId: Buffer.alloc(8, 0x5e) }],
  ['expired', encoded(token({ issuedAtMs: NOW - 20 * 60 * 1000 })), {}],
  ['expiresExactlyNow', encoded(token({ issuedAtMs: NOW - 900000 })), {}],
  ['issuedMoreThanFiveMinutesAhead', encoded(token({ issuedAtMs: NOW + 5 * 60 * 1000 + 1 })), {}],
  ['issuedExactlyFiveMinutesAhead', encoded(token({ issuedAtMs: NOW + 5 * 60 * 1000 })), {}],
  ['bodyChangedAfterSigning', Buffer.from(encodeValue({ ...decodeValue(encoded(token())), body: token({ maxBytes: 2 ** 30 }).body })), {}],
  ['versionChangedAfterSigning', Buffer.from(encodeValue({ ...decodeValue(encoded(token())), body: flip(token().body) })), {}],
  ['signatureChanged', Buffer.from(encodeValue({ ...decodeValue(encoded(token())), sigMldsa87: flip(token().sigMldsa87) })), {}],
  ['signedByAnotherKeyButNamingTheRelay', encoded(token({ signWith: thief })), {}],
  ['signedWithContextOfDraft06', Buffer.from(encodeValue({ body: token().body, sigMldsa87: cn.sign(Buffer.concat([Buffer.from('pal3-relay-v1', 'ascii'), createHash('sha384').update(token().body).digest()]), relay.dsaSeed, 'pal3-relay-v1') })), {}],
].map(([name, tokenBytes, over]) => {
  const opts = { expectedRelay: relay, presenter: client, sessionId: SESSION, now: NOW, ...over };
  const r = code(() => verifyReservation(tokenBytes, opts));
  return {
    name, tokenHex: hex(tokenBytes), nowMs: NOW,
    expectedRelayIdentity: opts.expectedRelay === relay ? 'relay' : 'thief', presenter: opts.presenter === client ? 'client' : 'thief',
    sessionIdHex: opts.sessionId ? hex(opts.sessionId) : null, expected: r.error ? { error: r.error } : { accepted: true },
  };
});
const bodyOfValid = verifyReservation(encoded(token({ maxBytes: 1000, maxBandwidthBps: 600 })), { expectedRelay: relay, presenter: client, sessionId: SESSION, now: NOW });
const meterSteps = [[0, 500], [0, 500], [0, 1], [1000, 100], [1000, 100], [1000, 500], [20 * 60 * 1000, 1]];
let clockNow = NOW;
const meter = new rv.RelayQuotaMeter(bodyOfValid, { now: () => clockNow });
const quota = meterSteps.map(([dt, bytes]) => {
  clockNow = NOW + dt;
  const r = code(() => meter.tryConsume(bytes));
  return { atMs: dt, bytes, expected: r.error ? { error: r.error } : { forwarded: r.value } };
});

// N4 pacing and N5 port bound (hn2/pal-core#457), and the PAL-DHT rule for its own external address (N3, stricter quorum).
const punchPacing = [5, 19, 20, 21, 100, 0, -5, Number.NaN, undefined].map((requested) => {
  const effectiveMs = mp.punchIntervalMs(requested);
  return { requestedMs: Number.isNaN(requested) ? 'NaN' : (requested ?? null), effectiveMs, probesPerSecondAtMost: 1000 / effectiveMs };
});
const portPrediction = [
  ['sequentialStride', 'Two observed ports 4 apart', [41000, 41004], 16],
  ['defaultBound', 'No maxPorts: the default is the bound', [41000, 41004], undefined],
  ['askingForTheBound', 'maxPorts 64', [41000, 41004], 64],
  ['askingForMoreThanTheBound', 'maxPorts 256 is lowered to 64', [41000, 41004], 256],
  ['askingForAThousand', 'maxPorts 1000 is lowered to 64', [41000], 1000],
  ['noObservationsUsesTheBasePort', 'No observation: probing starts at the base port', [], 32],
  ['observedBelow1024IsIgnored', 'Ports below 1024 are never probed', [80, 443], 64],
  ['nearTheTopOfTheRange', 'Ports above 65535 are never probed', [65500, 65510], 64],
].map(([name, description, ports, maxPorts]) => {
  const out = mp.predictSymmetricNatPorts({ observations: ports.map((externalPort) => ({ externalPort })), ...(maxPorts === undefined ? {} : { maxPorts }) });
  return { name, description, observedPorts: ports, maxPorts: maxPorts ?? null, ports: out };
});

const { Pal3Dht } = await ref.lib('pal3/dht.js');
const MIN = 60 * 1000;
const rep = (n) => `${20 + n}.0.0.1`;
const X = '203.0.113.7';
const dhtScenarios = [
  ['threeDistinctPrefixesAgree', 'Three reporters in three different /16 prefixes report the same address', [[0, X, rep(1)], [1000, X, rep(2)], [2000, X, rep(3)]]],
  ['twoPrefixesAreNotEnough', 'Two prefixes agree', [[0, X, rep(1)], [1000, X, rep(2)]]],
  ['oneReporterPerPrefix', 'Three reporters in one /16 count as one prefix', [[0, X, '11.1.0.1'], [1000, X, '11.1.0.2'], [2000, X, '11.1.200.3']]],
  ['neighbouringSlash16AreDistinct', 'Reporters in 11.1.x.x, 11.2.x.x and 11.3.x.x are three prefixes', [[0, X, '11.1.0.1'], [1000, X, '11.2.0.1'], [2000, X, '11.3.0.1']]],
  ['reportersDisagree', 'Three prefixes report three different addresses', [[0, X, rep(1)], [1000, '203.0.113.8', rep(2)], [2000, '203.0.113.9', rep(3)]]],
  ['areporterThatChangesItsMindCountsOnce', 'One reporter reports another address later: its first report is replaced, so the quorum is reached only by its second report', [[0, X, rep(1)], [1000, '203.0.113.8', rep(1)], [2000, X, rep(2)], [3000, X, rep(3)], [4000, X, rep(1)]]],
  ['anObservationExpiresAfterThirtyMinutes', 'The first report is 31 minutes old when the third arrives', [[0, X, rep(1)], [10 * MIN, X, rep(2)], [31 * MIN, X, rep(3)]]],
  ['anObservationOneMillisecondBeforeExpiry', 'The third report arrives 1 ms before the first expires', [[0, X, rep(1)], [1000, X, rep(2)], [30 * MIN - 1, X, rep(3)]]],
  ['anObservationAtExpiry', 'The third report arrives exactly 30 minutes after the first: the first is gone', [[0, X, rep(1)], [1000, X, rep(2)], [30 * MIN, X, rep(3)]]],
  ['tableOfSixtyFourDropsTheOldest', '64 other prefixes report other addresses after the first report: the table (64 entries) drops the oldest entries, so two later reports are not a quorum',
    [[0, X, rep(1)], ...Array.from({ length: 64 }, (_, i) => [1000 + i, `198.51.100.${i + 1}`, rep(2 + i)]), [5000, X, rep(70)], [5001, X, rep(71)]]],
  ['ipv6Slash48Prefixes', 'IPv6 reporters count per /48', [[0, '2606:4700:4700::1111', '2a00:1450:1::1'], [1000, '2606:4700:4700::1111', '2a00:1450:2::1'], [2000, '2606:4700:4700::1111', '2a00:1450:3::1']]],
  ['ipv6OneSlash48IsOnePrefix', 'Three IPv6 reporters in one /48', [[0, '2606:4700:4700::1111', '2a00:1450:1:1::1'], [1000, '2606:4700:4700::1111', '2a00:1450:1:2::1'], [2000, '2606:4700:4700::1111', '2a00:1450:1:3::1']]],
  ['privateAddressFromAPrivateReporter', 'A non-global address reported by a non-global reporter needs no quorum (private network)', [[0, '192.168.1.5', '192.168.1.1']]],
  ['privateAddressFromAGlobalReporter', 'A non-global address reported by a global reporter needs the quorum', [[0, '192.168.1.5', rep(1)]]],
  ['globalAddressFromAPrivateReporter', 'A global address reported by a non-global reporter needs the quorum', [[0, X, '192.168.1.1']]],
  ['laterReportsDoNotChangeTheAddress', 'After the address is confirmed, three prefixes that report another address change nothing', [[0, X, rep(1)], [1000, X, rep(2)], [2000, X, rep(3)], [3000, '203.0.113.99', rep(4)], [4000, '203.0.113.99', rep(5)], [5000, '203.0.113.99', rep(6)]]],
].map(([name, description, steps]) => {
  const clock = { t: 0 };
  const dht = new Pal3Dht({ send: () => {}, now: () => clock.t });
  const results = steps.map(([atMs, reportedIp, reporterIp]) => {
    clock.t = atMs;
    dht._observeSelf(reportedIp, reporterIp);
    return { atMs, reportedIp, reporterIp, readOnly: dht.readOnly, externalIp: dht.externalIp };
  });
  return { name, description, steps: results };
});

const doc = {
  specVersion: '0.7.0',
  section: '4.1',
  description: 'N1 global unicast classification, N3 observation table, buddy.intro start times (clock-skew-free punch start), N6 ML-DSA-87-signed relay reservation (pinned relay, bound client and session, quota and rate).',
  generatedBy: 'bin/generate-v0.6-nat-traversal-vectors.mjs',
  limits: { observerTtlMs: 600000, maxObservers: 64, punchMarginMs: 50, rttClampMs: 2000, clockSkewMs: 300000, reservationDefaults: { durationMs: 900000, maxBytes: 268435456, maxBandwidthBps: 2097152 } },
  addresses,
  punchPacing,
  portPrediction,
  dhtLimits: { quorumPrefixes: 3, ttlMs: 30 * MIN, maxEntries: 64, prefixBitsIpv4: 16, prefixBitsIpv6: 48, maxPorts: 64, minPunchIntervalMs: 20 },
  dhtExternalAddress: dhtScenarios,
  observations,
  punchPlans: punch,
  punchWithoutRtt,
  relay: {
    identities: { relayPin: hex(pin(relay)), clientPin: hex(pin(client)), thiefPin: hex(pin(thief)), relaySeedHex: relay.seedHex, clientSeedHex: client.seedHex, thiefSeedHex: thief.seedHex, relayPk: hex(relay.dsaPublicKey), clientPk: hex(client.dsaPublicKey), thiefPk: hex(thief.dsaPublicKey) },
    domain: RELAY_CONTEXT, dsaContext: RELAY_CONTEXT,
    reservations: reservationCases,
    quota: { maxBytes: 1000, maxBandwidthBps: 600, steps: quota },
  },
};
writeFileSync(out, `${JSON.stringify(doc, null, 2)}\n`);
console.log(`wrote ${out}: ${addresses.length} addresses, ${observations.length} observation scenarios, ${punch.length} punch plans, ${reservationCases.length} reservation cases, ${punchPacing.length} pacing, ${portPrediction.length} port prediction, ${dhtScenarios.length} DHT scenarios`);

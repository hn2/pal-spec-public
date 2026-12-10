// Generates test-vectors/v3/pal3-v0.8-c1-icelite-vectors.json (spec 17.2 and 17.3, browser to server over C1 without signaling)
// with c1IceLite.js of @hn2/protocol/pal3. Run: node bin/generate-v0.8-c1-icelite-vectors.mjs --pal-core <path to the hn2/pal-core checkout> [--out <file>]
import { writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { palCoreArg } from './cnsa2-reference.mjs';

const { palCore, out: outArg } = palCoreArg('node bin/generate-v0.8-c1-icelite-vectors.mjs --pal-core <path> [--out <file>]');
const out = outArg || resolve(dirname(fileURLToPath(import.meta.url)), '../test-vectors/v3/pal3-v0.8-c1-icelite-vectors.json');
const lib = (f) => import(pathToFileURL(resolve(palCore, 'packages/protocol/lib/pal3', f)).href);
const P = await lib('index.js');

const ID = 'ab'.repeat(48);
const ice = { ufrag: 'Ab1+', pwd: 'x'.repeat(22) };
const certs = [
  { name: 'oneByte', certHex: '00' },
  { name: 'pattern32', certHex: Buffer.from(Array.from({ length: 32 }, (_, i) => (i * 7 + 1) & 0xff)).toString('hex') },
  { name: 'pattern700', certHex: Buffer.from(Array.from({ length: 700 }, (_, i) => (i * 13 + 5) & 0xff)).toString('hex') },
].map((c) => ({ ...c, fingerprint: P.formatC1Fingerprint(Buffer.from(c.certHex, 'hex')) }));
const fp = certs[1].fingerprint;
const c1 = (extra = {}) => ({ carrier: 'c1', host: '203.0.113.7', port: 4433, ice, fingerprint: fp, ...extra });
const desc = (endpoints) => ({ id: ID, endpoints });
const code = (fn) => { try { fn(); return null; } catch (e) { return e.code ?? 'THROWN'; } };

const fingerprintRejected = [
  ['otherAlgorithm', `sha-256 ${fp.slice(8, 8 + 95)}`], ['lowercase', fp.toLowerCase()], ['noColons', fp.replace(/:/g, '')], ['oneByteShort', fp.slice(0, -3)],
  ['oneByteLong', `${fp}:00`], ['upperCaseAlgorithm', `SHA-384 ${fp.slice(8)}`], ['doubleSpace', fp.replace('sha-384 ', 'sha-384  ')], ['empty', ''],
].map(([name, text]) => ({ name, text, error: code(() => P.parseC1Fingerprint(text)) }));

const descriptorOk = [
  ['c2Only', desc([{ carrier: 'c2', host: 'example.org', port: 443 }])],
  ['c1WithIce', desc([c1()])],
  ['mixedAndIpv6', desc([{ carrier: 'c2', host: '2001:db8::1', port: 443 }, c1({ host: '2001:db8::1' })])],
  ['c1WithoutIce', desc([{ carrier: 'c1', host: '203.0.113.7', port: 1 }])],
  ['icelimits', desc([c1({ ice: { ufrag: 'a'.repeat(32), pwd: 'Z'.repeat(256) }, port: 65535 }), c1({ ice: { ufrag: 'a'.repeat(4), pwd: '/'.repeat(22) }, port: 1 })])],
  ['eightEndpoints', desc(Array.from({ length: 8 }, (_, i) => c1({ port: 1000 + i })))],
].map(([name, d]) => ({ name, descriptor: d, normalized: P.validateServerDescriptor(d) }));

const descriptorRejected = [
  ['idUpperCase', { ...desc([c1()]), id: ID.toUpperCase() }], ['idShort', { ...desc([c1()]), id: ID.slice(2) }], ['noEndpoints', desc([])],
  ['nineEndpoints', desc(Array.from({ length: 9 }, () => c1()))], ['carrierC3', desc([c1({ carrier: 'c3' })])], ['carrierTcp', desc([c1({ carrier: 'tcp' })])],
  ['hostWithSpace', desc([c1({ host: 'a b' })])], ...['evil:com', '999.1.1.1', '0177.0.0.1', '127.1', '2130706433', '0x7f.0.0.1', '1.2.3', 'a..b', '-a.com', 'a_b.com', 'host.', '1::2::3', 'fe80::1%eth0'].map((h) => [`host_${h}`, desc([c1({ host: h })])]), ['hostTooLong', desc([c1({ host: 'x'.repeat(254) })])], ['portZero', desc([c1({ port: 0 })])],
  ['port65536', desc([c1({ port: 65536 })])], ['portString', desc([c1({ port: '443' })])],
  ['ufragThree', desc([c1({ ice: { ufrag: 'abc', pwd: ice.pwd } })])], ['ufrag33', desc([c1({ ice: { ufrag: 'a'.repeat(33), pwd: ice.pwd } })])],
  ['ufragColon', desc([c1({ ice: { ufrag: 'ab:c', pwd: ice.pwd } })])], ['pwd21', desc([c1({ ice: { ufrag: ice.ufrag, pwd: 'x'.repeat(21) } })])],
  ['pwd257', desc([c1({ ice: { ufrag: ice.ufrag, pwd: 'x'.repeat(257) } })])], ['pwdDash', desc([c1({ ice: { ufrag: ice.ufrag, pwd: `${'x'.repeat(21)}-` } })])],
  ['iceWithoutFingerprint', desc([c1({ fingerprint: undefined })])], ['fingerprintWithoutIce', desc([c1({ ice: undefined })])],
  ['iceOnC2', desc([{ carrier: 'c2', host: 'h', port: 1, ice, fingerprint: fp }])], ['fingerprintLowerCase', desc([c1({ fingerprint: fp.toLowerCase() })])],
].map(([name, d]) => ({ name, descriptor: JSON.parse(JSON.stringify(d)), error: code(() => P.validateServerDescriptor(d)) }));

const answerSdp = [
  ['ipv4', c1()], ['ipv6', c1({ host: '2001:db8::1' })], ['dnsName', c1({ host: 'server.example.org', port: 443 })],
].map(([name, endpoint]) => ({ name, endpoint, sdp: P.buildC1AnswerSdp(endpoint) }));
const answerSdpRejected = [
  ['noIce', { carrier: 'c1', host: '203.0.113.7', port: 1 }], ['c2Endpoint', { carrier: 'c2', host: '203.0.113.7', port: 1 }],
  ['lineInjectionInHost', c1({ host: '1.2.3.4\r\na=candidate:evil' })],
].map(([name, endpoint]) => ({ name, endpoint, error: code(() => P.buildC1AnswerSdp(endpoint)) }));

const nonPublic = [
  '127.0.0.1', '127.8.8.8', '10.0.0.1', '172.16.0.1', '172.31.255.255', '192.168.1.1', '169.254.1.1', '100.64.0.1', '100.127.255.255', '0.0.0.0',
  '192.0.0.1', '198.18.0.1', '224.0.0.1', '255.255.255.255', '::1', '::', 'fe80::1', 'fc00::1', 'fd12::1', 'ff02::1', '::ffff:10.0.0.1',
  '::ffff:127.0.0.1', '::ffff:7f00:1', '[::1]', 'localhost', 'printer.local', '0:0:0:0:0:0:0:1', 'FE80::1',
  '0177.0.0.1', '127.1', '2130706433', '0x7f.0.0.1', '017700000001', '1.2.3', '999.1.1.1', 'localhost.', 'LOCALHOST.', 'foo.internal', 'home.arpa', 'x.home.arpa', 'local', 'x.local.', '',
  '64:ff9b::7f00:1', '64:ff9b::a00:1', '2002:7f00:1::', '2002:a00:1::', '::ffff:0:7f00:1', '::ffff:0:a00:1', '2001::1', '2001:0:4136:e378::1', '2001:db8::1', '100::1', '64:ff9b:1::1',
  '1::2::3', 'gggg::1', '::1.2.3', '[fe80::1]',
];
const publicAddr = ['203.0.113.7', '8.8.8.8', '172.15.0.1', '172.32.0.1', '100.63.255.255', '100.128.0.1', '2606:4700::1', '2a00:1450:4001::1', '::ffff:8.8.8.8', '64:ff9b::808:808', '2002:808:808::', '::ffff:0:808:808', 'example.org', 'server.example.org', '2001:4860:4860::8888'];
const addressRule = [...nonPublic, ...publicAddr].map((address) => ({ address, nonPublic: P.isNonPublicAddress(address) }));
const dial = [
  ['127.0.0.1', false, false], ['192.168.0.9', false, false], ['fe80::1', false, false], ['127.0.0.1', false, true], ['127.0.0.1', true, false],
  ['203.0.113.7', false, false], ['10.1.2.3', true, false],
].map(([address, trusted, allowLocalServers]) => ({ address, trusted, allowLocalServers, error: code(() => P.assertDialableAddress(address, { trusted, allowLocalServers })) }));

const doc = {
  specVersion: '0.9.0',
  section: '17.3',
  note: 'Browser to server over C1 without signaling. fingerprint[] maps certificate bytes (certHex) to the descriptor text: "sha-384 " and the 48 SHA-384 bytes as uppercase hex pairs separated by colons. descriptor[] gives a server descriptor (17.2) and its normalized form, descriptorRejected[] a descriptor and the error code. answerSdp[] gives the answer a browser builds from one c1 endpoint (lines end in CRLF), answerSdpRejected[] an endpoint it refuses. dataChannels lists the pre-negotiated channels (ids 0 to 3, and 4 with dgram.v1). addressRule[] says which hosts are loopback, link-local, private or otherwise non-public, dial[] whether a client may dial an address from a descriptor (trusted: the endpoints came from a trusted source). limits holds the numbers of 17.3 items 3 and 4.',
  limits: { sctpPort: 5000, maxMessageSize: 262144, maxRecordWire: P.MAX_RECORD_WIRE, stunEntryTtlMs: 30000, pendingPerPrefix: 64, pendingTotal: 1024, maxEndpoints: 8 },
  fingerprint: certs,
  fingerprintRejected,
  descriptor: descriptorOk,
  descriptorRejected,
  answerSdp,
  answerSdpRejected,
  dataChannels: { base: P.c1DataChannels().map((c) => ({ ...c })), withDgram: P.c1DataChannels({ dgram: true }).map((c) => ({ ...c })) },
  addressRule,
  dial,
  // 3.1 (Draft 0.9.0): C1 is an untrusted byte carrier. These carrier values are NOT inputs to any PAL/3 key, transcript, pin, cookie, identifier, MAC or signature.
  untrustedCarrier: {
    notInputsToPal3: ['dtls-certificate', 'dtls-fingerprint', 'dtls-exporter-secret', 'tls-unique-or-channel-binding', 'ice-ufrag', 'ice-pwd', 'ice-candidate-address', 'sctp-association', 'sdp'],
    notAuthentication: ['dtls-handshake-completed', 'sdp-fingerprint-matched', 'stun-integrity-checked', 'data-channel-open'],
    // Two server endpoints that differ only in the DTLS fingerprint and the ICE credentials describe one server: the pin (descriptor id) is the identity.
    sameServerOtherCarrierValues: (() => {
      const other = { carrier: 'c1', host: '203.0.113.7', port: 4433, ice: { ufrag: 'Zz9/', pwd: 'y'.repeat(30) }, fingerprint: certs[2].fingerprint };
      const a = P.validateServerDescriptor(desc([c1()]));
      const b = P.validateServerDescriptor(desc([other]));
      return { descriptorA: desc([c1()]), descriptorB: desc([other]), sameId: a.id === b.id };
    })(),
  },
};
writeFileSync(out, `${JSON.stringify(doc, null, 2)}\n`);

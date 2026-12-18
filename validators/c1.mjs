// Validator of the C1 / ICE-lite vectors (spec 17.2 and 17.3, Draft 0.8.1). Independent of pal-core: SHA-384 through cnsa2.mjs, address
// parsing through node:net, everything else rebuilt here from the spec text.
import { readFileSync } from 'node:fs';
import { isIPv4, isIPv6 } from 'node:net';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as c2 from '../cnsa2.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const vectorFile = (name) => JSON.parse(readFileSync(join(root, 'test-vectors', 'v3', name), 'utf8'));
const failer = (label) => (m) => { throw new Error(`${label}: ${m}`); };
const BAD = 'E_PAL3_DESCRIPTOR_INVALID';

const fingerprintOf = (cert) => `sha-384 ${[...c2.sha384(cert)].map((b) => b.toString(16).padStart(2, '0').toUpperCase()).join(':')}`;
const fingerprintOk = (t) => typeof t === 'string' && /^sha-384 [0-9A-F]{2}(:[0-9A-F]{2}){47}$/.test(t);
const iceChars = (s, min, max) => typeof s === 'string' && s.length >= min && s.length <= max && [...s].every((ch) => /[A-Za-z0-9+/]/.test(ch));

// A strict IP literal, or a DNS name made of RFC 1035 labels whose last label is not numeric and does not start with 0x.
function hostOk(h) {
  if (typeof h !== 'string' || h.length < 1 || h.length > 253) return false;
  if (h.includes(':')) return /^[0-9A-Fa-f:.]+$/.test(h) && isIPv6(h);
  if (/^[0-9.]+$/.test(h)) return isIPv4(h);
  const labels = h.split('.');
  const last = labels.at(-1);
  return labels.every((l) => /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(l)) && !/^[0-9]+$/.test(last) && !/^0x/i.test(last);
}

// Throws BAD or returns the endpoint reduced to its defined fields.
function endpoint(e) {
  if (typeof e !== 'object' || e === null || !['c1', 'c2'].includes(e.carrier)) throw BAD;
  if (!hostOk(e.host)) throw BAD;
  if (!Number.isInteger(e.port) || e.port < 1 || e.port > 65535) throw BAD;
  const o = { carrier: e.carrier, host: e.host, port: e.port };
  if ((e.ice === undefined) !== (e.fingerprint === undefined)) throw BAD;
  if (e.ice !== undefined) {
    if (e.carrier !== 'c1' || typeof e.ice !== 'object' || e.ice === null) throw BAD;
    if (!iceChars(e.ice.ufrag, 4, 32) || !iceChars(e.ice.pwd, 22, 256) || !fingerprintOk(e.fingerprint)) throw BAD;
    o.ice = { ufrag: e.ice.ufrag, pwd: e.ice.pwd };
    o.fingerprint = e.fingerprint;
  }
  return o;
}
export function descriptor(d) {
  if (typeof d !== 'object' || d === null || typeof d.id !== 'string' || !/^[0-9a-f]{96}$/.test(d.id)) throw BAD;
  if (!Array.isArray(d.endpoints) || d.endpoints.length < 1 || d.endpoints.length > 8) throw BAD;
  return { id: d.id, endpoints: d.endpoints.map(endpoint) };
}
const verdict = (fn) => { try { fn(); return null; } catch (e) { if (e === BAD) return BAD; throw e; } };

function answer(e) {
  const o = endpoint(e);
  if (o.carrier !== 'c1' || !o.ice) throw BAD;
  const c = isIPv6(o.host) ? `c=IN IP6 ${o.host}` : isIPv4(o.host) ? `c=IN IP4 ${o.host}` : 'c=IN IP4 0.0.0.0';
  return [
    'v=0', 'o=- 0 0 IN IP4 127.0.0.1', 's=-', 't=0 0', 'a=group:BUNDLE 0', 'a=ice-lite', `m=application ${o.port} UDP/DTLS/SCTP webrtc-datachannel`, c, 'a=mid:0',
    `a=ice-ufrag:${o.ice.ufrag}`, `a=ice-pwd:${o.ice.pwd}`, `a=fingerprint:${o.fingerprint}`, 'a=setup:passive', 'a=sctp-port:5000', 'a=max-message-size:262144',
    `a=candidate:1 1 udp 2130706431 ${o.host} ${o.port} typ host`, 'a=end-of-candidates', '',
  ].join('\r\n');
}

// Address rule of 17.3 item 0: an address as 128-bit number, tested against the non-public prefixes.
function toBig(addr) {
  let s = addr.replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  if (isIPv4(s)) return { v: 4, n: s.split('.').reduce((a, x) => (a << 8n) | BigInt(x), 0n) };
  if (!isIPv6(s)) return null;
  const tail = /(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (tail) s = s.slice(0, tail.index) + [(tail[1].split('.')[0] << 8) | tail[1].split('.')[1], (tail[1].split('.')[2] << 8) | tail[1].split('.')[3]].map((x) => (Number(x)).toString(16)).join(':');
  const [h, t = null] = s.split('::');
  const hs = h ? h.split(':') : [];
  const ts = t === null ? [] : t ? t.split(':') : [];
  const groups = t === null ? hs : [...hs, ...Array(8 - hs.length - ts.length).fill('0'), ...ts];
  return { v: 6, n: groups.reduce((a, g) => (a << 16n) | BigInt(parseInt(g, 16)), 0n) };
}
const inPrefix = (a, bits, base, total) => (a.n >> BigInt(total - bits)) === (base >> BigInt(total - bits));
const v4 = (a, b, c, d) => (BigInt(a) << 24n) | (BigInt(b) << 16n) | (BigInt(c) << 8n) | BigInt(d);
const V4_NON_PUBLIC = [[8, v4(0, 0, 0, 0)], [8, v4(10, 0, 0, 0)], [10, v4(100, 64, 0, 0)], [8, v4(127, 0, 0, 0)], [16, v4(169, 254, 0, 0)], [12, v4(172, 16, 0, 0)],
  [24, v4(192, 0, 0, 0)], [16, v4(192, 168, 0, 0)], [15, v4(198, 18, 0, 0)], [4, v4(224, 0, 0, 0)], [4, v4(240, 0, 0, 0)]];
const V6_NON_PUBLIC = [[32, '2001::'], [32, '2001:db8::'], [64, '100::'], [48, '64:ff9b:1::'], [10, 'fe80::'], [7, 'fc00::'], [8, 'ff00::']].map(([bits, p]) => [bits, toBig(p).n]);
const top6 = (a, bits, base) => (a.n >> BigInt(128 - bits)) === (base >> BigInt(128 - bits));
function nonPublic(host) {
  let h = host.trim().toLowerCase().replace(/^[|]$/g, '').split('%')[0];
  if (h.endsWith('.')) h = h.slice(0, -1);
  if (h === '' || /(^|.)(localhost|local|internal)$/.test(h) || /(^|.)home.arpa$/.test(h)) return true;
  if (h.includes(':')) {
    const a = toBig(h);
    if (!a) return true;
    const v4of = (n) => nonPublic([24n, 16n, 8n, 0n].map((s) => (n >> s) & 255n).join('.'));
    if (a.n >> 32n === 0n) return true; // ::/96
    if (top6(a, 96, 0xffffn << 32n) || top6(a, 96, 0xffffn << 48n) || top6(a, 96, 0x0064ff9bn << 96n)) return v4of(a.n & 0xffffffffn);
    if (top6(a, 16, 0x2002n << 112n)) return v4of((a.n >> 80n) & 0xffffffffn);
    return V6_NON_PUBLIC.some(([bits, base]) => top6(a, bits, base));
  }
  if (/^[0-9a-fx.]+$/.test(h)) {
    if (!isIPv4(h)) return true;
    const a = toBig(h);
    return V4_NON_PUBLIC.some(([bits, base]) => inPrefix(a, bits, base, 32));
  }
  return false;
}

export function runC1Validation(v = vectorFile('pal3-v0.8-c1-icelite-vectors.json')) {
  const fail = failer('c1 vectors');
  const L = v.limits;
  if (L.sctpPort !== 5000 || L.maxMessageSize !== 262144 || L.maxRecordWire !== 65572 || L.stunEntryTtlMs !== 30000 || L.pendingPerPrefix !== 64 || L.pendingTotal !== 1024 || L.maxEndpoints !== 8) fail('limits');
  if (L.maxMessageSize < L.maxRecordWire) fail('a record would not fit one message');
  for (const c of v.fingerprint) {
    if (fingerprintOf(Buffer.from(c.certHex, 'hex')) !== c.fingerprint) fail(`fingerprint ${c.name}`);
  }
  for (const r of v.fingerprintRejected) if (fingerprintOk(r.text) || r.error !== BAD) fail(`fingerprintRejected ${r.name}`);
  for (const d of v.descriptor) {
    if (JSON.stringify(descriptor(d.descriptor)) !== JSON.stringify(d.normalized)) fail(`descriptor ${d.name}`);
  }
  for (const d of v.descriptorRejected) if (verdict(() => descriptor(d.descriptor)) !== BAD || d.error !== BAD) fail(`descriptorRejected ${d.name}`);
  for (const a of v.answerSdp) {
    if (answer(a.endpoint) !== a.sdp) fail(`answerSdp ${a.name}`);
    if (/tcp/i.test(a.sdp) || a.sdp.split('\r\n').filter((l) => l.startsWith('a=candidate:')).length !== 1) fail(`answerSdp ${a.name}: candidates`);
  }
  for (const a of v.answerSdpRejected) if (verdict(() => answer(a.endpoint)) !== BAD || a.error !== BAD) fail(`answerSdpRejected ${a.name}`);
  const ids = (list) => list.map((c) => `${c.id}:${c.label}:${c.negotiated}:${c.ordered}:${c.maxRetransmits}`);
  const base = ['0:pal3/ctl:true:true:undefined', '1:pal3/media:true:true:undefined', '2:pal3/bulk/0:true:true:undefined', '3:pal3/bulk/1:true:true:undefined'];
  if (JSON.stringify(ids(v.dataChannels.base)) !== JSON.stringify(base)) fail('dataChannels.base');
  if (JSON.stringify(ids(v.dataChannels.withDgram)) !== JSON.stringify([...base, '4:pal3/dgram:true:false:0'])) fail('dataChannels.withDgram');
  for (const r of v.addressRule) if (nonPublic(r.address) !== r.nonPublic) fail(`addressRule ${r.address}`);
  for (const d of v.dial) {
    const want = !d.trusted && !d.allowLocalServers && nonPublic(d.address) ? 'E_PAL3_ADDRESS_NOT_ALLOWED' : null;
    if (want !== d.error) fail(`dial ${d.address}`);
  }
  const need = (cond, what) => { if (!cond) fail(`missing case: ${what}`); };
  need(v.addressRule.some((r) => r.address === '100.64.0.1' && r.nonPublic) && v.addressRule.some((r) => r.address === '::ffff:7f00:1' && r.nonPublic) && v.addressRule.some((r) => r.address === '203.0.113.7' && !r.nonPublic), 'address rule edges');
  need(v.descriptorRejected.some((r) => r.name === 'iceWithoutFingerprint') && v.descriptorRejected.some((r) => r.name === 'iceOnC2'), 'ice pairing');
  need(v.dial.some((d) => d.trusted) && v.dial.some((d) => d.allowLocalServers), 'dial exceptions');
  const u = v.untrustedCarrier;
  need(u && Array.isArray(u.notInputsToPal3) && Array.isArray(u.notAuthentication), 'untrusted carrier lists (3.1)');
  for (const x of ['dtls-certificate', 'dtls-fingerprint', 'dtls-exporter-secret', 'tls-unique-or-channel-binding', 'ice-ufrag', 'ice-pwd']) need(u.notInputsToPal3.includes(x), `${x} is not an input`);
  for (const x of ['dtls-handshake-completed', 'sdp-fingerprint-matched']) need(u.notAuthentication.includes(x), `${x} is not authentication`);
  const sc = u.sameServerOtherCarrierValues;
  need(sc && sc.sameId === true && descriptor(sc.descriptorA).id === descriptor(sc.descriptorB).id, 'same pin with other DTLS fingerprint and ICE values');
  need(descriptor(sc.descriptorA).endpoints[0].fingerprint !== descriptor(sc.descriptorB).endpoints[0].fingerprint, 'the carrier values differ');
  return { ok: true, fingerprint: v.fingerprint.length, descriptor: v.descriptor.length, rejected: v.descriptorRejected.length + v.fingerprintRejected.length + v.answerSdpRejected.length, addresses: v.addressRule.length };
}

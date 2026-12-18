import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const spec = readFileSync(new URL('../spec/v3/PAL-3.0.md', import.meta.url), 'utf8');

test('section 14.6 has no recipient-only mailbox location and no cleartext-sender blob (PAL3-01)', () => {
  const section = spec.slice(spec.indexOf('### 14.6 Message Delivery'), spec.indexOf('### 14.7'));
  for (const text of ['palexplorer-mailbox-v2', 'Mailbox blob v3', 'dayIndex', '"from"']) assert.ok(!section.includes(text), text);
  assert.ok(section.includes('palexplorer-chat-mailbox-v1'));
  assert.ok(section.includes('pair mailbox location of §4 R3'));
});

test('the specification and the vectors name no implementation package (PAL3-08)', () => {
  const files = [
    readFileSync(new URL('../spec/v3/PAL-3.0.md', import.meta.url), 'utf8'),
    readFileSync(new URL('../test-vectors/v3/pal3-v0.7-transport-policy-vectors.json', import.meta.url), 'utf8'),
  ];
  for (const text of files) assert.ok(!/@palexplorer\/sdk|@hn2\/pal-sdk|@hn2\/protocol\/pal3/.test(text));
});

test('specification states the transport rules and error identifiers', () => {
  for (const text of ['## 14. Direct by Default', 'MUST try to reach a peer directly', 'chat.deliver', 'E_PAL3_UNREACHABLE', 'E_CHAT_NOT_A_PAL', 'E_MESSAGE_TOO_LARGE']) {
    assert.ok(spec.includes(text), text);
  }
});

test('no address field is exchanged, published or returned (#1277 guard)', () => {
  const body = spec.split('\n').filter((line) => !line.startsWith('**Changes in Draft')).join('\n');
  assert.ok(spec.includes('{ peers: [{ peerId }] }'));
  for (const text of ['{ peers: [{ peerPk, host, port }] }', 'direct.endpoint', 'direct.consent', 'E_PAL3_NO_RELAY', 'publishes its reachable endpoint', 'MUST reach a peer that is not another device of the same identity through a relay']) {
    assert.ok(!body.includes(text), text);
  }
  const s14 = body.slice(body.indexOf('## 14. '), body.indexOf('### 14.5'));
  assert.ok(s14.includes('### 14.2 Introduction'));
  assert.ok(s14.includes('MUST NOT return an address to an application'));
  assert.ok(!/\{[^}]*\b(host|port|address|ip)\b[^}]*\}/.test(s14), 'no address field in a section 14 wire form');
});

test('both specification copies are identical', () => {
  assert.equal(readFileSync(new URL('../spec/PAL3-PROTOCOL.md', import.meta.url), 'utf8'), spec);
});

test('section 14.5 states the identifier rule normatively (#35, #48)', () => {
  const spec = readFileSync(new URL('../spec/v3/PAL-3.0.md', import.meta.url), 'utf8');
  const section = spec.slice(spec.indexOf('### 14.5 Identifiers'), spec.indexOf('### 14.6'));
  for (const text of ['A peer has this one identifier', 'SHA-384 of the file content', 'the Merkle root of the manifest', 'pal3-id-group-v1', 'pal3-id-network-v2', '96 lowercase hexadecimal characters', 'A 64-character value is not an identifier', 'as a map key', 'rejected, never matched by prefix', 'No hash other than SHA-384 may be used for an identifier', 'BEP 10, BEP 44 targets and `btih`']) {
    assert.ok(section.includes(text), text);
  }
});

test('section 14.11 states the SDK-only and native UDP product boundary rules (#48)', () => {
  const spec = readFileSync(new URL('../spec/v3/PAL-3.0.md', import.meta.url), 'utf8');
  const section = spec.slice(spec.indexOf('### 14.11 Product SDK and Transport Boundaries'), spec.indexOf('## 15.'));
  for (const text of [
    '**SDK-only boundary.**',
    'one versioned SDK surface',
    '**Identity-only product API.**',
    '**Native UDP-only boundary.**',
    'enableIceTcp: false',
  ]) {
    assert.ok(section.includes(text), text);
  }
});

test('no wire form carries a hints or observed address field (#1277 draft 0.6.16 guard)', () => {
  const body = spec.split('\n').filter((line) => !line.startsWith('**Changes in Draft')).join('\n');
  assert.ok(!/\bhints\b/.test(body), 'spec text mentions hints');
  for (const f of ['pal3-v0.7-core-operations.json', 'pal3-v0.7-swarm-vectors.json']) {
    const text = readFileSync(new URL(`../test-vectors/v3/${f}`, import.meta.url), 'utf8');
    assert.ok(!/hints|"observed"/.test(text), f);
  }
});

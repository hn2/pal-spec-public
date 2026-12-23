// Generates test-vectors/v3/pal3-v0.7-core-vectors.json (A.5 item 4 objects), pal3-v0.7-core-operations.json (7.1) and
// pal3-v0.7-swarm-vectors.json (8.2, 8.5, 8.6, A.5 items 2, 5, 6) for Draft 0.7.0 (one ML-DSA-87 signature, one key field per object).
// Run: node bin/generate-v0.7-core-swarm-vectors.mjs --pal-core <pal-core checkout> [--out <directory>]
// Keys come from fixed seeds and signatures are deterministic (bin/cnsa2-reference.mjs), so two runs are byte-identical.
import { writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { init, flipLast, flipAt } from './objects-support.mjs';

const g = await init('node bin/generate-v0.7-core-swarm-vectors.mjs --pal-core <path> [--out <directory>]', import.meta.url, null);
const { c, hex, person, signedEntry, signBody, envelope, tlv } = g;
const outDir = g.out || resolve(dirname(fileURLToPath(import.meta.url)), '../test-vectors/v3');
const write = (file, doc) => {
  mkdirSync(outDir, { recursive: true });
  writeFileSync(join(outDir, file), `${JSON.stringify(doc, null, 2)}\n`);
  console.log(`wrote ${join(outDir, file)}`);
};
const enc = tlv.encodeValue;

const owner = person('owner');
const holder = person('holder');
const attacker = person('attacker');
const stranger = person('stranger');
const SHARE_ID = c.hash('pal3-vector-share-id');
const NOW = 1762560000000;
const SWARM_NOW = 1793880000000;

// ---- core-vectors: one example of each signed object of A.5 item 4 that the core operations carry
const grantBody = enc({
  bandwidthBps: 0, devicesMax: 0, expiresAtMs: 0n, grantId: g.fill('grant-id', 16), issuedAtMs: BigInt(NOW), issuerPk: owner.pk, maxBytes: 0n, maxReads: 0,
  notBeforeMs: 0n, operations: ['read'], requirePq: true, resource: 'share:docs', subjectId: holder.digest, subjectType: 'identity', timeWindowUtc: [], v: 1, watermark: false,
});
const coreObjects = [
  signedEntry({
    name: 'swarmPass', description: 'Swarm pass of 8.5 item 2: the owner binds a reader identity key to a share for 10 minutes', domain: 'pal3-swarm-pass-v1',
    body: enc({ v: 1, shareId: SHARE_ID, holderPk: holder.pk, issuedAtMs: BigInt(SWARM_NOW), expiresAtMs: BigInt(SWARM_NOW + 600000) }), signer: owner,
  }),
  signedEntry({
    name: 'deliveryReceipt', description: 'receipt.delivery of 7.1: the recipient signs the delivery of one message with its own identity key', domain: 'pal3-receipt-v1',
    body: enc({ v: 1, receiptId: g.fill('receipt-id', 16), messageId: g.fill('message-id', 16), deliveredAtMs: BigInt(NOW), recipientPk: holder.pk }), signer: holder,
  }),
  signedEntry({ name: 'grant', description: 'Signed capability grant of 9 and A.5 item 3, read of one share for an identity digest', domain: 'pal3-grant-v1', body: grantBody, signer: owner }),
];
write('pal3-v0.7-core-vectors.json', {
  specVersion: '0.7.0',
  section: 'A.5 signed objects',
  rule: 'message = ASCII(domain) || SHA-384(body); ML-DSA-87 (4627-byte signature) with context = domain; the one signature MUST verify with the one public key the body names (holderPk, recipientPk, issuerPk), 2592 bytes. Bodies are PAL-CBOR maps (A.3). A map with a Draft 0.6.x key or signature field is not a signed object of this draft.',
  objects: coreObjects,
});

// ---- core-operations (7.1)
const operationsDoc = {
  "encoding": "request body and response result are PAL-CBOR maps (A.3); byte strings are raw bytes; u64 values are integers up to 2^64-1",
  "operations": [
    {
      "name": "grant.request",
      "capability": null,
      "caller": "any authenticated peer",
      "request": {
        "resource": "text 1-256",
        "operations": "array 1-8 of read|list|stream|write|delete|reshare|chat|sync|relay",
        "note": "optional text 0-256"
      },
      "response": {
        "requestId": "bytes16",
        "status": "pending"
      },
      "errors": [
        "E_PAL3_INVALID_INPUT",
        "E_BUSY",
        "E_PAL3_UNSUPPORTED_OP"
      ]
    },
    {
      "name": "grant.issue",
      "capability": null,
      "caller": "the grant issuer",
      "request": {
        "grant": "bytes 1-16384, a signed grant (A.5 item 3)"
      },
      "response": {
        "grantId": "bytes16",
        "accepted": "bool"
      },
      "errors": [
        "E_PAL3_GRANT_ISSUER_MISMATCH",
        "E_PAL3_GRANT_AUTH_FAILED",
        "E_PAL3_GRANT_INVALID",
        "E_PAL3_ACCESS_EXPIRED"
      ]
    },
    {
      "name": "grant.revoke",
      "capability": null,
      "caller": "the grant issuer",
      "request": {
        "grantId": "bytes16"
      },
      "response": {
        "revoked": "bool"
      },
      "errors": [
        "E_PAL3_ACCESS_DENIED",
        "E_PAL3_INVALID_INPUT"
      ]
    },
    {
      "name": "identity.state",
      "capability": null,
      "caller": "the same identity digest",
      "request": {},
      "response": {
        "revocationVersion": "u64",
        "devices": "array of at most 64 { deviceId: bytes16, name: text 0-64, addedAtMs: u64, revoked: bool }"
      },
      "errors": [
        "E_PAL3_ACCESS_DENIED"
      ]
    },
    {
      "name": "device.revocation.push",
      "capability": null,
      "caller": "a pal that is the identity of the session",
      "request": {
        "statement": "text, base64 of a revocation_statement (A.1), at most 65536 characters"
      },
      "response": {
        "ok": "true",
        "applied": "bool",
        "version": "decimal text"
      },
      "errors": [
        "E_PAL3_ACCESS_DENIED",
        "E_PAL3_INVALID_INPUT",
        "E_PAL3_REVOCATION_INVALID",
        "E_PAL3_REVOCATION_ISSUER_MISMATCH",
        "E_BUSY",
        "E_PAL3_UNSUPPORTED_OP"
      ]
    },
    {
      "name": "device.revocation.get",
      "capability": null,
      "caller": "any authenticated peer for an empty body, a pal for identity",
      "request": {
        "identity": "optional, 96 lowercase hexadecimal characters of an identity digest (4.4); empty returns the own statement"
      },
      "response": {
        "ok": "true",
        "statement": "text (base64) or null"
      },
      "errors": [
        "E_PAL3_ACCESS_DENIED",
        "E_PAL3_INVALID_INPUT",
        "E_PAL3_UNSUPPORTED_OP"
      ]
    },
    {
      "name": "device.list.push",
      "capability": "seal.v1",
      "caller": "a pal that is the identity of the session",
      "request": {
        "list": "text, base64 of a device_list (11.4), at most 90112 characters"
      },
      "response": {
        "ok": "true",
        "applied": "bool",
        "revision": "decimal text"
      },
      "errors": [
        "E_PAL3_ACCESS_DENIED",
        "E_PAL3_INVALID_INPUT",
        "E_PAL3_DEVICE_LIST_INVALID",
        "E_PAL3_DEVICE_LIST_ISSUER_MISMATCH",
        "E_PAL3_DEVICE_LIST_STALE",
        "E_PAL3_DEVICE_LIST_ENCKEY_CHANGED",
        "E_PAL3_SEAL_KEY_INVALID",
        "E_BUSY",
        "E_PAL3_UNSUPPORTED_OP"
      ]
    },
    {
      "name": "device.list.get",
      "capability": "seal.v1",
      "caller": "a pal",
      "request": {
        "identity": "optional, 96 lowercase hexadecimal characters of an identity digest (4.4); empty returns the own list"
      },
      "response": {
        "ok": "true",
        "list": "text (base64) or null"
      },
      "errors": [
        "E_PAL3_ACCESS_DENIED",
        "E_PAL3_INVALID_INPUT",
        "E_PAL3_UNSUPPORTED_OP"
      ]
    },
    {
      "name": "rendezvous.forward",
      "capability": null,
      "caller": "a mutual peer",
      "request": {
        "to": "bytes48 identity digest (4.4) of the target",
        "blob": "bytes 1-32768, a sealed signaling blob (section 4)"
      },
      "response": {
        "forwarded": "bool",
        "duplicate": "bool"
      },
      "errors": [
        "E_PAL3_ACCESS_DENIED",
        "E_PAL3_INVALID_INPUT",
        "E_BUSY"
      ]
    },
    {
      "name": "signaling.prekey",
      "capability": null,
      "caller": "an authenticated peer",
      "request": {},
      "response": {
        "prekey": "bytes 1-16384, the newest signed signaling prekey of this device (section 4.5)"
      },
      "errors": [
        "E_PAL3_ACCESS_DENIED",
        "E_PAL3_UNSUPPORTED_OP"
      ]
    },
    {
      "name": "receipt.delivery",
      "capability": null,
      "caller": "the message recipient",
      "request": {
        "receiptId": "bytes16",
        "messageId": "bytes 1-64",
        "deliveredAtMs": "u64",
        "sigMldsa87": "bytes4627"
      },
      "response": {
        "accepted": "bool",
        "duplicate": "bool"
      },
      "signedObject": "pal3-receipt-v1 over the PAL-CBOR map { v: 1, receiptId, messageId, deliveredAtMs, recipientPk } with the key of the session identity",
      "errors": [
        "E_PAL3_AUTH_FAILED",
        "E_PAL3_INVALID_INPUT"
      ]
    },
    {
      "name": "swarm.prove",
      "capability": "swarm.v1",
      "caller": "any authenticated peer",
      "request": {
        "shareId": "text 96 hex",
        "kind": "pass|ticket",
        "proof": "bytes (pass) or text (ticket)"
      },
      "response": {
        "ok": "bool",
        "shareId": "text 96 hex",
        "expiresAtMs": "u64"
      },
      "errors": [
        "E_SWARM_PROOF_INVALID",
        "E_SWARM_NOT_REDISTRIBUTABLE",
        "E_SWARM_NOT_NEGOTIATED",
        "E_BUSY"
      ]
    },
    {
      "name": "swarm.have",
      "capability": "swarm.v1",
      "caller": "a proven peer",
      "request": {
        "shareId": "text 96 hex",
        "contentId": "text 1-256"
      },
      "response": {
        "contentId": "text",
        "blocks": "u32",
        "bitfield": "bytes, bit i (MSB first) set when block i is held"
      },
      "errors": [
        "E_SWARM_PROOF_REQUIRED",
        "E_SWARM_NOT_NEGOTIATED",
        "E_PAL3_CONTENT_NOT_FOUND"
      ]
    },
    {
      "name": "swarm.leaves",
      "capability": "swarm.v1",
      "caller": "a proven peer",
      "request": {
        "shareId": "text 96 hex",
        "contentId": "text 1-256",
        "from": "u32",
        "count": "u32 1-1024"
      },
      "response": {
        "contentId": "text",
        "from": "u32",
        "leaves": "array of bytes48 leaf hashes (8.1)"
      },
      "errors": [
        "E_SWARM_PROOF_REQUIRED",
        "E_SWARM_NOT_NEGOTIATED",
        "E_PAL3_INVALID_RANGE",
        "E_PAL3_CONTENT_NOT_FOUND"
      ]
    },
    {
      "name": "swarm.sources",
      "capability": "swarm.v1",
      "caller": "a proven peer",
      "request": {
        "shareId": "text 96 hex",
        "serve": "optional bool, true opts the caller in"
      },
      "response": {
        "sources": "array of at most 16 { identityDigest: bytes48 }"
      },
      "errors": [
        "E_SWARM_PROOF_REQUIRED",
        "E_SWARM_NOT_NEGOTIATED",
        "E_BUSY"
      ]
    },
    {
      "name": "live.join",
      "capability": "swarm.v1",
      "caller": "a proven peer",
      "request": {
        "relay": "bool",
        "capacity": "u8 0-4",
        "stationId": "text 96 hex"
      },
      "response": {
        "depth": "u8",
        "parent": "null or { identityDigest: bytes48 } (8.5 item 5)"
      },
      "errors": [
        "E_SWARM_PROOF_REQUIRED",
        "E_SWARM_NOT_NEGOTIATED",
        "E_BUSY"
      ]
    },
    {
      "name": "live.leave",
      "capability": "swarm.v1",
      "caller": "a proven peer",
      "request": {
        "stationId": "text 96 hex"
      },
      "response": {
        "ok": "bool"
      },
      "errors": [
        "E_SWARM_PROOF_REQUIRED",
        "E_SWARM_NOT_NEGOTIATED"
      ]
    },
    {
      "name": "live.rejoin",
      "capability": "swarm.v1",
      "caller": "a proven peer",
      "request": {
        "lostParent": "text 96 hex identity digest or empty",
        "stationId": "text 96 hex"
      },
      "response": {
        "depth": "u8",
        "parent": "null or { identityDigest: bytes48 } (8.5 item 5)"
      },
      "errors": [
        "E_SWARM_PROOF_REQUIRED",
        "E_SWARM_NOT_NEGOTIATED",
        "E_BUSY"
      ]
    },
    {
      "name": "piece.have",
      "capability": null,
      "caller": "any peer that §9 allows to read the content",
      "request": {
        "merkleRoot": "bytes48"
      },
      "response": {
        "status": "ok|unavailable|revoked",
        "ranges": "array of at most 256 { start: u32, count: u32 >= 1 }, sorted and disjoint",
        "maxConcurrentRequests": "u8 1-64",
        "maxBytesPerSecond": "u64, 0 = no limit"
      },
      "errors": [
        "E_PAL3_ACCESS_DENIED",
        "E_PAL3_INVALID_INPUT"
      ]
    },
    {
      "name": "piece.request",
      "capability": null,
      "caller": "any peer that §9 allows to read the content",
      "kind": "credit-controlled stream (§7); the RES header is the piece response; CANCEL is piece.cancel",
      "request": {
        "merkleRoot": "bytes48",
        "index": "u32"
      },
      "response": {
        "status": "ok|busy|unavailable|revoked",
        "size": "u32, only with ok",
        "proof": "array of bytes48, only with ok",
        "retryAfterMs": "u32 100-60000, only with busy"
      },
      "data": "exactly size bytes after an ok header, then END with an empty map",
      "errors": [
        "E_PAL3_ACCESS_DENIED",
        "E_PAL3_INVALID_INPUT",
        "E_BUSY"
      ]
    },
    {
      "name": "message.deliver",
      "capability": null,
      "caller": "any peer that §9 allows the verb chat",
      "request": {
        "type": "text 1-64 of a-z 0-9 . _ -",
        "id": "bytes16",
        "tsMs": "u64",
        "payload": "bytes 0-49152"
      },
      "response": {
        "accepted": "bool",
        "duplicate": "bool"
      },
      "errors": [
        "E_PAL3_ACCESS_DENIED",
        "E_PAL3_INVALID_INPUT",
        "E_MESSAGE_TOO_LARGE",
        "E_PAL3_UNSUPPORTED_OP"
      ]
    }
  ],
  "servedByEmbeddingProduct": [
    "share.list",
    "share.manifest",
    "share.browse",
    "file.read",
    "file.readBatch",
    "media.stream",
    "have",
    "sources",
    "pex.exchange",
    "buddy.intro",
    "autonat.dialback",
    "path.challenge",
    "path.response",
    "addr.observe",
    "sync.offer",
    "sync.manifest",
    "sync.push",
    "sync.ack",
    "wishlist.poll",
    "access.request",
    "access.resolve",
    "quickdrop.offer",
    "quickdrop.accept",
    "chat.message",
    "chat.receipt",
    "group.invite",
    "group.event",
    "device.sync",
    "presence",
    "ping"
  ]
};
write('pal3-v0.7-core-operations.json', { specVersion: '0.7.0', section: '7.1', ...operationsDoc });

// ---- swarm-vectors (8.2, 8.5, 8.6)
const ZERO = BigInt(0);
const passBody = (o = {}) => enc({ v: 1, shareId: SHARE_ID, holderPk: holder.pk, issuedAtMs: BigInt(SWARM_NOW), expiresAtMs: BigInt(SWARM_NOW + 600000), ...o });
const passInput = { shareId: hex(SHARE_ID), holderPk: hex(holder.pk), issuedAtMs: SWARM_NOW, expiresAtMs: SWARM_NOW + 600000 };
const swarmPass = signedEntry({ name: 'swarmPass', description: 'Owner-signed swarm pass', domain: 'pal3-swarm-pass-v1', body: passBody(), signer: owner });
const passRejected = [];
const rejectPass = (name, description, entry, expectedError, extra = {}) => passRejected.push({ name, description, domain: entry.domain, dsaContext: entry.dsaContext, signer: entry.signer, bodyHex: entry.bodyHex, sigMldsa87Hex: entry.sigMldsa87Hex, nowMs: SWARM_NOW + 1000, sessionPkHex: hex(holder.pk), expectedError, ...extra });
rejectPass('expiredPass', 'Now is more than 60 s after expiresAtMs', swarmPass, 'E_SWARM_PROOF_INVALID', { nowMs: SWARM_NOW + 600000 + 60001 });
rejectPass('notYetValidPass', 'Now is more than 60 s before issuedAtMs', swarmPass, 'E_SWARM_PROOF_INVALID', { nowMs: SWARM_NOW - 60001 });
rejectPass('passForAnotherSessionIdentity', 'The pass names the holder but the session identity is another key', swarmPass, 'E_SWARM_PROOF_INVALID', { sessionPkHex: hex(attacker.pk) });
rejectPass('lifetimeOverTenMinutes', 'A correctly signed pass valid for 600001 ms', signedEntry({ name: 'x', description: 'x', domain: 'pal3-swarm-pass-v1', body: passBody({ expiresAtMs: BigInt(SWARM_NOW + 600001) }), signer: owner }), 'E_SWARM_PROOF_INVALID');
rejectPass('signedByAnotherKeyThanTheOwner', 'A pass signed by a key that is not the owner key of the verified manifest', signedEntry({ name: 'x', description: 'x', domain: 'pal3-swarm-pass-v1', body: passBody(), signer: stranger }), 'E_SWARM_PROOF_INVALID');
rejectPass('bodyChangedAfterSigning', 'holderPk replaced by the attacker key after the signature was made', { ...swarmPass, bodyHex: hex(passBody({ holderPk: attacker.pk })) }, 'E_SWARM_PROOF_INVALID', { sessionPkHex: hex(attacker.pk) });
rejectPass('passForAnotherShare', 'The pass names a share other than the one asked for', signedEntry({ name: 'x', description: 'x', domain: 'pal3-swarm-pass-v1', body: passBody({ shareId: c.hash('another-share') }), signer: owner }), 'E_SWARM_PROOF_INVALID');
rejectPass('signedUnderAnotherContext', 'The signature was made with the ticket context', signedEntry({ name: 'x', description: 'x', domain: 'pal3-swarm-pass-v1', dsaContext: 'pal3-share-ticket-v1', body: passBody(), signer: owner }), 'E_SWARM_PROOF_INVALID');
const legacyPass = enc({ v: 1, shareId: SHARE_ID, holderEdPk: Buffer.alloc(32, 0x11), holderDsaPk: Buffer.alloc(1952, 0x44), issuedAtMs: BigInt(SWARM_NOW), expiresAtMs: BigInt(SWARM_NOW + 600000) });
rejectPass('draft06HolderKeys', 'A pass that carries holderEdPk and holderDsaPk of Draft 0.6.x instead of holderPk, signed with ML-DSA-87 by the owner', signedEntry({ name: 'x', description: 'x', domain: 'pal3-swarm-pass-v1', body: legacyPass, signer: owner }), 'E_SWARM_PROOF_INVALID');

const keys = { K1: hex(holder.pk), K2: hex(attacker.pk), K3: hex(flipLast(holder.pk)) };
const bindingCases = [
  { name: 'holderKeyEqualsSessionKey', pass: { holderPk: 'K1' }, session: { pk: 'K1' }, expectedValid: true },
  { name: 'anotherIdentityKey', pass: { holderPk: 'K1' }, session: { pk: 'K2' }, expectedValid: false },
  { name: 'keyDiffersInTheLastByteOnly', pass: { holderPk: 'K1' }, session: { pk: 'K3' }, expectedValid: false },
];

const MANIFEST_RULES = { revisionCounter: 1, publishedAtMs: NOW };
const manifestBody = (o = {}) => enc({
  v: 1, shareId: SHARE_ID, ownerPk: owner.pk, revisionCounter: BigInt(1), authorDeviceId: c.hash('pal3-vector-author-device'), publishedAtMs: BigInt(NOW), encrypted: false, entries: [], redistribution: 'link-holders', ...o,
});
const manifest = signedEntry({ name: 'manifest', description: 'Signed manifest of 8.2 and A.5 item 2 with redistribution link-holders (empty entry list)', domain: 'pal3-manifest-v1', body: manifestBody(), signer: owner });
const manifestOther = signedEntry({ name: 'manifestWithoutRedistribution', description: 'A manifest that carries no redistribution key: the rule in force is none (8.5 item 1)', domain: 'pal3-manifest-v1', body: enc({ v: 1, shareId: SHARE_ID, ownerPk: owner.pk, revisionCounter: BigInt(2), authorDeviceId: c.hash('pal3-vector-author-device'), publishedAtMs: BigInt(NOW), encrypted: true, entries: [] }), signer: owner });

const ticketBody = (o = {}) => enc({ v: 1, shareId: SHARE_ID, ownerPk: owner.pk, manifestRoot: Buffer.alloc(0), issuedAtMs: BigInt(SWARM_NOW), expiresAtMs: BigInt(SWARM_NOW + 86_400_000), redistribution: 'link-holders', ...o });
const shareTicket = signedEntry({ name: 'shareTicket', description: 'Share-link ticket of 8.6 (manifestRoot empty), redistribution link-holders', domain: 'pal3-share-ticket-v1', body: ticketBody(), signer: owner });
shareTicket.tokenBase64url = envelope(Buffer.from(shareTicket.bodyHex, 'hex'), Buffer.from(shareTicket.sigMldsa87Hex, 'hex')).toString('base64url');
const ticketRejected = [];
const rejectTicket = (name, description, entry, expectedError, nowMs = SWARM_NOW + 1000) => ticketRejected.push({ name, description, domain: entry.domain, dsaContext: entry.dsaContext, signer: entry.signer, bodyHex: entry.bodyHex, sigMldsa87Hex: entry.sigMldsa87Hex, nowMs, expectedError });
rejectTicket('expiredTicket', 'Now is at expiresAtMs', shareTicket, 'E_SWARM_PROOF_INVALID', SWARM_NOW + 86_400_000);
rejectTicket('redistributionChangedAfterSigning', 'redistribution pals instead of link-holders after the signature was made', { ...shareTicket, bodyHex: hex(ticketBody({ redistribution: 'pals' })) }, 'E_SWARM_PROOF_INVALID');
rejectTicket('signedByAnotherKeyThanTheOwner', 'A ticket signed by a key that is not the manifest owner', signedEntry({ name: 'x', description: 'x', domain: 'pal3-share-ticket-v1', body: ticketBody(), signer: stranger }), 'E_SWARM_PROOF_INVALID');
rejectTicket('ownerKeyOfTheTicketIsNotTheManifestOwner', 'A ticket that names and is signed by another owner key: the seeder pins the owner key of its own manifest', signedEntry({ name: 'x', description: 'x', domain: 'pal3-share-ticket-v1', body: ticketBody({ ownerPk: stranger.pk }), signer: stranger }), 'E_SWARM_PROOF_INVALID');
rejectTicket('draft06OwnerKeys', 'A ticket with ownerEdPk and ownerDsaPk of Draft 0.6.x instead of ownerPk', signedEntry({ name: 'x', description: 'x', domain: 'pal3-share-ticket-v1', body: enc({ v: 1, shareId: SHARE_ID, ownerEdPk: Buffer.alloc(32, 0x22), ownerDsaPk: Buffer.alloc(1952, 0x33), manifestRoot: Buffer.alloc(0), issuedAtMs: BigInt(SWARM_NOW), expiresAtMs: BigInt(SWARM_NOW + 86_400_000), redistribution: 'link-holders' }), signer: owner }), 'E_SWARM_PROOF_INVALID');

const REDISTRIBUTION = ['none', 'pals', 'link-holders'];
const accessRule = ({ redistribution, proofKind, proofValid, ticketRedistribution }) => {
  const rule = REDISTRIBUTION.includes(redistribution) ? redistribution : 'none';
  if (rule === 'none') return 'E_SWARM_NOT_REDISTRIBUTABLE';
  if (!proofKind) return 'E_SWARM_PROOF_REQUIRED';
  if (!proofValid) return 'E_SWARM_PROOF_INVALID';
  if (proofKind === 'pass') return 'allow';
  return rule === 'link-holders' && ticketRedistribution === 'link-holders' ? 'allow' : 'E_SWARM_PROOF_INVALID';
};
const accessDecisions = [];
for (const redistribution of ['none', 'pals', 'link-holders', null]) {
  accessDecisions.push({ redistribution, proofKind: null, proofValid: false, ticketRedistribution: null });
  for (const proofValid of [true, false]) accessDecisions.push({ redistribution, proofKind: 'pass', proofValid, ticketRedistribution: null });
  for (const ticketRedistribution of ['none', 'link-holders']) for (const proofValid of [true, false]) accessDecisions.push({ redistribution, proofKind: 'ticket', proofValid, ticketRedistribution });
}

const relay = (label) => hex(person(`relay-${label}`).digest);
const R = Object.fromEntries('abcdefghij'.split('').map((l) => [l, relay(l)]));
const relaySteps = [
  ...'abcd'.split('').map((l) => ({ op: 'join', args: { identityDigest: R[l], relay: true }, expected: 'root' })),
  ...'efgh'.split('').map((l) => ({ op: 'join', args: { identityDigest: R[l], relay: false }, expected: R.a })),
  { op: 'join', args: { identityDigest: R.i, relay: false }, expected: R.b },
  { op: 'join', args: { identityDigest: R.j, relay: true, capacity: 2 }, expected: R.b },
  { op: 'rejoin', args: { identityDigest: R.e, lostParent: R.a }, expected: R.b },
  { op: 'leave', args: { identityDigest: R.b }, expected: [{ identityDigest: R.i, parent: 'root' }, { identityDigest: R.j, parent: R.c }, { identityDigest: R.e, parent: R.c }] },
];

const requester = hex(person('requester').digest);
const listed = ['s1', 's2', 's3'].map((l) => hex(person(`source-${l}`).digest));
const sourcesAnswers = [
  { name: 'threeOptedInPeers', description: 'A list of identity digests of peers that opted in; the requester is not among them', requester, entries: listed.map((identityDigest) => ({ identityDigest })), expectedValid: true },
  { name: 'emptyList', description: 'No peer opted in', requester, entries: [], expectedValid: true },
  { name: 'listsTheRequester', description: 'The answer contains the requester', requester, entries: [{ identityDigest: requester }, { identityDigest: listed[0] }], expectedValid: false },
  { name: 'seventeenEntries', description: 'One entry more than the limit of 16', requester, entries: Array.from({ length: 17 }, (_, i) => ({ identityDigest: hex(c.hash(`entry-${i}`)) })), expectedValid: false },
  { name: 'draft06KeysInTheEntry', description: 'An entry with edPk and dsaPk of Draft 0.6.x instead of identityDigest', requester, entries: [{ edPk: hex(Buffer.alloc(32, 1)), dsaPk: hex(Buffer.alloc(1952, 2)) }], expectedValid: false },
  { name: 'digestOfSixtyFourHexCharacters', description: 'A 32-byte value is not an identity digest', requester, entries: [{ identityDigest: 'ab'.repeat(32) }], expectedValid: false },
  { name: 'sameDigestTwice', description: 'The same peer listed twice', requester, entries: [{ identityDigest: listed[0] }, { identityDigest: listed[0] }], expectedValid: false },
];

const contentId = `pal3:s3t:${'ab'.repeat(48)}:1048576`;
write('pal3-v0.7-swarm-vectors.json', {
  specVersion: '0.7.0',
  section: '8.2, 8.5, 8.6, A.5 items 2, 5 and 6',
  capability: 'swarm.v1',
  redistribution: {
    normalize: [{ input: 'none', expected: 'none' }, { input: 'pals', expected: 'pals' }, { input: 'link-holders', expected: 'link-holders' }, { input: null, expected: 'none' }, { input: 'everyone', expected: 'none' }],
    defaults: [
      { input: { visibility: 'private' }, expected: 'none' },
      { input: { visibility: 'public', encrypted: true }, expected: 'none' },
      { input: { visibility: 'friends' }, expected: 'pals' },
      { input: { visibility: 'public' }, expected: 'link-holders' },
      { input: { station: true }, expected: 'link-holders' },
    ],
  },
  owner: { pkHex: hex(owner.pk), identityDigestHex: hex(owner.digest) },
  manifest,
  manifestWithoutRedistribution: manifestOther,
  swarmPass: {
    domain: 'pal3-swarm-pass-v1',
    input: passInput,
    nowMs: SWARM_NOW + 1000,
    object: swarmPass,
    bodyHex: swarmPass.bodyHex,
    signedMessageHex: hex(g.message('pal3-swarm-pass-v1', Buffer.from(swarmPass.bodyHex, 'hex'))),
    maxLifetimeMs: 600000,
    skewMs: 60000,
    keys,
    bindingCases,
    rejected: passRejected,
  },
  shareTicket: {
    domain: 'pal3-share-ticket-v1',
    input: { shareId: hex(SHARE_ID), ownerPk: hex(owner.pk), manifestRoot: null, issuedAtMs: SWARM_NOW, expiresAtMs: SWARM_NOW + 86_400_000, redistribution: 'link-holders' },
    nowMs: SWARM_NOW + 1000,
    object: shareTicket,
    bodyHex: shareTicket.bodyHex,
    bodySha384Hex: hex(c.hash(Buffer.from(shareTicket.bodyHex, 'hex'))),
    signedMessageHex: hex(g.message('pal3-share-ticket-v1', Buffer.from(shareTicket.bodyHex, 'hex'))),
    maxTokenBytes: 16384,
    rejected: ticketRejected,
  },
  pieceResource: { shareId: hex(SHARE_ID), contentId, expected: `swarm:${hex(SHARE_ID)}:${contentId}` },
  accessDecisions: accessDecisions.map((input) => ({ input, expected: accessRule(input) })),
  busy: {
    wireText: 'E_BUSY: retry after <n> ms',
    clamp: [0, 5, 100, 1500, 60000, 1000000000, null].map((input) => ({ input, expected: input === null ? 60000 : Math.min(60000, Math.max(100, Math.ceil(input))) })),
  },
  sources: { maxEntries: 16, ttlMs: 180000, minIntervalMs: 20000, maxPerShare: 256, entryKeys: ['identityDigest'], entryBytes: 48, answers: sourcesAnswers },
  relayTree: { maxFanout: 4, maxDepth: 8, parentSilenceMs: 3000, heartbeatTimeoutMs: 15000, excludeMs: 30000, labels: R, steps: relaySteps },
  capabilityNegotiation: [
    { local: 'core.v1,stream.v1,swarm.v1', peer: 'core.v1,swarm.v1', expected: true },
    { local: 'core.v1,swarm.v1', peer: 'core.v1,stream.v1', expected: false },
  ],
});

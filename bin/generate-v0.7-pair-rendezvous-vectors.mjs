// Generates test-vectors/v3/pal3-v0.7-pair-rendezvous-vectors.json (spec 4: first-contact pair key v2, inbox location, mailbox
// locations) with @hn2/protocol/crypto. Two identities come from fixed 32-byte phrase seeds through identityFromSeed.
// Run: node bin/generate-v0.7-pair-rendezvous-vectors.mjs --pal-core <path to the hn2/pal-core checkout> [--out <file>]
import { writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadCnsa2, palCoreArg } from './cnsa2-reference.mjs';

const { palCore, out: outArg } = palCoreArg('node bin/generate-v0.7-pair-rendezvous-vectors.mjs --pal-core <path> [--out <file>]');
const out = outArg || resolve(dirname(fileURLToPath(import.meta.url)), '../test-vectors/v3/pal3-v0.7-pair-rendezvous-vectors.json');
const { crypto: c, seed, identity, hex } = await loadCnsa2(palCore);

const A = identity('pair-A');
const B = identity('pair-B');
const sortedConcat = (x, y) => Buffer.concat([x, y].sort(Buffer.compare));
const pairKey = c.hkdf(sortedConcat(A.beaconKey, B.beaconKey), sortedConcat(A.identityDigest, B.identityDigest), 'pal3-cnsa2-pair-v1', 32);
if (!pairKey.equals(c.hkdf(sortedConcat(B.beaconKey, A.beaconKey), sortedConcat(B.identityDigest, A.identityDigest), 'pal3-cnsa2-pair-v1', 32))) throw new Error('pair key is not symmetric');

const epochBytes = (ms, offset) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(Math.floor(ms / 900000) + offset)); return b; };
const unixTimeMs = 1760000000000;
const epochOffsets = [-1, 0, 1];
const mailboxKey = c.hkdfExpand(pairKey, 'pal3-wan-mailbox-v3', 32);
const mailbox = (recipient) => ({ unixTimeMs, epochOffsets, locations: epochOffsets.map((o) => hex(c.hmac(mailboxKey, recipient.identityDigest, epochBytes(unixTimeMs, o)))) });
const inboxKey = c.hkdf(B.beaconKey, null, 'pal3-cnsa2-inbox-v1', 32);
// 14.6 chat locations: the R3 / inbox derivation with chat_recipient = SHA-384("palexplorer-chat-mailbox-v1" || recipient_identity_digest).
const chatRecipient = (digest) => c.hash(Buffer.concat([Buffer.from('palexplorer-chat-mailbox-v1', 'ascii'), digest]));
const chatRecipientB = chatRecipient(B.identityDigest);

const identityDoc = (label, id) => ({
  phraseSeedHex: hex(seed(`identity-${label}`)),
  mldsa87PkHex: hex(id.signing.publicKey),
  identityDigestHex: hex(id.identityDigest),
  beaconKeyHex: hex(id.beaconKey),
});
const doc = {
  specVersion: '0.7.0',
  section: '4 first-contact pair key v2',
  generatedBy: 'bin/generate-v0.7-pair-rendezvous-vectors.mjs',
  description: 'PAL/3 Draft 0.7.0 first-contact pair key v2 (pair_key = HKDF-SHA-384(bLo || bHi, salt = digestLo || digestHi, "pal3-cnsa2-pair-v1", 32), both pairs sorted bytewise), the mailbox locations of R3 under pair_key (HKDF-Expand "pal3-wan-mailbox-v3", recipient identity digest, 900-second epochs) and the inbox locations of B (inbox_key = HKDF-SHA-384(beacon_B, empty salt, "pal3-cnsa2-inbox-v1", 32); location = HMAC-SHA-384(inbox_key, digest_B || u64be(epoch))). Section 14.6 chat locations of B use chat_recipient = SHA-384("palexplorer-chat-mailbox-v1" || digest_B) in place of digest_B in both derivations. Identities are identityFromSeed(phraseSeed).',
  identities: { A: identityDoc('pair-A', A), B: identityDoc('pair-B', B) },
  pairKey: { keyHex: hex(pairKey) },
  mailboxLocationsToB: mailbox(B),
  mailboxLocationsToA: mailbox(A),
  inboxLocations: {
    recipient: 'B',
    unixTimeMs,
    epochOffsets,
    inboxKeyHex: hex(inboxKey),
    locations: epochOffsets.map((o) => hex(c.hmac(inboxKey, B.identityDigest, epochBytes(unixTimeMs, o)))),
  },
  chatMailboxLocationsToB: { chatRecipientHex: hex(chatRecipientB), ...mailbox({ identityDigest: chatRecipientB }) },
  chatInboxLocations: {
    recipient: 'B',
    chatRecipientHex: hex(chatRecipientB),
    unixTimeMs,
    epochOffsets,
    locations: epochOffsets.map((o) => hex(c.hmac(inboxKey, chatRecipientB, epochBytes(unixTimeMs, o)))),
  },
};
writeFileSync(out, `${JSON.stringify(doc, null, 2)}\n`);
console.log(`wrote ${out}`);

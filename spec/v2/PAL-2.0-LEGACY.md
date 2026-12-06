# PAL/2.0 Legacy Message Layer

**Status: Legacy. Frozen. Supported for the Palexplorer beta. No new features.**

This document records the PAL/2.0 objects that `@hn2/protocol` 9.x still sends or accepts, so that the beta wire format is written down and the two objects most exposed to silent drift, the envelope and the double ratchet, have conformance vectors. It does not specify PAL/3 (see [`../v3/PAL-3.0.md`](../v3/PAL-3.0.md)) and it is not a new design. Where the reference code and `packages/protocol/spec/PAL-PROTOCOL-V2.md` in hn2/pal-core disagree, the code is the authority and the disagreement is listed in section 6.

Reference commit for the layouts and vectors: recorded in `palCoreCommit` of each vector file. The PAL/2 cryptography itself was not audited here (section 8).

> **Superseded for `@hn2/protocol` 11.2.0 (Draft 0.7.6).** The Ed25519 envelope of section 3 is version 1. The current envelope is version 2 (ML-DSA-87, ML-KEM-1024, unpadded base64url wire form) and is specified in section 16 of [`../v3/PAL-3.0.md`](../v3/PAL-3.0.md); 11.2.0 rejects a version 1 envelope with `E_VERSION_MISMATCH`. Section 3 and `test-vectors/v2/pal2-envelope-vectors.json` remain as the record of the beta format.

## 1. Scope

| Object | Module in `@hn2/protocol` | Product feature | PAL/3 replacement | Here |
|---|---|---|---|---|
| Envelope (`create`, `createEncrypted`, `verify`, `decrypt`) | `envelope.js` | every PAL/2 message: chat, share offers, identity announce | none: PAL/3 uses TLV records, not this envelope | section 3, vectored |
| Message types (`identity.*`, `share.*`, `transfer.*`, `sync.*`, `chat.*`, `route.*`, `relay.*`, `presence.*`, `stream.*`, `machine.*`, `msg.*`, `cap.*`, `live.*`, `meeting.*`, `diag.*`, `ai.*`, `piece.*`) | `messages.js`, `messagesExtensions.js`, `envelope.js` (`KNOWN_TYPES`) | the corresponding product features | none specified in this repository | section 5, described, not vectored |
| `session.negotiate`, `session.accept`, `session.reject`, `session.close`, `session.rekey` | `session.js` | forward secrecy for the PAL/2 message layer | PAL/3 handshake and records, sections 5 and 6 | section 5, described, not vectored |
| `ratchet.init`, `ratchet.message`, `ratchet.reset` | `ratchet.js` | chat | none specified in this repository | section 4, vectored |
| `group.key.distribute`, `group.key.rotate`, `group.key.request`, `group.key.bundle`, `group.message` | `groupKeys.js` | group chat | none specified in this repository | section 5, described, not vectored |
| `onion.wrap`, `onion.receipt` (onion v1 layer) | `onion.js` | onion delivery of share offers | `onion/2` (section 15) and blinded `onion/3` (section 15.9) | section 5, described, not vectored |

## 2. Conventions

- Hex is lower-case. `SHA-384`, `HKDF-SHA-384` and `HMAC-SHA-384` are the hashes used by the code in sections 3 and 4.
- "Canonical JSON" is `JSON.stringify` of the value after sorting the keys of every object recursively (arrays keep their order), with no whitespace.

## 3. Envelope

### 3.1 Fields

| Field | Type | Notes |
|---|---|---|
| `v` | number | `1` |
| `protocolVersion`, `capabilities` | optional | passed through, signed |
| `type` | string | a name in `KNOWN_TYPES`, or any `x-` name |
| `from` | 64 hex characters | Ed25519 public key of the signer (`null` only for `onion.wrap`) |
| `to` | 64 hex characters or `null` | recipient Ed25519 public key |
| `id` | string | random UUID |
| `ts` | string | ISO 8601 UTC |
| `payload` | object | message body |
| `notify` | optional array | subset of `delivered`, `failed`, `expired` |
| `priority` | optional | `critical`, `high`, `normal`, `low`; `critical` only for `share.revoke` and `ct.alert` |
| `_ack`, `_seq` | optional | acknowledgement request and sequence number |
| `_ttl` | optional number | mesh forwarding limit |
| `_relay` | optional `true` | relaxes the clock check and extends the replay window |
| `sigPq` | optional hex | ML-DSA-65 signature, see 3.2 |
| `sig` | hex, 64 bytes | Ed25519 signature |

### 3.2 Signature

```
sigInput = canonical JSON of the envelope without "sig"
sig      = Ed25519(from secret key, SHA-384(UTF-8(sigInput)))
```

Every field other than `sig` is signed, including `_relay`, `_ttl`, `_ack`, `_seq` and `sigPq`. When `sigPq` is present it is `ML-DSA-65` over `SHA-384` of the canonical JSON of the envelope without `sig` and `sigPq`, with the context string `pal-envelope-v1`; the Ed25519 signature then covers `sigPq`, so verifiers that predate it still accept the envelope. `sigPq` is described, not vectored.

### 3.3 Encrypted payload

`createEncrypted` replaces the payload with `{ "_enc": true, "_cipher": hex(sealed) }` and signs the result as in 3.2.

```
plaintext  = UTF-8(JSON of the payload plus "_pad": a hex string of 32 to 512 characters)
recipientX = Ed25519-to-X25519 public key map of "to":  u = (1 + y) / (1 - y) mod 2^255 - 19
sealed     = ephemeralX25519Pk (32) || ChaCha20-Poly1305(ciphertext) || tag (16)
key        = HKDF-SHA-384(ikm = X25519(ephemeral secret, recipientX), salt = ephemeralPk || recipientX, info = "pal-sealed-box-v1", 32 bytes)
nonce      = 12 zero bytes
```

The recipient opens it with the X25519 secret key derived from its Ed25519 seed (first 32 bytes of SHA-512(seed), clamped). The receiver removes `_pad` after parsing. A decryption failure is `E_UNAUTHORIZED: decryption failed`.

### 3.4 Receive checks (not vectored)

`verify` rejects: `v` other than 1, a missing `type`, `id`, `ts` or a `from` that is not 64 characters (except `onion.wrap`), a timestamp more than 30 seconds from local time (skipped when `_relay` is true), an `id` seen before (window 1 hour, 48 hours when `_relay` is true), a `to` that is not the local key, a peer lacking the capability the type requires, and a missing or invalid `sig` (and `sigPq` when a pinned post-quantum key is supplied). Error codes are the `E_*` names in `envelope.js`.

Vectors: [`pal2-envelope-vectors.json`](../../test-vectors/v2/pal2-envelope-vectors.json).

## 4. Double ratchet

### 4.1 Primitives

```
KDF_RK(rootKey, dhOutput):
  prk = HKDF-SHA-384(ikm = dhOutput, salt = rootKey, info = "pal-ratchet-root", length = 64)
  return (newRootKey = prk[0..32], chainKey = prk[32..64])

KDF_CK(chainKey):
  newChainKey = HMAC-SHA-384(chainKey, 0x02)[0..32]
  messageKey  = HMAC-SHA-384(chainKey, 0x01)[0..32]

dh(sk, pk) = X25519(sk, pk)
```

Message encryption is `crypto_secretbox_easy` (XSalsa20-Poly1305): `box = tag (16) || ciphertext`, key `messageKey`, a random 24-byte nonce carried in the payload, no associated data. The plaintext is `UTF-8(JSON.stringify(object))`. Because the header fields (`ephemeralPK`, `messageIndex`, `previousChainLength`) are not an input of the box, a changed header is caught only because the derived key no longer opens the box, and by the Ed25519 signature of the enclosing envelope.

### 4.2 Initialisation

- The initiator knows the responder's initial ephemeral public key `B0pk` (from `ratchet.init`, payload `{ conversationId, ephemeralPK }`). It draws `A0`, computes `(rootKey, sendChain) = KDF_RK(rootKey0, dh(A0sk, B0pk))` and has no receive chain.
- The responder sets its send key pair to `B0`, keeps `rootKey0`, and has neither chain until the first message arrives.
- `rootKey0` is the session shared secret of the PAL/2 session layer, or when no session exists `X25519(convert(own Ed25519 secret), convert(peer Ed25519 public))`.

### 4.3 Message

`ratchet.message` payload: `{ conversationId, ephemeralPK, messageIndex, previousChainLength, ciphertext, nonce }`, all hex except the numbers.

- `ephemeralPK` is the sender's current ratchet public key. `messageIndex` counts from 0 in the sending chain. `previousChainLength` is the length of the sender's previous sending chain.
- Send: `(chainKey, messageKey) = KDF_CK(chainKey)`, then increment the index.

### 4.4 Receive

1. If the stored skipped key `ephemeralPK:messageIndex` exists, use it once and delete it.
2. If `ephemeralPK` is the current receive key and `messageIndex` is below the next expected index, fail `E_RATCHET_DESYNC: message index too old`.
3. If `ephemeralPK` is new: store skipped keys of the old receive chain up to `previousChainLength`, then perform the DH ratchet step: `(rootKey, recvChain) = KDF_RK(rootKey, dh(ownSendSk, newPk))`, then draw a fresh send pair `N` and `(rootKey, sendChain) = KDF_RK(rootKey, dh(Nsk, newPk))`, reset both counters, and keep `N` as the send pair.
4. Advance the receive chain to `messageIndex`, storing the key of every skipped index. A decryption failure is `E_RATCHET_DESYNC: decryption failed`.

Skipped keys: at most 1000 are kept (the earliest-expiring is evicted first), each for 7 days.

### 4.5 What is vectored

One fixed conversation of seven messages between A (initiator) and B (responder): a chain of three messages from A, a chain of two from B, one from A, one from B, so the root key advances through four chains (`rootChain` lists every `KDF_RK` call and its Diffie-Hellman output). It includes two out-of-order deliveries (B receives A's second chain-0 message late, A receives B's second message first) and the skipped-key set after every delivery, and three rejected cases: a replayed message, a changed `messageIndex` and a changed ciphertext. The reference draws the initiator's ephemeral key, the key of every new sending chain and every nonce at random and has no injection point for them, so the generator replaces the process-level random sources with a seeded stream while the reference runs; pal-core is not modified (`notes` in the vector file). Not vectored: `ratchet.init` and `ratchet.reset`, pre-key bundles, state persistence, skipped-key eviction and expiry.

Vectors: [`pal2-ratchet-vectors.json`](../../test-vectors/v2/pal2-ratchet-vectors.json).

## 5. Other objects (described, not vectored)

- **Session** (`session.js`; pal-core document section 1): X25519 ephemeral exchange authenticated with Ed25519, keys `key_AB` and `key_BA` from HKDF-SHA-384 with the labels `pal-key-AB` and `pal-key-BA` (hybrid suite 1: `pal-session-hybrid-v1-AB` and `-BA`), per-message nonce from HKDF-SHA-384 with the label `pal-session-nonce`, rekey by `session.rekey`.
- **Group sender keys** (`groupKeys.js`; pal-core document section 5): per-member sender key and chain, epoch incremented on membership change, `group.message` carries `groupId`, `epoch`, `messageIndex`, `ciphertext`, `nonce` and a signature. Fields not cross-checked against `groupKeys.js` here.
- **Onion v1** (`onion.js`; pal-core document section 4): `onion.wrap` is an anonymous envelope (`from` and `sig` are `null`) carrying a fixed-size padded inner envelope to a relay.
- **Message types** (`messages.js`): builders for the `KNOWN_TYPES` list; payload shapes are defined by the builders and the pal-core document sections 6 to 9.

## 6. Errata against PAL-PROTOCOL-V2.md

| Topic | PAL-PROTOCOL-V2.md | Code (authority) |
|---|---|---|
| `KDF_RK` | HKDF-SHA256, two expands with labels `pal-ratchet-root` and `pal-ratchet-chain` | HKDF-SHA-384, one 64-byte expand with the label `pal-ratchet-root`, split 32 and 32 |
| `KDF_CK` | HMAC-SHA256 | HMAC-SHA-384 truncated to 32 bytes |
| Message AEAD | XChaCha20-Poly1305 | `crypto_secretbox_easy` (XSalsa20-Poly1305) |
| Skipped-key cap | `maxSkip = 100` | `DEFAULT_MAX_SKIP = 1000` |
| Session KDF | HKDF-SHA256 | HKDF-SHA-384 |
| Clock skew | the code's error text says "5 min" | `CLOCK_SKEW_MS` is 30 seconds |
| `_ttl` | the comment above `hashPayload` in `envelope.js` says `_ttl` is decremented in transit and not signed | `_ttl` is inside the signed bytes (the signature covers every field except `sig`). `router.forwardEnvelope` decrements it without re-signing, so a forwarded envelope fails verification: hn2/pal-core#572 |
| Envelope signature hash | PAL-PROTOCOL.md section 2 says `sha256` | SHA-384 (section 3.2) |
| Encrypted payload | PAL-PROTOCOL.md says `crypto_box_seal` (XSalsa20-Poly1305) | `pal-sealed-box-v1` (section 3.3), the same sealed box as `sealedbox.mjs` |

## 7. Lifetime

PAL/2 objects remain accepted for the whole beta. Removal is a breaking change that needs an owner decision and a deprecation window as in hn2/pal-core `docs/PROTOCOL-RELEASE-PROCEDURE.md` section 2. No removal date is set.

## 8. Security note

This layer has not had the review planned for PAL/3 sections 5 and 6 (hn2/pal-spec#105). The vectors fix bytes; they do not prove the design secure.

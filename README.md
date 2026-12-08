# PAL Protocol Specification (`pal-spec`)

[![Current Spec](https://img.shields.io/badge/PAL%2F3.0-Draft_0.8.0-blue.svg)](spec/v3/PAL-3.0.md)
[![Copyright](https://img.shields.io/badge/Copyright-%C2%A9_2026_Palexplorer-informational.svg)](LICENSE)

Publicly readable specification and deterministic conformance test-vector repository for the **PAL Peer-to-Peer Wire Protocol** family (`PAL/3.0` and future generations `PAL/4.0+`), developed by [Palexplorer](https://palexplorer.com).

---

## Specification Versions

| Generation | Status | Normative Specification | Conformance Vectors | Summary |
|---|---|---|---|---|
| **PAL/2.0 (legacy)** | Legacy, frozen: still on the wire in the Palexplorer beta, no new features | [`spec/v2/PAL-2.0-LEGACY.md`](spec/v2/PAL-2.0-LEGACY.md) | [`pal2-envelope-vectors.json`](test-vectors/v2/pal2-envelope-vectors.json), [`pal2-ratchet-vectors.json`](test-vectors/v2/pal2-ratchet-vectors.json) ([coverage](test-vectors/v2/COVERAGE.md)) | Envelope and double ratchet of the PAL/2 message layer, written from the reference code; other PAL/2 objects described, not vectored |
| **PAL/3.0** | **Current**: Draft 0.8.0 (client-server profile §17, C3 TCP carrier §3.4, unreliable datagrams §18 and group keys §19 added, not implemented; `@hn2/protocol` 11.4.0 implements 0.7.7; hn2/pal-core main implements 0.7.10, unreleased, hn2/pal-core#717) | [`spec/v3/PAL-3.0.md`](spec/v3/PAL-3.0.md) | [`pal3-v0.5-vectors.json`](test-vectors/v3/pal3-v0.5-vectors.json), [`pal3-v0.6-beacon-vectors.json`](test-vectors/v3/pal3-v0.6-beacon-vectors.json), [`pal3-v0.6-chunk-outboard-vectors.json`](test-vectors/v3/pal3-v0.6-chunk-outboard-vectors.json), [`pal3-v0.6-core-operations.json`](test-vectors/v3/pal3-v0.6-core-operations.json), [`pal3-v0.6-core-vectors.json`](test-vectors/v3/pal3-v0.6-core-vectors.json), [`pal3-v0.6-device-revocation-vectors.json`](test-vectors/v3/pal3-v0.6-device-revocation-vectors.json), [`pal3-v0.6-extension-signing-vectors.json`](test-vectors/v3/pal3-v0.6-extension-signing-vectors.json), [`pal3-v0.6-grant-vectors.json`](test-vectors/v3/pal3-v0.6-grant-vectors.json), [`pal3-v0.6-header-protection-vectors.json`](test-vectors/v3/pal3-v0.6-header-protection-vectors.json), [`pal3-v0.6-identifier-vectors.json`](test-vectors/v3/pal3-v0.6-identifier-vectors.json), [`pal3-v0.6-onion2-vectors.json`](test-vectors/v3/pal3-v0.6-onion2-vectors.json), [`pal3-v0.6-onion3-vectors.json`](test-vectors/v3/pal3-v0.6-onion3-vectors.json), [`pal3-v0.6-pair-rendezvous-vectors.json`](test-vectors/v3/pal3-v0.6-pair-rendezvous-vectors.json), [`pal3-v0.6-plaintext-record-vectors.json`](test-vectors/v3/pal3-v0.6-plaintext-record-vectors.json), [`pal3-v0.6-prekey-vectors.json`](test-vectors/v3/pal3-v0.6-prekey-vectors.json), [`pal3-v0.6-primitive-vectors.json`](test-vectors/v3/pal3-v0.6-primitive-vectors.json), [`pal3-v0.6-private-network-vectors.json`](test-vectors/v3/pal3-v0.6-private-network-vectors.json), [`pal3-v0.6-private-share-vectors.json`](test-vectors/v3/pal3-v0.6-private-share-vectors.json), [`pal3-v0.6-registry-vectors.json`](test-vectors/v3/pal3-v0.6-registry-vectors.json), [`pal3-v0.6-rekey-vectors.json`](test-vectors/v3/pal3-v0.6-rekey-vectors.json), [`pal3-v0.6-reset-vectors.json`](test-vectors/v3/pal3-v0.6-reset-vectors.json), [`pal3-v0.6-sas-vectors.json`](test-vectors/v3/pal3-v0.6-sas-vectors.json), [`pal3-v0.6-sealed-hello-vectors.json`](test-vectors/v3/pal3-v0.6-sealed-hello-vectors.json), [`pal3-v0.6-sealed-relay-vectors.json`](test-vectors/v3/pal3-v0.6-sealed-relay-vectors.json), [`pal3-v0.6-swarm-vectors.json`](test-vectors/v3/pal3-v0.6-swarm-vectors.json), [`pal3-v0.6-transport-vectors.json`](test-vectors/v3/pal3-v0.6-transport-vectors.json) | Zero-TCP, zero-BitTorrent, single pure CNSA 2.0 suite `0x0004` (`ML-KEM-1024` / `ML-DSA-87` / AES-256-GCM / SHA-384) wire protocol over WebRTC DataChannels and PAL-UDP |
| **PAL/4.0+** | Reserved | `spec/v4/` *(future)* | `test-vectors/v4/` *(future)* | Reserved for future cryptographic suite agility and transport generations |

---

## What Is Published Here vs. Kept Private

- **Published in `pal-spec`:**
  - The normative wire protocol specification (`spec/v3/PAL-3.0.md`): byte-exact TLV encodings, 1-RTT identity-protected SIGMA-I handshake on ML-KEM-1024 and ML-DSA-87 (PAL/3 uses NIST-standard post-quantum algorithms) (suite `0x0004` PAL3-CNSA2), `AES-256-GCM` records with a 20-byte header, domain-separated `SHA-384` 256 KiB Merkle tree equations, capability grant evaluation order, `PAL-EXT-SIG-V3` extension bundle signing, and `diag.v1` diagnostics.
  - Deterministic byte-exact conformance test vectors (`test-vectors/v3/pal3-v0.5-vectors.json`) and zero-dependency validator (`validate.mjs`).
  - Vector coverage today (Draft 0.7.0, suite `0x0004`): TLV, comprehension bits, the ML-KEM-1024 key schedule, AES-256-GCM record AEAD, identity digest v2 and phrase-derived keys; SHA-384 and identifiers, Merkle trees, stateless cookie and PoW, resumption binder, manifest revision, the sealed box v2, swarm decisions, busy clamp, relay tree, negotiation, pair beacon, first-contact pair key v2 and inbox locations, signed prekey, stateless reset, mailbox location key and v3 mailbox blobs, v5 private network profiles and v3 handovers, `onion/4` relay cells, `relay-seal.v1` sealed relay reservations and `relay-multihop.v1` carried sessions, rekey, C2 packet and AES-256-ECB header protection, Quick Drop SAS and handshake SAS, `SEALED_HELLO`, signed grants, extension bundle signing, chunk-group outboards, private share encryption, device certificates and revocation, multi-recipient sealing, the version and suite registry, and plaintext bulk records, and the sync envelope v2 (wire form, sealed payloads). Every file is generated from `@hn2/protocol/crypto` by `bin/generate-*-vectors.mjs` or `test-vectors/v3/*-generate.mjs` with `--pal-core <pal-core checkout with dependencies>`; ML-DSA-87 is signed in the deterministic FIPS 204 mode and encapsulations use fixed randomness, so two runs are byte-identical. `validate.mjs` checks every file with `node:crypto` only (`cnsa2.mjs`), independently of the generator. Every vector area of the specification has at least one file. [`test-vectors/v3/COVERAGE.md`](test-vectors/v3/COVERAGE.md) maps each normative section to its vector files and case ids, and `test/coverage-table.test.mjs` fails when a section is missing from it.
- **Strictly Proprietary (Not Published):**
  - The Palexplorer desktop/CLI/mobile applications, `pal-core` runtime engine, adaptive multi-source scheduler, and discovery/rendezvous server implementations remain closed-source and proprietary.

---

## Running the Conformance Validator

Requires Node.js 24.7+ (zero external npm dependencies):

```bash
npm run validate
npm test
```

---

## Copyright & Licensing

**Copyright © 2026 Palexplorer. All rights reserved.**

- **Specification Documents (`spec/**`, `README.md`):** Copyright © 2026 Palexplorer. Permission is granted to read, redistribute, and cite the unmodified specification for security auditing, regulatory review (NIS2/DORA/GDPR), academic research, and interoperable extension/SDK development. Publishing modified derivative standards under the `PAL` or `Palexplorer` name is prohibited, and all rights to the proprietary Palexplorer engine and trademarks are reserved.
- **Conformance Vectors & Validator (`test-vectors/**`, `validate.mjs`, `test/**`):** Released under the MIT License (`Copyright (c) 2026 Palexplorer`) for automated interoperability and cryptographic verification.

See [LICENSE](LICENSE) and [NOTICE](NOTICE) for full legal terms.

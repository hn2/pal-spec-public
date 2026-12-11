# Changelog

PAL/3 specification drafts, newest first. The specification text (`spec/v3/PAL-3.0.md`) describes only the current draft. The previous per-draft notes, the PAL/2.0 legacy document and its vectors are kept in git history at the tag `legacy-pal2-final`.

The network is pre-beta and has no users: a draft before `1.0.0` carries no compatibility promise (§12.5), and none of the changes below has a migration path.

| Draft | Date | Change |
|---|---|---|
| **0.9.0** | 2026-12-10 | Current. Clarification (2026-12-11): BIP39 phrase encoding and validation use the standard SHA-256 checksum outside the PAL/3 suite; the entropy seed, identity derivation and wire protocol are unchanged. The three weaknesses disclosed in the ePrint paper are fixed (hn2/pal-spec#194): (1) the legacy PBKDF2-HMAC-SHA-256 account import is deleted, with no fallback; (2) a recovery phrase is exactly 24 BIP39 words (256 bits), the seed is the entropy as it is, and 12, 15, 18 and 21 word phrases are rejected, so the SHA-384 short-entropy seed path is gone; (3) carrier C1 (WebRTC) is kept only as an untrusted byte transport: no DTLS, ICE, SCTP or SDP value is an input to PAL/3 or counts as authentication (§3.1, §6.1, §17.3, D3). Vectors `pal3-v0.7-phrase-identity-vectors` (24-word cases, `shortPhrases` rejections) and `pal3-v0.8-c1-icelite-vectors` (`untrustedCarrier`) regenerated. Breaking, no migration path. |
| 0.8.2 | 2026-12-10 | Review consistency (hn2/pal-spec#192): §14.1 no longer lets a browser linked to the user's own device use a non-UDP transport, so D2 holds for every client; §19 states correctly why TreeKEM is not used; §17 to §19 and A.2 name the vectors that exist; the A.6 vector list is complete. |
| 0.8.1 | 2026-12-08 | PAL/3 is pure UDP on every route: no TCP and no HTTP carrier, including the client-server profile (§17.3). |
| 0.8.0 | 2026-12-08 | Unreliable datagrams `dgram.v1` (§18), group keys `groupkey.v1` (§19), browser-to-server ICE-lite descriptors (§17.3). Vectors `pal3-v0.8-*`. |
| 0.7.11 to 0.7.13 | 2026-12-07 | New §17 client-server profile and automatic route selection; a pin mismatch no longer aborts a dial. |
| 0.7.8 to 0.7.10 | 2026-12-07 | Handshake no longer discloses identities or fingerprints (found with the ProVerif and Tamarin models in `formal/`): `SEALED_HELLO` carries `hello_mac`, `FINISH` carries `expected_id_R` and `capabilities_I`; ephemeral-key leak, rekey and resumption properties stated from the models; clarifications. |
| 0.7.7 | 2026-12-07 | A signaling blob names its recipient (48-byte identity digest in the signed map and the AAD). |
| 0.7.6 | 2026-12-06 | Spec matches the finished CNSA 2.0 implementation; new §16 sync envelope v2 (ML-DSA-87, ML-KEM-1024, unpadded base64url wire). |
| 0.7.1 to 0.7.5 | 2026-12-04 | Phrase seed rule for every BIP39 length; application frames `frame.v1` (record type `0x1E`); pins are exactly a 48-byte digest or the full key; no identity rollover. |
| **0.7.0** | 2026-12-03 | One cipher suite for everyone: `0x0004 PAL3-CNSA2` (ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384, HKDF-SHA-384, PBKDF2-HMAC-SHA-384). Sealed box v2, `onion/4`, private network profile v5, all vectors regenerated. |
| 0.6.x | 2026-11-05 to 2026-11-30 | Swarm offloading `swarm.v1`; stateless reset and rotating connection IDs; signed prekeys and per-contact beacon keys; private network profiles (§13); direct by default, address-free peer exchange (§14); versioning rules for `1.0.0` (§12.5, §12.6); SHA-384 identifiers and content hashes; multi-recipient sealing (§11.4); conformance vectors for every section that had none. |
| 0.5.x | 2026-11-01 | Identity-protected SIGMA-I handshake, authenticated C2 packet headers, mandatory address validation, PSK resumption, default-deny permissions, commit-then-reveal SAS. |

Reference implementation: `@hn2/protocol` 13.0.0 (hn2/pal-core tag `pal-core-v13.0.0`) implements Draft 0.9.0. Vector file names carry the series in which a vector family was first written (`pal3-v0.7-*` for the core, `pal3-v0.8-*` for §17 to §19); every file validates against the current draft.

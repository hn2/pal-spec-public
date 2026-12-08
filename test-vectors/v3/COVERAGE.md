# PAL/3 conformance vector coverage

One row per numbered section of `spec/v3/PAL-3.0.md` (Draft 0.7.0) whose text contains a normative MUST. The table is checked by `test/coverage-table.test.mjs`: a section with MUST text and no row fails, and so does a vector file or case id that does not exist. A case id is a top-level key of the named vector file.

Status: `covered` = the normative rules of the section that can be expressed as bytes have vectors; `partial` = some rules have vectors, others (behaviour, state machines, policy) do not; `none` = no vector.

Sections 14.1, 14.2, 14.4 and 14.11 are product behaviour with no reference implementation in hn2/pal-core: their vectors record inputs and the expected decision, written from the specification text and checked by a model in `validate.mjs`. A product replays the file against its own code (hn2/pal-spec#94 item 6, hn2/palexplorer).

Section 17 (client-server profile, Draft 0.7.11) has no reference implementation and no vectors yet; its rows are `none` until a server descriptor parser and the pin check have one (hn2/pal-spec#164).

Section 16.4 is `partial`: the vectors hold the version and signature decisions after the strict wire decoding; the clock skew, replay, recipient and capability checks depend on the receiver clock and state and have no vector (hn2/pal-spec#143).

Section 12.5 is `partial`: rule 4 (`E_PAL3_DOWNGRADE`) has the HELLO `version_list` and `suite_list` decisions in `selection` of the A.6 registry vectors (generated with the reference implementation, hn2/pal-core#437). Rules 1, 2 and 5 are release rules (version numbers, the acceptance window, the changelog) with no bytes to hold. Rule 3 (stored-state migration) applies from `1.0.0`; before it there is no stored state to migrate (the Draft 0.6.x rollover vector was removed in Draft 0.7.5, hn2/pal-spec#138), so it has no vector yet. The initiator side of the same code, an ACCEPT that names a suite the initiator did not offer (§5.1), is `acceptCheck` in the same file.

## Product replays and explicitly out of scope (hn2/pal-spec#94)

Replayed in the reference product (hn2/palexplorer): sections 14.1, 14.2, 14.4 and 14.11 by `test/guards/transportPolicyVectors14.test.js`; 12.3 and 12.4 swarm scenarios by `test/guards/localPolicyVectors12.test.js`; 12.4 "a local setting never changes the handshake" by `test/guards/handshakeIgnoresLocalSettings12.test.js` (compares every deterministic property of the handshake, since HELLO carries fresh randomness and two runs cannot be compared byte for byte). The 12.3 rows `aliasedRequire`, `webAssembly`, `moduleLoaderInternals` and `wildcardCoversOrdinary` wait for the owner decision recorded in hn2/pal-spec#99 and hn2/docs#160.

Out of scope for vectors, with the reason. These sections keep their `partial` status on purpose:

- 4.1 N2 (router port mapping) and N7 (TURN, UDP 443): the outcome depends on the router, the carrier and the network; there is no deterministic reference to generate bytes from.
- 4.1 N5 probe rate over a 3 s window: a timing property of a live socket, not a pure function.
- 7.1 core operations: service behaviour of a product with no native service layer to replay against.
- 11.2 item 6 as a whole and item 2 beyond the caller-binding decision vectors: resource and ordering behaviour across a live process; the bounded-table cases that are pure are covered.
- 11.3 item 2 enrollment beyond the decision vectors: a state machine over real devices.

| section | title | vector file | case ids | status |
|---|---|---|---|---|
| 3.2 | C2 — PAL-UDP (Normative) | pal3-v0.6-header-protection-vectors.json, pal3-v0.6-reset-vectors.json | protectedPackets,rejectedPackets,statelessResetToken | partial |
| 3.4 | C3 — PAL-TCP (Client-Server Only) | - | - | none |
| 4 | Rendezvous & NAT Traversal | pal3-v0.6-beacon-vectors.json, pal3-v0.6-pair-rendezvous-vectors.json, pal3-v0.6-prekey-vectors.json, pal3-v0.7-signaling-vectors.json | pairBeacon,pairKey,mailboxLocationsToB,mailboxLocationsToA,inboxLocations,signedPrekey,positive,rejected,replay | partial |
| 4.1 | NAT Traversal Hierarchy (N1–N7) | pal3-v0.6-nat-traversal-vectors.json | addresses,observations,punchPlans,relay,punchPacing,portPrediction,dhtExternalAddress | partial |
| 4.4 | Identity Pins | pal3-v0.5-vectors.json, pal3-v0.7-phrase-identity-vectors.json | identityDigest,phraseKeys | covered |
| 4.5 | Signed Signaling Prekeys | pal3-v0.6-prekey-vectors.json | signedPrekey,rejected | partial |
| 5.1 | Wire Messages (on `pal3/ctl`, Deterministic Binary TLV) | pal3-v0.5-vectors.json, pal3-v0.6-sealed-hello-vectors.json, pal3-v0.6-registry-vectors.json | tlv,sealedHello,sealedHelloRejected,selection,acceptCheck | partial |
| 5.2 | Cryptographic Rules & Key Schedule | pal3-v0.5-vectors.json, pal3-v0.6-sas-vectors.json | keySchedule,handshakeSas,handshakeSasRejected | partial |
| 5.3 | Rekey (`REKEY`) | pal3-v0.6-rekey-vectors.json | rekeyDerivation,epochLimits,peerRekeyRate | partial |
| 5.4 | Address Validation & DoS Shield | pal3-v0.6-primitive-vectors.json | cookie,helloCookieRetry | partial |
| 5.5 | PSK Resumption | pal3-v0.6-primitive-vectors.json | resumption,helloCookieRetry | partial |
| 6.1 | Wire Layout (20-Byte Header + Ciphertext + 16-Byte Tag) | pal3-v0.5-vectors.json, pal3-v0.6-header-protection-vectors.json | recordAead,protectedPackets | partial |
| 6.2 | Plaintext bulk records (optional capability `c2-bulk-plaintext-record`) | pal3-v0.6-plaintext-record-vectors.json | records,rejected,sendSideRejected,gate,streamRule | covered |
| 6.3 | Application Frames (`FRAME`, capability `frame.v1`) | pal3-v0.7-frame-vectors.json | seal,reassembly | covered |
| 7.1 | Payloads of the Operations Defined Here | pal3-v0.6-core-operations.json, pal3-v0.6-core-vectors.json | operations,servedByEmbeddingProduct,objects | covered |
| 8.1 | Domain-Separated Merkle Tree (256 KiB Blocks) | pal3-v0.6-primitive-vectors.json | merkle | covered |
| 8.1.1 | Chunk-Group Verification (optional) | pal3-v0.6-chunk-outboard-vectors.json | emptyFile,contents,rejected | covered |
| 8.2 | Signed Manifests, Rollback & Equivocation | pal3-v0.6-primitive-vectors.json, pal3-v0.6-core-vectors.json | manifestRevision,objects | covered |
| 8.3 | Private Encrypted Shares (Encrypt-Then-Merkle) | pal3-v0.6-private-share-vectors.json | fileKeys,blocks,file,rejected | covered |
| 8.4 | Swarm, Deduplication, Preview, Upload Queue & PEX | pal3-v0.6-swarm-vectors.json | sources,pieceResource | partial |
| 8.5 | Swarm Offloading (`swarm.v1`) | pal3-v0.6-swarm-vectors.json | redistribution,swarmPass,shareTicket,accessDecisions,busy,relayTree,capabilityNegotiation | covered |
| 9 | Capability Permissions Engine | pal3-v0.6-grant-vectors.json | objects,rejected | covered |
| 10 | Cross-Platform File-System Layer | pal3-v0.6-sas-vectors.json | quickDropSas,quickDropSasRejected | partial |
| 11.2 | Normative Hardening Invariants | pal3-v0.6-hardening-vectors.json, pal3-v0.6-enrollment-binding-vectors.json | uri,mlkem,reassembly,credit,ranges,callerBinding | partial |
| 11.3 | Device Enrollment and Revocation | pal3-v0.6-device-revocation-vectors.json, pal3-v0.6-enrollment-binding-vectors.json | certificates,certificatesRejected,statements,receiverSequence,operations,handshakeRevocationVersion,enrollment,receiverForms | covered |
| 11.4 | Sealing to an Identity and Its Devices | pal3-v0.6-multi-seal-vectors.json | sealedContent,sealedRejected,sealRejected,deviceLists,deviceListsRejected,receiverSequence,deviceSigned,deviceSignedRejected | covered |
| 12.1 | Comprehension-Bit TLV Tag Ranges | pal3-v0.5-vectors.json | comprehensionBits | covered |
| 12.2 | Extension Registry & Extension Signing (`PAL-EXT-SIG-V4`) | pal3-v0.6-extension-signing-vectors.json | trustedRoots,bundles,publisherCertificates,rejected | covered |
| 12.3 | Extension Isolation | pal3-v0.6-local-policy-vectors.json | analyzer,analyzerBundled,permissions | partial |
| 12.4 | Local Settings and Policy | pal3-v0.6-local-policy-vectors.json | scenarios | partial |
| 12.5 | Versioning and Compatibility | pal3-v0.6-registry-vectors.json | selection,acceptCheck | partial |
| 13.1 | Profile Object | pal3-v0.6-private-network-vectors.json | profile,profileWithoutNetworkId,rejected | covered |
| 13.2 | Signed Bytes | pal3-v0.6-private-network-vectors.json | profile,handover,rejected | covered |
| 13.3 | Handover | pal3-v0.6-private-network-vectors.json | handover,rejected | covered |
| 13.4 | Accepting a Profile | pal3-v0.6-private-network-accept-vectors.json | accept | covered |
| 13.5 | Behavior While a Profile Is Active | pal3-v0.6-private-network-accept-vectors.json | state,members,hosts,behaviors | covered |
| 13.6 | Edge Cases | pal3-v0.6-private-network-accept-vectors.json | accept | covered |
| 14.1 | Default Path and Transport | pal3-v0.6-transport-policy-vectors.json | pathPolicy,relayRole | covered |
| 14.2 | Introduction | pal3-v0.6-transport-policy-vectors.json | addressHandling,introduction | covered |
| 14.3 | Peer Exchange Without Addresses | pal3-v0.6-pex-vectors.json | receive,respond | covered |
| 14.4 | Address Records and Unlinkability | pal3-v0.6-transport-policy-vectors.json | records,signedRecordUse,rendezvous,unlinkability | covered |
| 14.5 | Identifiers | pal3-v0.6-identifier-vectors.json | peer,file,share,group,network | covered |
| 14.6 | Message Delivery | pal3-v0.6-transport-vectors.json | mailboxLocationKey,mailboxBlobV3,mailboxBlobV3AtLimit,mailboxBlobV3Rejected | partial |
| 14.10 | Sealed Relay Reservations and Multi-Hop Carried Sessions | pal3-v0.6-sealed-relay-vectors.json | relaySeal,relaySealRejected,relayMultihop,relayMultihopRejected | covered |
| 14.11 | Product SDK and Transport Boundaries | pal3-v0.6-transport-policy-vectors.json | importPaths,productSurfaces,peerIdentifiers,nativeCarriers,localControl | covered |
| 15.1 | Scope and Capability | pal3-v0.7-onion4-vectors.json | capability | partial |
| 15.2 | Constants | pal3-v0.7-onion4-vectors.json | constants,sizes | covered |
| 15.4 | Sealed Box v2 | pal3-v0.6-primitive-vectors.json | sealedBox | covered |
| 15.5 | Building and Relaying | pal3-v0.7-onion4-vectors.json | threeHop,twoHop,oneHop,fullCapacity,rejected | covered |
| 15.6 | Fragmentation | pal3-v0.7-onion4-vectors.json | fragmentation,rejected | covered |
| 16.2 | Wire Form | pal3-v0.7-envelope-vectors.json | positive,rejected | covered |
| 16.3 | Sealed Payloads | pal3-v0.7-envelope-vectors.json | positive,kemDerivation | covered |
| 16.4 | Receiver Order | pal3-v0.7-envelope-vectors.json | rejected | partial |
| 17.1 | Roles | - | - | none |
| 17.2 | Server Descriptor | - | - | none |
| 17.3 | Carriers | - | - | none |
| 17.5 | Server Obligations | - | - | none |
| 17.6 | Switching Between Peer-to-Peer and Client-Server | - | - | none |
| 18 | Unreliable Datagrams (`dgram.v1`) | - | - | none |
| 18.2 | Record | - | - | none |
| 18.5 | Rate and Authorization | - | - | none |
| 19.1 | Admins and Sequencer | - | - | none |
| 19.2 | Members | - | - | none |
| 19.3 | Commit | - | - | none |
| 19.4 | Message Keys | - | - | none |
| A.1 | Deterministic TLV Encoding | pal3-v0.5-vectors.json | tlv | covered |
| A.4 | C2 PAL-UDP Datagram and Frame Layout | pal3-v0.6-header-protection-vectors.json, pal3-v0.6-primitive-vectors.json, pal3-v0.6-reset-vectors.json | protectedPackets,cookie,statelessResetToken | covered |
| A.5 | Record Payloads and Signed Objects | pal3-v0.6-core-vectors.json, pal3-v0.6-grant-vectors.json, pal3-v0.6-extension-signing-vectors.json | objects,bundles,rejected | covered |
| A.6 | Protocol Version and Suite Registry | pal3-v0.6-registry-vectors.json | registry,selection,acceptCheck,capabilityEncoding,capabilityIntersection,registrationRejected | covered |

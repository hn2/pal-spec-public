# PAL/3 conformance kit: adapter protocol

`node bin/conformance.mjs --adapter "<command>"` starts `<command>` (through the shell) and runs the public vectors of
`test-vectors/v3` against it. The adapter is a small program, in any language, that maps each operation below to the
implementation under test. `conformance/reference-adapter.mjs` is a complete example on `cnsa2.mjs`.

## Wire

- One JSON object per line on the adapter's stdin: `{"id": <number>, "op": "<operation>", "input": { ... }}`.
- One JSON object per line on its stdout, with the same id: `{"id": <number>, "output": { ... }}` on success, or
  `{"id": <number>, "error": "<message>"}` when the implementation refuses the input. Other stdout lines are ignored; use
  stderr for logs.
- The first request is `hello` with an empty input. Answer `{"implementation": "<name>", "version": "<version>", "ops": [ ... ]}`.
  Operations not listed in `ops` are reported as skipped, never as passed.
- Byte strings are lowercase hexadecimal. Each case has 60 seconds.

## Operations

| Operation | Input | Output | Spec |
|---|---|---|---|
| `sha384` | `dataHex` | `digestHex` | §15.4, file id §14.5 |
| `merkle.root` | `dataHex` (the whole object) | `rootHex` | §8.1, share id §14.5 |
| `kem.publicKey` | `seedHex` (64-byte ML-KEM-1024 seed d‖z) | `publicKeyHex` | §15.4 |
| `sealedBox.open` | `recipientKemSeedHex`, `sealedHex`, `aadHex` | `plaintextHex`, or an error for a box that must be rejected | §15.4 |
| `identity.fromSeed` | `seedHex` (32-byte phrase seed) | `mldsa87PkHex`, `identityDigestHex` | §4.4 |
| `id.peer` | `mldsa87PkHex` | `idHex` | §14.5 |
| `id.group` | `creatorPeerIdHex`, `nonceHex`, `createdAtMs` | `idHex` | §14.5 |
| `id.network` | `adminIdentityDigestHex`, `nonceHex`, `createdAtMs` | `idHex` | §14.5 |
| `handshake.keySchedule` | `mlkemSeedHex` (initiator's ML-KEM seed), `helloHex`, `acceptClearHex` (ACCEPT without tag 0x000B), `identityPlaintextHex`, `epoch` | `sharedSecretHex`, `thHsHex`, `prkHsHex`, `kIdHex`, `encryptedIdentityHex`, `acceptHex`, `thHex`, `prk0Hex`, `exporterSecretHex`; an error when the HELLO is not a 2,048-byte HELLO or does not carry the seed's encapsulation key | §5.1, §5.2 |
| `record.keys` | `prkHex`, `epoch`, `channelId`, `direction` (`i2r` or `r2i`) | `keyHex`, `saltHex` | §5.2 |
| `record.seal` | `type`, `flags`, `epoch`, `streamId`, `seq`, `plaintextHex`, `keyHex`, `saltHex` | `wireHex` (20-byte header, AES-256-GCM body and tag) | §6.1 |
| `record.open` | `wireHex`, `keyHex`, `saltHex` | `plaintextHex`, or an error for a changed tag or header, or a length mismatch | §6.1 |
| `descriptor.validate` | `descriptor` (JSON object) | `normalized` (JSON object, compared with sorted keys), or an error for a descriptor that must be rejected | §17.2 |

## Report

The kit prints pass/fail/skip per operation, every failure with its case, the spec draft and the SHA-384 of the vector
files it used (`--json` for the same report as JSON). Exit code 0 means no case failed.

`--sign-seed-file <file>` (a 32-byte ML-DSA-87 seed as 64 hex characters) adds a `signature` field: ML-DSA-87 with context
`pal3-conformance-report-v1` over the report as JSON with sorted keys and without `signature`, plus the public key.
`--verify-report <file>` checks it (exit 0 when valid). The signature proves who published a report, not that the run was
honest; anyone can rerun the kit against the same adapter.

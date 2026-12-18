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

## Report

The kit prints pass/fail/skip per operation, every failure with its case, the spec draft and the SHA-384 of the vector
files it used (`--json` for the same report as JSON). Exit code 0 means no case failed.

Not covered yet: handshake known answers (HELLO/ACCEPT/FINISH), records and the server descriptor (tracked in
hn2/pal-spec#216).

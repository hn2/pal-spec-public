# EXT-SIG v4: Palexplorer extension signatures

Status: normative for Palexplorer, palexplorer-server (marketplace) and palexplorer-extensions (signing CLI). Reference implementation: `@hn2/ext-signing` (hn2/pal-core `packages/ext-signing`). Vectors: `test-vectors/ext/ext-sig-v4-vectors.json`.

This is the application-level signature of an extension package. It is not the PAL/3 in-protocol extension bundle of PAL3-PROTOCOL §12.2.

There is exactly one version. A verifier MUST reject anything else, including the retired `0x03` hybrid (Ed25519 + ML-DSA-65), Ed25519-only and SHA-256 forms.

## 1. Primitives

- SHA-384 (FIPS 180-4). ML-DSA-87 (FIPS 204, pure mode, with context string).
- Secret key: 32-byte ML-DSA-87 seed. Public key: 2592 bytes, written as lowercase hex.
- Key pin: lowercase hex of SHA-384(public key). Used by revocation lists and server allow-lists.

## 2. Signed object

Fields: `name` (non-empty UTF-8 string), `version` (non-empty UTF-8 string), `bundleHash` (96 lowercase hex characters, a SHA-384 digest; section 4).

```
canonical = ascii("PAL-EXT-SIG-V3-MARKETPLACE\n")
          || u32be(len(name))       || utf8(name)
          || u32be(len(version))    || utf8(version)
          || u32be(len(bundleHash)) || ascii(bundleHash)
transcript = ascii("pal3-ext-sig-v3") || SHA-384(canonical)
signature  = 0x04 || ML-DSA-87.Sign(seed, transcript, ctx = "pal3-ext-sig-v4")     ; 1 + 4627 = 4628 bytes
```

`len(x)` is the number of bytes of the UTF-8 encoding of `x`. The header and prefix keep their historic spelling; the version byte and context identify v4.

Encodings: raw bytes in the file `extension.sig`; lowercase hex (or base64) in the marketplace field `signatureV3`. A verifier MUST reject a signature whose length is not 4628 or whose first byte is not `0x04`.

## 3. Extension directory

`extension.json` carries `"sigVersion": 4` and `"signerDsaPublicKey": "<hex>"` and is itself covered by the digest. `name` and `version` of the signed object are those of `extension.json`; `bundleHash` is the directory digest. The signature is stored in `extension.sig`.

Trust: the signer key is a team key compiled into the verifier, or a publisher key named by a valid publisher certificate (section 5) in `extension.json` field `publisherCert`. A signer key whose pin is in the revocation list (section 6) is rejected.

## 4. bundleHash

Directory digest. Every regular file under the directory is covered, recursively, except the root `extension.sig` and regular files named `.DS_Store` or `Thumbs.db` (any depth). Nothing else can be excluded: `node_modules`, `.git`, other `.sig` files and dot files are covered. A symbolic link, a special file (FIFO, socket, device), a `..` path segment, or two paths equal ignoring case is an error. Limits: 10000 files, one file at most 100 MiB, all files at most 500 MiB. Paths are relative, `/`-separated UTF-8, sorted by their UTF-8 bytes.

```
H = SHA-384 over:
  ascii("PAL-EXT-BUNDLE-V4\n") || u32be(count)
  || for each path: utf8(path) || 0x0a
  || 0x00
  || for each file: utf8(path) || 0x00 || u64be(len) || bytes || 0x00
bundleHash = hex(H)
```

Archive digest (marketplace upload, `.tar.gz`): `bundleHash = hex(SHA-384(archive bytes))`.

## 5. Publisher certificate v4

```
body = { allowedExtensions: [..sorted], allowedPermissions: [..sorted], expiresAt, issuedAt,
         publisherDsaPublicKey: <hex>, publisherId, v: 4 }
signed bytes = utf8("PAL-EXT-PUBCERT-V4\n" || canonical JSON(body))   ; keys sorted, no whitespace
signature    = ML-DSA-87.Sign(team seed, signed bytes, ctx = "pal3-ext-cert-v4"), lowercase hex
certificate  = body + { signature }
```

Valid when: a verified revocation list is available; signed by a team key that is not revoked; the publisher key is not revoked and equals `extension.json` `signerDsaPublicKey`; `issuedAt < expiresAt`, `issuedAt` not more than 5 minutes ahead of the verifier's clock and the clock before `expiresAt` (a self-declared signing time is never used); `name` matches an `allowedExtensions` pattern and `permissions`, when present, is an array of strings each matching an `allowedPermissions` pattern (`*`, prefix `abc*`, or exact). An empty list allows nothing.

## 6. Revocation list v4

```
list = { v: 4, issuedAt, revoked: [key pin, ..sorted] }
signed bytes = utf8("PAL-EXT-REVOKED-V4\n" || canonical JSON(list))
signature    = ML-DSA-87.Sign(root seed, signed bytes, ctx = "pal3-ext-revoke-v4"), lowercase hex
```

A list that is malformed or not signed by the root key MUST be treated as tampered: the verifier then refuses publisher certificates.

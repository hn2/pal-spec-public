// Shared by the generators of the signed-object vector files (core, swarm, grant, extension signing, device revocation,
// enrollment binding, multi-seal; hn2/pal-spec#119). Builds on bin/cnsa2-reference.mjs, so every signature and
// encapsulation is deterministic and checked with @hn2/protocol/crypto.
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadCnsa2, palCoreArg } from './cnsa2-reference.mjs';

export const NOW = 1762560000000;
export const DAY = 86_400_000;

export async function init(usage, scriptUrl, defaultFile) {
  const { palCore, out, opt } = palCoreArg(usage);
  const ref = await loadCnsa2(palCore);
  const tlv = await ref.lib('pal3/tlv.js');
  const c = ref.crypto;
  const hex = ref.hex;
  const outFile = out || (defaultFile ? resolve(dirname(fileURLToPath(scriptUrl)), '../test-vectors/v3', defaultFile) : null);

  const message = (prefix, body) => Buffer.concat([Buffer.from(prefix, 'ascii'), c.hash(body)]);
  const signBody = (seed, prefix, body, context = prefix) => ref.sign(message(prefix, body), seed, context);
  const person = (label) => {
    const i = ref.identity(label);
    return { pk: i.signing.publicKey, seed: i.signing.secretKey, digest: i.identityDigest, kemPk: i.kem.publicKey, kemSeed: i.kem.secretKey };
  };
  const device = (label) => { const k = ref.signKeyPair(`device-${label}`); return { pk: k.publicKey, seed: k.secretKey }; };
  const kem = (label) => { const k = ref.kemKeyPair(label); return { pk: k.publicKey, seed: k.secretKey }; };
  const fill = (label, n) => ref.seed(`fill-${label}`, n);

  // A signed object of A.5 item 4 as a vector entry: msg = ascii(domain) || SHA-384(body), ML-DSA-87 with `dsaContext`.
  function signedEntry({ name, description, domain, dsaContext = domain, body, signer, ...extra }) {
    return { name, description, domain, dsaContext, signer: { pkHex: hex(signer.pk) }, bodyHex: hex(body), sigMldsa87Hex: hex(signBody(signer.seed, domain, body, dsaContext)), ...extra };
  }
  const envelope = (body, sig) => tlv.encodeValue({ body, sigMldsa87: sig }, 1 << 24);

  function writeJson(doc, file = outFile) {
    if (!file) throw new Error('--out is required');
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, `${JSON.stringify(doc, null, 2)}\n`);
    console.log(`wrote ${file}`);
  }

  return { ref, c, hex, tlv, opt, out, outFile, message, signBody, person, device, kem, fill, signedEntry, envelope, writeJson, ...tlv };
}

export const flipLast = (buf) => { const b = Buffer.from(buf); b[b.length - 1] ^= 0x01; return b; };
export const flipAt = (buf, i) => { const b = Buffer.from(buf); b[i] ^= 0x01; return b; };

// Shared by the Draft 0.7.0 generators of the handshake vector files: hex, the TLV layout of spec A.1, JSON output.
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const vectorDir = resolve(dirname(fileURLToPath(import.meta.url)), '../test-vectors/v3');
export const hex = (b) => Buffer.from(b).toString('hex');
export const unhex = (h) => Buffer.from(h, 'hex');
export const ascii = (s) => Buffer.from(s, 'ascii');
export const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
export const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };

// A.1: entries of [tag, value] in strictly ascending tag order, each tag u16be, length u32be, value.
export function tlv(entries) {
  let previous = -1;
  return Buffer.concat(entries.flatMap(([tag, value]) => {
    if (tag <= previous) throw new Error('TLV tags must be strictly ascending');
    previous = tag;
    const v = Buffer.from(value);
    const header = Buffer.alloc(6);
    header.writeUInt16BE(tag, 0);
    header.writeUInt32BE(v.length, 2);
    return [header, v];
  }));
}

export function tlvMap(buffer) {
  const fields = new Map();
  for (let offset = 0; offset < buffer.length;) {
    const tag = buffer.readUInt16BE(offset);
    const length = buffer.readUInt32BE(offset + 2);
    fields.set(tag, buffer.subarray(offset + 6, offset + 6 + length));
    offset += 6 + length;
  }
  return fields;
}

export function writeVector(file, doc) {
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, `${JSON.stringify(doc, null, 2)}\n`);
  console.log(`wrote ${file}`);
}

// 5.1 (Draft 0.7.8): a HELLO TLV is exactly 2,048 bytes; tag 0x000F (zero bytes) is the last tag and fills it up.
export const HELLO_SIZE = 2048;
export function paddedHello(entries) {
  const unpadded = tlv(entries).length + 6;
  if (unpadded > HELLO_SIZE) throw new Error('HELLO is larger than 2,048 bytes');
  return tlv([...entries, [0x000f, Buffer.alloc(HELLO_SIZE - unpadded)]]);
}

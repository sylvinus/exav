// A ZIP written here byte by byte, read by the module as built
// (`wasm-pack build`) through each way in: its own bytes, `unpack`, a reader.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { beforeAll, describe, it, expect } from 'vitest';

// @ts-expect-error the facade is plain JS beside its own declarations
import init, { Archive, detectFormat, unpack } from '../js/index.js';

const here = path.dirname(fileURLToPath(import.meta.url));

beforeAll(async () => {
  await init({ module_or_path: fs.readFileSync(path.join(here, '..', 'pkg', 'exav_unpack_wasm_bg.wasm')) });
});

function crc32(bytes: Uint8Array): number {
  let crc = 0xFFFFFFFF;
  for (let i = 0; i < bytes.length; i++) {
    crc ^= bytes[i];
    for (let j = 0; j < 8; j++) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xEDB88320 : 0);
    }
  }
  return (crc ^ 0xFFFFFFFF) >>> 0;
}

function buildTinyZip(entries: Array<{ name: string; data: string | Uint8Array }>): Uint8Array {
  const localHeaders: Array<{ buf: ArrayBuffer; data: Uint8Array }> = [];
  const centralHeaders: ArrayBuffer[] = [];
  let offset = 0;
  const encoder = new TextEncoder();

  for (const entry of entries) {
    const nameBytes = encoder.encode(entry.name);
    const dataBytes = entry.data instanceof Uint8Array ? entry.data : encoder.encode(entry.data || '');
    const compMethod = 0;

    // Local file header
    const lh = new ArrayBuffer(30 + nameBytes.length);
    const lv = new DataView(lh);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(6, 0, true);
    lv.setUint16(8, compMethod, true);
    lv.setUint16(10, 0, true);
    lv.setUint16(12, 0, true);
    lv.setUint32(14, crc32(dataBytes), true);
    lv.setUint32(18, dataBytes.length, true);
    lv.setUint32(22, dataBytes.length, true);
    lv.setUint16(26, nameBytes.length, true);
    lv.setUint16(28, 0, true);
    new Uint8Array(lh).set(nameBytes, 30);
    localHeaders.push({ buf: lh, data: dataBytes });

    // Central directory header
    const ch = new ArrayBuffer(46 + nameBytes.length);
    const cv = new DataView(ch);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, 0, true);
    cv.setUint16(10, compMethod, true);
    cv.setUint16(12, 0, true);
    cv.setUint16(14, 0, true);
    cv.setUint32(16, crc32(dataBytes), true);
    cv.setUint32(20, dataBytes.length, true);
    cv.setUint32(24, dataBytes.length, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint16(30, 0, true);
    cv.setUint16(32, 0, true);
    cv.setUint16(34, 0, true);
    cv.setUint16(36, 0, true);
    cv.setUint32(38, 0, true);
    cv.setUint32(42, offset, true);
    new Uint8Array(ch).set(nameBytes, 46);
    centralHeaders.push(ch);

    offset += 30 + nameBytes.length + dataBytes.length;
  }

  const cdOffset = offset;
  let cdSize = 0;
  for (const ch of centralHeaders) cdSize += ch.byteLength;

  const eocd = new ArrayBuffer(22);
  const ev = new DataView(eocd);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(4, 0, true);
  ev.setUint16(6, 0, true);
  ev.setUint16(8, entries.length, true);
  ev.setUint16(10, entries.length, true);
  ev.setUint32(12, cdSize, true);
  ev.setUint32(16, cdOffset, true);
  ev.setUint16(20, 0, true);

  let totalSize = 0;
  for (const h of localHeaders) totalSize += h.buf.byteLength + h.data.length;
  for (const ch of centralHeaders) totalSize += ch.byteLength;
  totalSize += 22;

  const result = new Uint8Array(totalSize);
  let pos = 0;
  for (const h of localHeaders) {
    result.set(new Uint8Array(h.buf), pos);
    pos += h.buf.byteLength;
    result.set(h.data, pos);
    pos += h.data.length;
  }
  for (const ch of centralHeaders) {
    result.set(new Uint8Array(ch), pos);
    pos += ch.byteLength;
  }
  result.set(new Uint8Array(eocd), pos);
  return result;
}

describe('crc32', () => {
  it('computes correct CRC32 for "hello world"', () => {
    const data = new TextEncoder().encode('hello world');
    expect(crc32(data)).toBe(0x0d4a1185);
  });

  it('returns 0 for empty input', () => {
    expect(crc32(new Uint8Array(0))).toBe(0);
  });
});

describe('a ZIP of stored members', () => {
  const zip = () =>
    buildTinyZip([
      { name: 'a.txt', data: 'aaa' },
      { name: 'dir/é.bin', data: new Uint8Array([0, 255, 1]) },
    ]);
  const contents = [
    ['a.txt', [97, 97, 97], ''],
    ['dir/é.bin', [0, 255, 1], ''],
  ];
  const read = (entries: { name: string; bytes: Uint8Array; unsupported: string }[]) => entries.map((e) => [e.name, [...e.bytes], e.unsupported]);

  it('is detected, and other bytes are not', () => {
    expect(detectFormat(zip())).toBe('Zip');
    expect(detectFormat(new TextEncoder().encode('plain text'))).toBeUndefined();
  });

  it('is unpacked whole', async () => {
    expect(read(await unpack(zip()))).toEqual(contents);
  });

  it('is listed and extracted, from its bytes and through a reader', async () => {
    const bytes = zip();
    const reader = { size: bytes.length, read: (offset: number, length: number) => bytes.slice(offset, offset + length) };
    for (const source of [bytes, bytes.slice().buffer, reader]) {
      const archive = await Archive.open(source);
      expect(archive.format()).toBe('Zip');
      expect((await archive.list()).map((m: { index: number; name: string; uncompressedSize: number }) => [m.index, m.name, m.uncompressedSize])).toEqual([
        [0, 'a.txt', 3],
        [1, 'dir/é.bin', 3],
      ]);
      expect(read([await archive.extract(1)])).toEqual([contents[1]]);
      expect(read(await archive.extractAll())).toEqual(contents);
      await archive.close();
      await expect(archive.list()).rejects.toThrow('closed');
    }
  });
});

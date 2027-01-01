// What `limits` takes, on the module as built (`wasm-pack build`).
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { beforeAll, expect, it } from 'vitest';

// @ts-expect-error the facade is plain JS beside its own declarations
import init, { Archive, unpack } from '../js/index.js';

const here = path.dirname(fileURLToPath(import.meta.url));

beforeAll(async () => {
  await init({ module_or_path: fs.readFileSync(path.join(here, '..', 'pkg', 'exav_unpack_wasm_bg.wasm')) });
});

/** An `ar` archive of three files. */
function ar(): Uint8Array {
  const file = (name: string) => `${`${name}/`.padEnd(16)}${'0'.padEnd(12)}${'0'.padEnd(6)}${'0'.padEnd(6)}${'644'.padEnd(8)}${'2'.padEnd(10)}\`\n${name}`;
  return new TextEncoder().encode(`!<arch>\n${file('f1')}${file('f2')}${file('f3')}`);
}

const members = async (limits: unknown) => (await unpack(ar(), undefined, limits)).filter((e: { unsupported: string }) => !e.unsupported).length;

it('keeps the default for a missing key and takes Infinity for no limit', async () => {
  expect(await members({ maxMembers: undefined, maxExtractedBytes: null })).toBe(3);
  expect(await members({ maxExtractedBytes: 0 })).toBe(0);
  expect(await members({ maxExtractedBytes: Infinity, maxMembers: Infinity })).toBe(3);
});

it('refuses a value or a key that makes no sense, naming it', async () => {
  const wrong: [string, unknown][] = [
    ['maxMembers', -1],
    ['maxMembers', 1.5],
    ['maxBufferBytes', NaN],
    ['maxRecursion', '4'],
    ['maxRecursion', Infinity],
    ['maxScannedBytes', -Infinity],
    ['allowedFormats', 'Zip'],
    ['maxMember', 1],
  ];
  for (const [key, value] of wrong) {
    await expect(Archive.open(ar(), { [key]: value })).rejects.toThrow(`limits.${key}`);
  }
  await expect(Archive.open(ar(), 5)).rejects.toThrow('limits');
});

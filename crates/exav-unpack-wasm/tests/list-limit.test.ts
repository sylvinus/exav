// A list a limit cut short, on the module as built (`wasm-pack build`): its
// last entry has a member's fields and says why, and opening it is refused
// rather than answered with another member.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { beforeAll, expect, it } from 'vitest';

// @ts-expect-error the facade is plain JS beside its own declarations
import init, { Archive } from '../js/index.js';

const here = path.dirname(fileURLToPath(import.meta.url));

beforeAll(async () => {
  await init({ module_or_path: fs.readFileSync(path.join(here, '..', 'pkg', 'exav_unpack_wasm_bg.wasm')) });
});

/** An `ar` archive of three files. */
function ar(): Uint8Array {
  const file = (name: string) => `${`${name}/`.padEnd(16)}${'0'.padEnd(12)}${'0'.padEnd(6)}${'0'.padEnd(6)}${'644'.padEnd(8)}${'2'.padEnd(10)}\`\n${name}`;
  return new TextEncoder().encode(`!<arch>\n${file('f1')}${file('f2')}${file('f3')}`);
}

it('ends with an entry of its own index, which cannot be extracted', async () => {
  const archive = await Archive.open(ar(), { maxMembers: 2 });
  const list = await archive.list();
  expect(list.map((m: { index: number }) => m.index)).toEqual([0, 1, 2]);
  expect(list[2]).toMatchObject({ uncompressedSize: -1, encrypted: false, synthetic: false, unsupported: expect.stringContaining('2') });
  await expect(archive.extract(list[2].index)).rejects.toBeTruthy();
});

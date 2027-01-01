// A trap of the module in the page, then the next archives in a Worker. Both
// are the module as built (`wasm-pack build`): the page's in this realm, the
// Worker's in a thread running js/worker.js.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Worker as Thread } from 'node:worker_threads';

import { afterEach, expect, it, vi } from 'vitest';

const here = path.dirname(fileURLToPath(import.meta.url));
const workerScript = new URL('../js/worker.js', import.meta.url).href;

// What a browser's module Worker gives the script: `self`, and a `fetch` that
// reads the .wasm beside it.
const BOOT = `
  const { parentPort, workerData } = require('node:worker_threads');
  const fs = require('node:fs');
  globalThis.self = { postMessage: (data) => parentPort.postMessage(data) };
  globalThis.fetch = async (url) =>
    new Response(fs.readFileSync(new URL(url)), { headers: { 'Content-Type': 'application/wasm' } });
  import(workerData).then(() => parentPort.on('message', (data) => self.onmessage({ data })));
`;

class ThreadWorker {
  static made: ThreadWorker[] = [];
  onmessage: ((e: { data: unknown }) => void) | null = null;
  onerror: ((e: { message: string }) => void) | null = null;
  posted: { op: string }[] = [];
  #thread = new Thread(BOOT, { eval: true, workerData: workerScript });
  constructor() {
    ThreadWorker.made.push(this);
    this.#thread.on('message', (data) => this.onmessage?.({ data }));
    this.#thread.on('error', (e) => this.onerror?.({ message: e.message }));
  }
  postMessage(data: { op: string }, transfer: ArrayBuffer[]) {
    this.posted.push(data);
    this.#thread.postMessage(data, transfer);
  }
  terminate() {
    void this.#thread.terminate();
  }
}

afterEach(() => {
  ThreadWorker.made.forEach((w) => w.terminate());
  ThreadWorker.made = [];
  vi.unstubAllGlobals();
});

/** The facade on a module of its own. */
async function page(worker: unknown = ThreadWorker) {
  vi.stubGlobal('Worker', worker);
  vi.resetModules();
  const facade = await import('../js/index.js');
  await facade.default({ module_or_path: fs.readFileSync(path.join(here, '..', 'pkg', 'exav_unpack_wasm_bg.wasm')) });
  return facade;
}

/** A ZIP of one stored member, `a` holding "hi". */
function zip(): Uint8Array {
  const hex =
    '504b03040a00000000000000215aac2a93d802000000020000000100000061' +
    '6869' +
    '504b01020a000a00000000000000215aac2a93d8020000000200000001000000000000000000000000000000000061' +
    '504b050600000000010001002f000000210000000000';
  return new Uint8Array(Buffer.from(hex, 'hex'));
}

/**
 * A trap in the module itself: an allocation of 2 GiB, more than wasm32 can
 * name, aborts it. The zeroed array is never written, so costs no memory here.
 */
const tooBig = () => new Uint8Array(2 ** 31);

const trap = async ({ unpack }: Awaited<ReturnType<typeof page>>) =>
  await expect(unpack(tooBig())).rejects.toThrow('trapped on this archive');

const text = (b: Uint8Array) => new TextDecoder().decode(b);

it('reads the next archives in a Worker, from a copy of the caller’s bytes', async () => {
  const facade = await page();
  const { Archive, unpack } = facade;
  const before = await Archive.open(zip());
  const closing = await Archive.open(zip());
  expect(ThreadWorker.made).toHaveLength(0);
  await trap(facade);

  // A view into a larger buffer: what is around it stays out of the copy.
  const around = new Uint8Array(zip().length + 8);
  around.set(zip(), 4);
  const bytes = around.subarray(4, 4 + zip().length);
  const next = await Archive.open(bytes);
  expect(ThreadWorker.made).toHaveLength(1);
  expect((ThreadWorker.made[0]!.posted[0] as any).args.source.buffer.byteLength).toBe(0); // transferred
  expect(bytes).toEqual(zip());
  expect(text((await next.extract(0)).bytes)).toBe('hi');
  await next.close();

  const whole = bytes.slice().buffer;
  expect(text((await unpack(whole))[0]!.bytes)).toBe('hi');
  expect(whole.byteLength).toBe(bytes.length);
  expect(text((await unpack(bytes))[0]!.bytes)).toBe('hi');
  expect(bytes).toEqual(zip());

  await expect(before.list()).rejects.toThrow('reopen this archive');
  await expect(before.extract(0)).rejects.toThrow('reopen this archive');
  await expect(closing.close()).resolves.toBeUndefined();
});

it('refuses what only the page could run', async () => {
  const facade = await page();
  await trap(facade);
  for (const [name, run] of [
    ['detectFormat', () => facade.detectFormat(zip())],
    ['joinVolumes', () => facade.joinVolumes([])],
    ['isVolumePart', () => facade.isVolumePart('a.001')],
    ['volumeSet', () => facade.volumeSet('a.001', [])],
    ['joinSet', () => facade.joinSet('split', [])],
    ['zipTail', () => facade.zipTail(zip(), 100)],
  ] as const) {
    expect(run).toThrow(`${name} only runs in the page`);
  }
  const reader = { size: zip().length, read: (o: number, n: number) => zip().subarray(o, o + n) };
  await expect(facade.Archive.open(reader)).rejects.toThrow('reload the page to use a reader');
  expect(ThreadWorker.made).toHaveLength(0);
});

it('a trap in a synchronous function or in open counts too', async () => {
  for (const crash of [
    (f: Awaited<ReturnType<typeof page>>) => expect(() => f.detectFormat(tooBig())).toThrow('trapped'),
    (f: Awaited<ReturnType<typeof page>>) => expect(f.Archive.open(tooBig())).rejects.toThrow('trapped'),
  ]) {
    ThreadWorker.made.forEach((w) => w.terminate());
    ThreadWorker.made = [];
    const facade = await page();
    await crash(facade);
    expect((await facade.Archive.open(zip())).format()).toBe('Zip');
    expect(ThreadWorker.made).toHaveLength(1);
  }
});

it('says so where no Worker can be made', async () => {
  const forbidden = class {
    constructor() {
      throw new Error('Refused to create a worker');
    }
  };
  for (const worker of [null, forbidden]) {
    const facade = await page(worker);
    await trap(facade);
    const why = /trapped earlier in this page.*no archive worker can be made here/;
    await expect(facade.Archive.open(zip())).rejects.toThrow(why);
    await expect(facade.unpack(zip())).rejects.toThrow(why);
  }
});

/** A Worker the browser refuses after making it: an `error` event, no message. */
class Refused {
  onmessage: ((e: { data: unknown }) => void) | null = null;
  onerror: ((e: { message?: string }) => void) | null = null;
  postMessage() {
    queueMicrotask(() => this.onerror?.({}));
  }
  terminate() {}
}

it('a Worker that fails to start is not called a trap', async () => {
  const facade = await page(Refused);
  await expect(facade.Archive.open(new Blob([zip()]))).rejects.toThrow(/^the archive worker failed to start/);
  await trap(facade);
  await expect(facade.Archive.open(zip())).rejects.toThrow(/trapped earlier.*failed to start/);
});

it('a caller’s Worker that was stopped is not posted to again', async () => {
  const facade = await page();
  const own = new Refused();
  await expect(facade.Archive.open(new Blob([zip()]), undefined, { worker: own as any })).rejects.toThrow('failed to start');
  await expect(facade.Archive.open(new Blob([zip()]), undefined, { worker: own as any })).rejects.toThrow('pass a new Worker');
});

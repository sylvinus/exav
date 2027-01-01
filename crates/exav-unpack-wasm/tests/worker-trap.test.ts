// A decoder trap in the archive Worker, with js/worker.js run as it is on a
// module that traps: the page's request fails with the reason, and the next
// archive opens in another Worker.
import { afterEach, expect, it, vi } from 'vitest';

class FakeArchive {
  static open() {
    return new FakeArchive();
  }
  format() {
    return 'Zip';
  }
  list(passwords?: string[]) {
    if (passwords?.[0] === 'trap') throw new WebAssembly.RuntimeError('unreachable');
    if (passwords?.[0] === 'stack') throw new RangeError('Maximum call stack size exceeded');
    if (passwords?.[0] === 'error') throw 'no password';
    return [{ name: 'a' }];
  }
  free() {}
}

/** How many loads of the module fail before one works. */
const load = vi.hoisted(() => ({ failures: 0 }));

vi.mock('../pkg/exav_unpack_wasm.js', () => ({
  default: async () => {
    if (load.failures-- > 0) throw new Error('the module did not load');
  },
  Archive: FakeArchive,
  unpack: () => [],
  detectFormat: () => 'Zip',
  joinVolumes: () => [],
  isVolumePart: () => false,
  volumeSet: () => null,
  joinSet: () => [],
}));

/** js/worker.js in this realm: one copy of the script for each Worker made. */
class LocalWorker {
  static made: LocalWorker[] = [];
  terminated = false;
  onmessage: ((e: { data: unknown }) => void) | null = null;
  onerror: ((e: { message: string }) => void) | null = null;
  #script: Promise<(e: { data: unknown }) => void>;

  constructor() {
    LocalWorker.made.push(this);
    const self = {
      postMessage: (data: unknown) => queueMicrotask(() => this.terminated || this.onmessage?.({ data })),
      onmessage: null as unknown,
    };
    this.#script = (async () => {
      vi.stubGlobal('self', self);
      vi.resetModules();
      // @ts-expect-error plain JS
      await import('../js/worker.js');
      return self.onmessage as (e: { data: unknown }) => void;
    })();
  }
  postMessage(data: unknown) {
    void this.#script.then((run) => run({ data }));
  }
  terminate() {
    this.terminated = true;
  }
}

afterEach(() => {
  vi.unstubAllGlobals();
  LocalWorker.made = [];
});

async function facade() {
  vi.stubGlobal('Worker', LocalWorker);
  vi.resetModules();
  return await import('../js/index.js');
}

it.each(['trap', 'stack'])('a %s replaces the Worker, and the old archive says so', async (how) => {
  const { Archive } = await facade();
  const archive = await Archive.open(new Blob(['x']));
  await expect(archive.list([how])).rejects.toThrow('trapped in the archive worker');
  expect(LocalWorker.made[0]!.terminated).toBe(true);
  await expect(archive.list()).rejects.toThrow('replaced');
  const next = await Archive.open(new Blob(['x']));
  expect(await next.list()).toHaveLength(1);
  expect(LocalWorker.made).toHaveLength(2);
});

it('an archive whose Worker was replaced still closes', async () => {
  const { Archive } = await facade();
  const archive = await Archive.open(new Blob(['x']));
  await expect(archive.list(['trap'])).rejects.toThrow('trapped');
  const closed = archive.close().then(() => 'closed');
  expect(await Promise.race([closed, new Promise((resolve) => setTimeout(resolve, 200, 'waiting'))])).toBe('closed');
});

it('an archive closes though the Worker traps before it answers', async () => {
  const { Archive } = await facade();
  const [one, two] = [await Archive.open(new Blob(['x'])), await Archive.open(new Blob(['x']))];
  const listed = one.list(['trap']);
  const closed = two.close();
  await expect(listed).rejects.toThrow('trapped');
  await expect(closed).resolves.toBeUndefined();
});

it('an archive in the page closes after a trap without calling into the module', async () => {
  const free = vi.spyOn(FakeArchive.prototype, 'free');
  const { Archive } = await facade();
  const [one, other] = [await Archive.open(new Uint8Array(1)), await Archive.open(new Uint8Array(1))];
  await expect(one.list(['trap'])).rejects.toThrow('trapped on this archive');
  await one.close();
  await other.close();
  expect(free).not.toHaveBeenCalled();
  free.mockRestore();
});

it.each([
  // The Worker loads it as it starts, and again for the first request.
  ['in the Worker', 2, () => new Blob(['x'])],
  ['in the page', 1, () => new Uint8Array(1)],
])('a module that did not load is loaded again by the next archive, %s', async (_, failures, source) => {
  const { Archive } = await facade();
  load.failures = failures;
  await expect(Archive.open(source())).rejects.toThrow('did not load');
  expect((await Archive.open(source())).format()).toBe('Zip');
});

it('an ordinary error leaves the Worker as it is', async () => {
  const { Archive } = await facade();
  const archive = await Archive.open(new Blob(['x']));
  await expect(archive.list(['error'])).rejects.toThrow('no password');
  expect(await archive.list()).toHaveLength(1);
  expect(LocalWorker.made).toHaveLength(1);
});

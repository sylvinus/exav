/** An observable value. Controllers are stores so that any UI can follow them. */
export interface Store<T> {
  get(): T;
  /** Called on every change. Returns the unsubscribe function. */
  subscribe(listener: (value: T) => void): () => void;
}

export interface WritableStore<T> extends Store<T> {
  set(value: T): void;
  update(change: (value: T) => T): void;
}

/** An error that must not stop its caller, left uncaught: `reportError` where there is one, else thrown from a microtask. */
function report(error: unknown): void {
  if (typeof reportError === "function") reportError(error);
  else
    queueMicrotask(() => {
      throw error;
    });
}

/**
 * A store holding `initial`. `set` notifies only when the value changes
 * (`Object.is`). A listener that throws is reported (uncaught, not passed to
 * `set`): the listeners after it are called and `set` returns as usual.
 */
export function writable<T>(initial: T): WritableStore<T> {
  let value = initial;
  const listeners = new Set<(value: T) => void>();
  const set = (next: T) => {
    if (Object.is(next, value)) return;
    value = next;
    for (const listener of [...listeners]) {
      try {
        listener(value);
      } catch (error) {
        report(error);
      }
    }
  };
  return {
    get: () => value,
    subscribe(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    set,
    update: (change) => set(change(value)),
  };
}

/**
 * `source`, kept up to date only while it is wanted. `start` runs when the
 * first listener arrives and returns the `stop` that runs when the last one
 * leaves. `get` with no listener runs `once` first, to bring `source` up to
 * date for that read. Work that cannot finish inside `once` (it is async)
 * shows in `source` later: the next `get` has it.
 */
export function onDemand<T>(source: Store<T>, work: { start(): () => void; once(): void }): Store<T> {
  let listeners = 0;
  let stop: (() => void) | null = null;
  return {
    get() {
      if (listeners === 0) work.once();
      return source.get();
    },
    subscribe(listener) {
      if (listeners++ === 0) stop = work.start();
      const unsubscribe = source.subscribe(listener);
      let left = false;
      return () => {
        if (left) return;
        left = true;
        unsubscribe();
        if (--listeners === 0) {
          const end = stop;
          stop = null;
          end?.();
        }
      };
    },
  };
}

/**
 * A store derived from another, recomputed when its source changes, and
 * only then: `get` returns the same value until it does, which React's
 * `useSyncExternalStore` requires of a snapshot.
 */
export function derived<A, B>(source: Store<A>, map: (value: A) => B): Store<B> {
  let last: { from: A; to: B } | null = null;
  const get = () => {
    const from = source.get();
    if (!last || !Object.is(last.from, from)) last = { from, to: map(from) };
    return last.to;
  };
  return {
    get,
    subscribe: (listener) => source.subscribe(() => listener(get())),
  };
}

/**
 * What a frame may send the host: the work its messages cost in any second.
 * The time a message costs is in its objects (a long string is cheap), so
 * `scan` weighs those and, far less, the bytes.
 */
import { scan, type FrameLimits, type Scan } from "./protocol.js";

/** The length of the window the work is counted in, in milliseconds. */
const WINDOW_MS = 1000;

export interface Admitted {
  scanned: Scan;
  /** Why the session must end, naming the option that was reached, or null. */
  refusal: string | null;
}

export interface Budget {
  /** Weighs one message the frame sent, and counts it in the second it arrived. */
  admit(data: unknown): Admitted;
}

/** A budget for one frame, over its `limits` (0: none); `now` in milliseconds. */
export function createBudget(limits: FrameLimits, now: () => number = () => performance.now()): Budget {
  const max = limits.maxWorkPerSecond || Infinity;
  /** The messages of the last second: when each arrived and its work; `head` is the oldest still in the window. */
  const times: number[] = [];
  const costs: number[] = [];
  let head = 0;
  let work = 0;
  return {
    admit(data) {
      const t = now();
      while (head < times.length && t - times[head]! >= WINDOW_MS) work -= costs[head++]!;
      // The oldest ones are dropped in bulk, so that the lists do not grow with the messages.
      if (head >= 1024 && head * 2 >= times.length) {
        times.splice(0, head);
        costs.splice(0, head);
        head = 0;
      }
      // Weighed against what is left of the second.
      const scanned = scan(data, max - work);
      if (scanned.foreign !== null) return { scanned, refusal: `a message holding a ${scanned.foreign}, which the protocol never sends` };
      if (scanned.over) return { scanned, refusal: `more than ${max} units of work in the messages of a second (maxWorkPerSecond)` };
      times.push(t);
      costs.push(scanned.work);
      work += scanned.work;
      return { scanned, refusal: null };
    },
  };
}

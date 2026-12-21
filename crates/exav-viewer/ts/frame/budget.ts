/**
 * What a frame may send the host: the size of one message and how many go
 * through in a second. The time a message costs is in its objects (a long
 * string is cheap), so `scan` counts those, and apart from them the bytes.
 */
import { scan, type FrameLimits, type Scan } from "./protocol.js";

/** The length of the window the rates are counted in, in milliseconds. */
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
  const { maxMessageBytes, maxMessageItems, maxMessagesPerSecond, maxItemsPerSecond } = limits;
  /** The messages of the last second: when each arrived and its objects; `head` is the oldest still in the window. */
  const times: number[] = [];
  const costs: number[] = [];
  let head = 0;
  let items = 0;
  return {
    admit(data) {
      const scanned = scan(data, maxMessageBytes, maxMessageItems);
      if (scanned.over === "bytes") return { scanned, refusal: `a message of more than ${maxMessageBytes} bytes (maxMessageBytes)` };
      if (scanned.over === "items") return { scanned, refusal: `a message of more than ${maxMessageItems} objects (maxMessageItems)` };
      const t = now();
      while (head < times.length && t - times[head]! >= WINDOW_MS) items -= costs[head++]!;
      // The oldest ones are dropped in bulk, so that the lists do not grow with the messages.
      if (head >= 1024 && head * 2 >= times.length) {
        times.splice(0, head);
        costs.splice(0, head);
        head = 0;
      }
      times.push(t);
      costs.push(scanned.items);
      items += scanned.items;
      if (maxMessagesPerSecond > 0 && times.length - head > maxMessagesPerSecond) return { scanned, refusal: `more than ${maxMessagesPerSecond} messages in a second (maxMessagesPerSecond)` };
      if (maxItemsPerSecond > 0 && items > maxItemsPerSecond) return { scanned, refusal: `more than ${maxItemsPerSecond} objects in the messages of a second (maxItemsPerSecond)` };
      return { scanned, refusal: null };
    },
  };
}

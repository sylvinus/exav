/** The longest a browser's timer waits, 24.8 days: one set for longer ends at once. */
const LONGEST_MS = 2 ** 31 - 1;

/**
 * Calls `expired` after `ms`, unless stopped first by the call returned.
 * 0, undefined or longer than a timer can wait: no time limit. Every time
 * limit of the viewer is timed here, so that 0 means the same for each.
 */
export function timeLimit(ms: number | undefined, expired: () => void): () => void {
  if (ms === undefined || !(ms > 0 && ms <= LONGEST_MS)) return () => {};
  const timer = setTimeout(expired, ms);
  return () => clearTimeout(timer);
}

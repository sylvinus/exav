/** Where the rows and columns of a sheet lie, in CSS pixels at zoom 1. */

export interface Axis {
  count: number;
  /** Where `index` starts; `count` gives the whole length. */
  offset(index: number): number;
  size(index: number): number;
  /** The row or column holding `position`, clamped to the sheet; hidden ones hold none. */
  at(position: number): number;
}

/** `sizes`: `[index, size]` of those of another size, by index. */
export function createAxis(count: number, defaultSize: number, sizes: readonly (readonly [number, number])[]): Axis {
  const own = sizes.filter(([i]) => i >= 0 && i < count);
  /** What the sizes before the nth one add to the default ones. */
  const extra = [0];
  for (const [, size] of own) extra.push(extra[extra.length - 1]! + size - defaultSize);
  /** How many of `own` are before `index`. */
  const before = (index: number) => {
    let low = 0;
    let high = own.length;
    while (low < high) {
      const mid = (low + high) >> 1;
      if (own[mid]![0] < index) low = mid + 1;
      else high = mid;
    }
    return low;
  };
  const offset = (index: number) => {
    const i = Math.max(0, Math.min(count, index));
    return i * defaultSize + extra[before(i)]!;
  };
  return {
    count,
    offset,
    size: (index) => offset(index + 1) - offset(index),
    at(position) {
      // The last one that starts at or before `position`: past the hidden ones, which start where the next does.
      let low = 0;
      let high = count - 1;
      while (low < high) {
        const mid = (low + high + 1) >> 1;
        if (offset(mid) <= position) low = mid;
        else high = mid - 1;
      }
      return Math.max(0, low);
    },
  };
}

/** `0` is `A`. */
export function columnName(index: number): string {
  let name = "";
  for (let n = index + 1; n > 0; n = Math.floor((n - 1) / 26)) name = String.fromCharCode(65 + ((n - 1) % 26)) + name;
  return name;
}

/** The cell of `Sheet!B3` or `'My sheet'!$B$3`; the sheet is absent for a bare reference. */
export function parseLocation(location: string): { sheet?: string; row: number; col: number } | null {
  const bang = location.lastIndexOf("!");
  const sheet = bang < 0 ? undefined : location.slice(0, bang).replace(/^'(.*)'$/, "$1").replace(/''/g, "'");
  const cell = /^\$?([A-Z]{1,3})\$?(\d{1,7})/i.exec(location.slice(bang + 1));
  if (!cell) return null;
  let col = 0;
  for (const c of cell[1]!.toUpperCase()) col = col * 26 + c.charCodeAt(0) - 64;
  const row = Number(cell[2]);
  return row >= 1 ? { ...(sheet !== undefined && { sheet }), row: row - 1, col: col - 1 } : null;
}

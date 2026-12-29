/** Which way a key scrolls. */
const VERTICAL: Partial<Record<string, -1 | 1>> = { ArrowUp: -1, PageUp: -1, Home: -1, ArrowDown: 1, PageDown: 1, End: 1 };
const HORIZONTAL: Partial<Record<string, -1 | 1>> = { ArrowLeft: -1, ArrowRight: 1 };

/** Whether `key` would scroll something from `start` up: then the document uses it. */
export function scrolls(start: Element | null, key: string): boolean {
  const v = VERTICAL[key];
  const h = HORIZONTAL[key];
  for (let el = start; el; el = el.parentElement) {
    const style = getComputedStyle(el);
    if (v && /(auto|scroll)/.test(style.overflowY) && (v < 0 ? el.scrollTop > 0 : el.scrollTop + el.clientHeight < el.scrollHeight - 1)) return true;
    if (h && /(auto|scroll)/.test(style.overflowX) && (h < 0 ? el.scrollLeft > 0 : el.scrollLeft + el.clientWidth < el.scrollWidth - 1)) return true;
  }
  return false;
}

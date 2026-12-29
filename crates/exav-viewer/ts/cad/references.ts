/** The external references bound from the files around a drawing: those it names, and those they name. */
const MAX_BOUND_REFERENCES = 64;

/** `attached`: how many references the file filled; `xrefs`: the paths still to be filled, absent when it did not read. */
export interface Attached {
  attached: number;
  xrefs?: string[];
}

/**
 * Binds the references `named`, and those the files bound name in turn.
 * `attach` binds the file of a path, or answers null where there is none. A
 * path that was filled is taken again when a file bound since names it too.
 */
export async function bindReferences(named: readonly string[], attach: (path: string) => Promise<Attached | null>): Promise<void> {
  const useless = new Set<string>();
  let wanted = named;
  for (let n = 0; n < MAX_BOUND_REFERENCES; ) {
    const path = wanted.find((p) => !useless.has(p.toLowerCase()));
    if (path === undefined) return;
    const answer = await attach(path);
    if (!answer?.attached) useless.add(path.toLowerCase());
    if (!answer) continue;
    n++;
    wanted = answer.xrefs ?? wanted;
  }
}

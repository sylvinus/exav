import { expect, it } from "vitest";

import { bindReferences } from "./references.js";

/** An engine over drawings that each name others: a reference filled opens those of its file. */
function engine(files: Record<string, string[]>, top: string[]) {
  let open = [...top];
  const asked: string[] = [];
  const attach = async (path: string) => {
    asked.push(path);
    const names = files[path];
    if (!names) return null;
    const attached = open.filter((p) => p === path).length;
    open = [...open.filter((p) => p !== path), ...Array.from({ length: attached }, () => names).flat()];
    return { attached, xrefs: [...new Set(open)] };
  };
  return { attach, asked, left: () => open };
}

it("binds a drawing named by the sheet and by another drawing of it in both", async () => {
  const e = engine({ part: [], title: ["part"] }, ["part", "title"]);
  await bindReferences(["part", "title"], e.attach);
  expect(e.asked).toEqual(["part", "title", "part"]);
  expect(e.left()).toEqual([]);
});

it("asks once for a file that is not there", async () => {
  const e = engine({ title: ["gone"] }, ["gone", "title"]);
  await bindReferences(["gone", "title"], e.attach);
  expect(e.asked).toEqual(["gone", "title"]);
});

it("ends for a file that fills nothing, and for drawings that name each other", async () => {
  let asked = 0;
  await bindReferences(["empty"], async () => (asked++, { attached: 0, xrefs: ["empty"] }));
  expect(asked).toBe(1);
  const e = engine({ a: ["b"], b: ["a"] }, ["a"]);
  await bindReferences(["a"], e.attach);
  expect(e.asked).toHaveLength(64);
});

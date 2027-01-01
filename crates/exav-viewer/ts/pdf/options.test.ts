import { expect, it } from "vitest";

import { pdf } from "./index.js";

it("has find, layers, comments and attachments, the last two unless turned off", () => {
  for (const name of ["find", "layers", "comments", "attachments"] as const) expect(pdf().capabilities).toContain(name);
  const off = pdf({ comments: false, attachments: false }).capabilities;
  expect(off).not.toContain("comments");
  expect(off).not.toContain("attachments");
});

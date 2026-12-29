import { expect, it } from "vitest";

import { pdf } from "./index.js";

it("has find, layers, notes and attachments, the last two unless turned off", () => {
  for (const name of ["find", "layers", "notes", "attachments"] as const) expect(pdf().capabilities).toContain(name);
  const off = pdf({ notes: false, attachments: false }).capabilities;
  expect(off).not.toContain("notes");
  expect(off).not.toContain("attachments");
});

import { describe, expect, it, vi } from "vitest";

import { builtinTranslate } from "./messages.js";
import { passwordForm } from "./password-form.js";

describe("the password form", () => {
  it("is a password input with a label and no form or name, emptied as it gives what was typed", () => {
    const reply = vi.fn();
    const { element } = passwordForm(builtinTranslate("en"), false, reply);
    const input = element.querySelector("input")!;
    expect([input.type, input.name, input.getAttribute("autocomplete"), element.querySelector("form")]).toEqual(["password", "", "off", null]);
    expect(element.querySelector("label")!.htmlFor).toBe(input.id);
    const press = () => input.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }));
    press();
    expect(reply).not.toHaveBeenCalled();
    input.value = "lantern";
    press();
    expect(reply).toHaveBeenCalledWith("lantern");
    expect(input.value).toBe("");
    input.value = "keeper";
    element.querySelector("button")!.click();
    expect(reply).toHaveBeenLastCalledWith("keeper");
  });
});

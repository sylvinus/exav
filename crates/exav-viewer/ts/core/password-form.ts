/**
 * The question for a document's password, for the default UI and for the
 * sandboxed frame's page. What is typed stays in the input until it is given,
 * and is kept nowhere. No `<form>`: a sandboxed frame without `allow-forms`
 * blocks its submission, and browsers offer to keep what is sent through one.
 */
import type { Translate } from "./messages.js";

let forms = 0;

export interface PasswordForm {
  element: HTMLElement;
  focus(): void;
  /** Its words in another language; what is typed stays. */
  localize(t: Translate): void;
}

export function passwordForm(t: Translate, wrong: boolean, reply: (password: string) => void): PasswordForm {
  const element = document.createElement("div");
  element.className = "exav-viewer-password";
  const message = document.createElement("p");
  if (wrong) message.setAttribute("role", "alert");
  const input = document.createElement("input");
  input.type = "password";
  input.id = `exav-viewer-password-${++forms}`;
  input.className = "exav-viewer-find-input exav-viewer-password-input";
  input.autocomplete = "off";
  input.spellcheck = false;
  input.setAttribute("autocapitalize", "off");
  const label = document.createElement("label");
  label.htmlFor = input.id;
  const button = document.createElement("button");
  button.type = "button";
  button.className = "exav-viewer-button";
  const localize = (t: Translate) => {
    const say = (el: HTMLElement, text: string) => {
      if (el.textContent !== text) el.textContent = text;
    };
    say(message, t(wrong ? "password_wrong" : "password_needed"));
    say(label, t("password_label"));
    say(button, t("password_open"));
  };
  localize(t);
  const give = () => {
    const password = input.value;
    if (password === "") return;
    input.value = "";
    reply(password);
  };
  button.addEventListener("click", give);
  input.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" || e.isComposing) return;
    e.preventDefault();
    give();
  });
  const row = document.createElement("div");
  row.className = "exav-viewer-password-row";
  row.append(input, button);
  element.append(message, label, row);
  return { element, focus: () => input.focus(), localize };
}

import { describe, expect, it, vi } from "vitest";

import { WORDS as DICOM } from "../dicom/words.js";
import { WORDS as INVOICE } from "../invoice/words.js";
import { LANGUAGES, LOADED_LANGUAGES, serbianLatin, WordTables, type Words } from "./languages.js";
import { LOCALE_FILES } from "./locales.js";
import { addLanguage, builtinTranslate, languageDirection, languageLoaded, loadLanguage, MESSAGES } from "./messages.js";

const under = (prefix: string, words: Words) => Object.entries(words).map(([k, text]) => [`${prefix}_${k}`, text]);
/** All that a language's file words, in English. */
const ENGLISH: Record<string, string> = Object.fromEntries([...Object.entries(MESSAGES.en), ...under("dicom", DICOM), ...under("invoice", INVOICE)]);
const PLURALS = Object.keys(ENGLISH).filter((k) => k.endsWith("_other") && `${k.slice(0, -6)}_one` in ENGLISH).map((k) => k.slice(0, -6));
const FORM = /_(zero|one|two|few|many|other)$/;
const plural = (key: string) => (PLURALS.includes(key.replace(FORM, "")) ? key.replace(FORM, "") : undefined);
const holes = (s: string) => [...s.matchAll(/\{\{(\w+)\}\}/g)].map((m) => m[1]).sort();

describe.each(Object.keys(LOCALE_FILES) as (keyof typeof LOCALE_FILES)[])("the words in %s", (language) => {
  const read = async (): Promise<Words> => (await LOCALE_FILES[language]()).default;

  it("are all there, in every form a count takes", async () => {
    const rules = new Intl.PluralRules(language);
    const forms = new Set(["other", ...Array.from({ length: 201 }, (_, n) => rules.select(n))]);
    const wanted = Object.keys(ENGLISH).filter((k) => plural(k) === undefined);
    for (const key of PLURALS) for (const form of forms) wanted.push(`${key}_${form}`);
    // A form for fractions or millions alone may be there or not.
    const rare = (k: string) => plural(k) !== undefined && !forms.has(FORM.exec(k)![1]!) && rules.resolvedOptions().pluralCategories.includes(FORM.exec(k)![1] as Intl.LDMLPluralRule);
    expect(Object.keys(await read()).filter((k) => !rare(k)).sort()).toEqual(wanted.sort());
  });

  it("have the values and the full stops of the English, and no stray space", async () => {
    const wrong: string[] = [];
    for (const [key, text] of Object.entries(await read())) {
      const base = plural(key);
      const english = ENGLISH[base ? `${base}_other` : key] ?? "";
      if (holes(text).join() !== holes(english).join()) wrong.push(`${key}: values ${text}`);
      // "USt." is an abbreviation.
      if (/(?<!USt)[.。։]$/.test(text) !== english.endsWith(".")) wrong.push(`${key}: full stop ${text}`);
      if (/^\s|\s$|[^\S\n]{2}|\t/.test(text) || text === "") wrong.push(`${key}: space ${text}`);
      if (text.split("\n").length !== english.split("\n").length) wrong.push(`${key}: lines ${text}`);
    }
    expect(wrong).toEqual([]);
  });

  it("are not English left as it was", async () => {
    const same = Object.entries(await read()).filter(([key, text]) => text === ENGLISH[key] && /[a-z]{4}/.test(text.replace(/\{\{\w+\}\}/g, "")));
    expect(same.length, same.map(([k]) => k).join()).toBeLessThan(45);
  });
});

describe("a loaded language", () => {
  it("is English until its file is there, then itself, with the forms of its counts", async () => {
    const t = builtinTranslate("uk-UA");
    expect(languageLoaded("uk")).toBe(false);
    expect(t("close")).toBe("Close");
    expect(await loadLanguage("uk_UA")).toBe(true);
    expect(t("close")).toBe("Закрити");
    const forms = [1, 2, 5, 21].map((count) => t("archive_members", { count }).replace(/^\d+ /, ""));
    expect(new Set(forms).size).toBe(3);
    expect(forms[3]).toBe(forms[0]);
    // The words of the pages that have a table of their own.
    expect(t("dicom_col_name" as never)).not.toMatch(/^dicom_|^Name$/);
  });

  it("is asked for once, and again after a failure", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const file = vi.fn(async (): Promise<{ default: Words }> => ({ default: { close: "Chiudi" } }));
    file.mockRejectedValueOnce(new Error("offline"));
    const tables = new WordTables(MESSAGES, { ...LOCALE_FILES, it: file });
    expect(await Promise.all([tables.load("it"), tables.load("it-IT")])).toEqual([false, false]);
    expect(tables.get("it").language).toBe("en");
    expect(await tables.load("it")).toBe(true);
    expect(await tables.load("it")).toBe(true);
    expect(file).toHaveBeenCalledTimes(2);
    expect(tables.get("it-CH")).toEqual({ language: "it", words: { close: "Chiudi" } });
  });

  it("is there at once, and never fetched, when the host gives its words", async () => {
    const file = vi.fn(LOCALE_FILES.sr);
    const tables = new WordTables(MESSAGES, { ...LOCALE_FILES, sr: file });
    tables.add("sr-Latn", { close: "Затвори" });
    expect(tables.get("sr-Latn-RS")).toEqual({ language: "sr-Latn", words: { close: "Zatvori" } });
    expect(await tables.load("sr-Latn")).toBe(true);
    expect(file).not.toHaveBeenCalled();
    addLanguage("sk", { close: "Zavrieť" });
    expect(languageLoaded("sk-SK")).toBe(true);
    expect(builtinTranslate("sk")("close")).toBe("Zavrieť");
  });

  it("is Serbian in Latin letters from the Cyrillic", async () => {
    expect(serbianLatin("Љубав, Њ и џеп: {{count}} PDF")).toBe("Ljubav, Nj i džep: {{count}} PDF");
    await loadLanguage("sr-Latn-RS");
    expect(builtinTranslate("sr-Latn")("password_label")).toBe("Lozinka");
  });

  it("is written its own way", () => {
    expect(LANGUAGES.filter((l) => languageDirection(l) === "rtl")).toEqual(["ar", "fa"]);
    expect(languageDirection("ar-YE")).toBe("rtl");
    for (const language of LOADED_LANGUAGES) expect(Intl.PluralRules.supportedLocalesOf(language).length + (language === "eo" ? 1 : 0), language).toBeGreaterThan(0);
  });
});

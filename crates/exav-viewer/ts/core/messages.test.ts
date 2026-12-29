import { describe, expect, it } from "vitest";

import { builtinLanguage, builtinTranslate, languageLoaded, LANGUAGES, loadLanguage, MESSAGES } from "./messages.js";

describe("the built-in strings", () => {
  it("are only in English without loading", () => {
    expect(Object.keys(MESSAGES)).toEqual(["en"]);
    expect(LANGUAGES.filter((l) => languageLoaded(l))).toEqual(["en"]);
  });

  it("are picked by the locale's language, English otherwise", async () => {
    expect(builtinLanguage("de-AT")).toBe("de");
    expect(builtinLanguage("es_ES")).toBe("es");
    expect(builtinLanguage("NL")).toBe("nl");
    expect(builtinLanguage("fr-CA")).toBe("fr");
    expect(builtinLanguage("it-IT")).toBe("it");
    expect(builtinLanguage("pt-PT")).toBe("pt");
    expect(builtinLanguage("pt_BR")).toBe("pt-BR");
    expect(["zh", "zh-CN", "zh-cn", "zh-Hans-HK"].map(builtinLanguage)).toEqual(Array(4).fill("zh-Hans"));
    expect(["zh-TW", "zh_TW", "zh-HK", "zh-Hant"].map(builtinLanguage)).toEqual(Array(4).fill("zh-Hant"));
    expect(["sr", "sr-Cyrl-CS", "sr-Latn-CS"].map(builtinLanguage)).toEqual(["sr", "sr", "sr-Latn"]);
    expect(builtinLanguage("vi")).toBe("en");
    // Not a key of the object's prototype.
    expect(builtinLanguage("constructor")).toBe("en");
    await Promise.all(["de", "nl", "es"].map(loadLanguage));
    expect(builtinTranslate("de")("archive_members", { count: 1 })).toBe("1 Datei");
    expect(builtinTranslate("nl")("archive_members", { count: 3 })).toBe("3 bestanden");
    expect(builtinTranslate("es")("zoom_in")).toBe("Ampliar");
  });
});

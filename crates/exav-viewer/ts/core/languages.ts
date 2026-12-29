/** The viewer's languages: which one a locale means, and the words loaded when one is asked for. */

/** In the package's own code. */
export const BUNDLED_LANGUAGES = ["en"] as const;

/** Each in a file of its own, loaded when it is asked for. */
export const LOADED_LANGUAGES = [
  "ar", "bg", "br", "cs", "da", "de", "el", "eo", "es", "fa", "fr", "hu", "id", "it", "ja", "ko", "nl", "pl", "pt", "pt-BR",
  "ro", "ru", "sk", "sl", "sr", "sr-Latn", "sv", "tr", "uk", "uz", "zh-Hans", "zh-Hant",
] as const;

export type LoadedLanguage = (typeof LOADED_LANGUAGES)[number];
export type Language = (typeof BUNDLED_LANGUAGES)[number] | LoadedLanguage;

/** Every language the viewer's words are in. */
export const LANGUAGES: readonly Language[] = [...BUNDLED_LANGUAGES, ...LOADED_LANGUAGES];

/** The built-in language `locale` means ("fr-CA" is "fr", "zh_TW" is "zh-Hant"), English where there is none. */
export function builtinLanguage(locale = "en"): Language {
  const [base = "", ...more] = locale.toLowerCase().split(/[-_]/);
  const has = (...parts: string[]) => parts.some((p) => more.includes(p));
  if (base === "zh") return has("hant", "tw", "hk", "mo") && !has("hans") ? "zh-Hant" : "zh-Hans";
  if (base === "sr" && has("latn")) return "sr-Latn";
  if (base === "pt" && has("br")) return "pt-BR";
  return LANGUAGES.find((l) => l === base) ?? "en";
}

/** Which way `locale` is written. */
export const languageDirection = (locale?: string): "ltr" | "rtl" => (["ar", "fa"].includes(builtinLanguage(locale)) ? "rtl" : "ltr");

/** Words by key, `{{name}}` where a value goes. A plural has a key for each form (`_one`, `_few`...), `_other` always. */
export type Words = Readonly<Record<string, string>>;

/** The files of `LOADED_LANGUAGES`; Serbian has one, in Cyrillic. */
export type WordFiles = Readonly<Record<Exclude<LoadedLanguage, "sr-Latn">, () => Promise<{ default: Words }>>>;

const LATIN: Record<string, string> = {
  а: "a", б: "b", в: "v", г: "g", д: "d", ђ: "đ", е: "e", ж: "ž", з: "z", и: "i", ј: "j", к: "k", л: "l", љ: "lj", м: "m",
  н: "n", њ: "nj", о: "o", п: "p", р: "r", с: "s", т: "t", ћ: "ć", у: "u", ф: "f", х: "h", ц: "c", ч: "č", џ: "dž", ш: "š",
};

/** Serbian in its Latin alphabet, which stands letter for letter for the Cyrillic one. */
export const serbianLatin = (text: string): string =>
  text.replace(/\p{Script=Cyrillic}/gu, (c) => {
    const low = c.toLowerCase();
    const latin = LATIN[low] ?? c;
    return c === low ? latin : latin[0]!.toUpperCase() + latin.slice(1);
  });

/** One set of words in every language. */
export class WordTables {
  private readonly loaded = new Map<Language, Words>();
  private readonly loading = new Map<Language, Promise<boolean>>();

  constructor(
    private readonly bundled: Readonly<Record<(typeof BUNDLED_LANGUAGES)[number], Words>>,
    private readonly files: WordFiles,
  ) {}

  /** The words for `locale` as far as they are here: English until its language is loaded. */
  get(locale?: string): { language: Language; words: Words } {
    const language = builtinLanguage(locale);
    const words = this.loaded.get(language) ?? (this.bundled as Partial<Record<Language, Words>>)[language];
    return words ? { language, words } : { language: "en", words: this.bundled.en };
  }

  has(locale?: string): boolean {
    const language = builtinLanguage(locale);
    return this.loaded.has(language) || Object.hasOwn(this.bundled, language);
  }

  /** Takes the words of a language's file; Serbian in Latin letters is made from the Cyrillic. */
  add(language: LoadedLanguage, words: Words): void {
    this.loaded.set(language, language === "sr-Latn" ? Object.fromEntries(Object.entries(words).map(([k, v]) => [k, serbianLatin(v)])) : words);
  }

  /** Loads the language of `locale` if it is not here. `false`: its file could not be fetched, and the words stay English. */
  load(locale?: string): Promise<boolean> {
    if (this.has(locale)) return Promise.resolve(true);
    const language = builtinLanguage(locale) as LoadedLanguage;
    let going = this.loading.get(language);
    if (!going) {
      const file = this.files[language === "sr-Latn" ? "sr" : language];
      going = file().then(
        ({ default: words }) => {
          this.add(language, words);
          return true;
        },
        (error: unknown) => {
          console.warn(`exav: the words in "${language}" could not be loaded`, error);
          this.loading.delete(language);
          return false;
        },
      );
      this.loading.set(language, going);
    }
    return going;
  }
}

/** `key` in `words`, in the form `vars.count` takes there, with the values in place; undefined where there is none. */
export function say(words: Words, language: Language, key: string, vars: Record<string, string | number> = {}): string | undefined {
  const at = (k: string) => (Object.hasOwn(words, k) ? words[k] : undefined);
  const form = typeof vars.count === "number" ? (at(`${key}_${new Intl.PluralRules(language).select(vars.count)}`) ?? at(`${key}_other`)) : undefined;
  return (form ?? at(key))?.replace(/\{\{(\w+)\}\}/g, (_, name: string) => String(vars[name] ?? ""));
}

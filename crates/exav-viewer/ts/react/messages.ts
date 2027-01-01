// The strings live in the core, for hosts that draw their own UI without React.
import { useEffect, useMemo, useState } from "react";

import { builtinTranslate, languageLoaded, loadLanguage, wordsSettled, type Translate } from "../core/messages.js";

export {
  addLanguage,
  builtinLanguage,
  builtinTranslate,
  errorKey,
  languageDirection,
  LANGUAGES,
  loadLanguage,
  MESSAGES,
  type Language,
  type MessageKey,
  type Translate,
} from "../core/messages.js";

/**
 * `translate`, else the built-in strings of `locale`: another function once a
 * language that is loaded is there. `waiting`: it is not yet, and the UI stays
 * unseen rather than being in English for a moment.
 */
export function useStrings(translate: Translate | undefined, locale: string | undefined): { t: Translate; waiting: boolean } {
  const [, setLoads] = useState(0);
  const [settled, setSettled] = useState<string | undefined>();
  const here = translate !== undefined || languageLoaded(locale);
  useEffect(() => {
    if (here) return;
    let live = true;
    void loadLanguage(locale).then((done) => done && live && setLoads((n) => n + 1));
    void wordsSettled(locale).then(() => live && setSettled(locale));
    return () => void (live = false);
  }, [here, locale]);
  const t = useMemo(() => translate ?? builtinTranslate(locale), [translate, locale, here]);
  return { t, waiting: !here && settled !== locale };
}

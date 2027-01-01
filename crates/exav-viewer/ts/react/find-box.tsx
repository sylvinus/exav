import { useEffect, useState } from "react";

import { MAX_FIND_QUERY } from "../core/highlights.js";
import type { FindController } from "../core/types.js";
import { useViewerContext } from "./context.js";
import { useStore } from "./hooks.js";
import { ChevronDown, ChevronUp } from "./icons.js";

/**
 * The text search of a drawing or a PDF (`label` names which): a box, the hit the view is on out of how many,
 * and the buttons for the next and the previous. Enter goes to the next hit,
 * Shift and Enter to the previous, Escape clears the box.
 */
export function FindBox({ find, label }: { find: FindController; label?: string }) {
  const { t, locale } = useViewerContext();
  const name = label ?? t("find_label");
  const state = useStore(find);
  const [text, setText] = useState(() => find.get().query);
  // Another file's controller starts with no query.
  useEffect(() => {
    setText(find.get().query);
  }, [find]);
  const count = state?.count ?? 0;
  const number = (n: number) => {
    try {
      return new Intl.NumberFormat(locale).format(n);
    } catch {
      return String(n);
    }
  };
  const status =
    !state || state.query === ""
      ? ""
      : count === 0
        ? t(state.searching ? "find_searching" : "find_none")
        : t(state.capped ? "find_count_more" : "find_count", { current: number(state.current + 1), count: number(count) });
  const apply = (value: string) => {
    setText(value);
    find.setQuery(value);
  };
  return (
    <div className="exav-viewer-rail-section exav-viewer-find">
      <div className="exav-viewer-find-row">
        <input
          type="search"
          className="exav-viewer-find-input"
          value={text}
          maxLength={MAX_FIND_QUERY}
          placeholder={name}
          aria-label={name}
          autoComplete="off"
          spellCheck={false}
          onChange={(e) => apply(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              if (e.shiftKey) find.prev();
              else find.next();
            } else if (e.key === "Escape" && text !== "") {
              // The dialog closes on Escape: this one only clears the box.
              e.preventDefault();
              e.stopPropagation();
              apply("");
            }
          }}
        />
        <button type="button" className="exav-viewer-icon-button exav-viewer-icon-button-small" aria-label={t("find_prev")} title={t("find_prev")} disabled={count < 2} onClick={() => find.prev()}>
          <ChevronUp />
        </button>
        <button type="button" className="exav-viewer-icon-button exav-viewer-icon-button-small" aria-label={t("find_next")} title={t("find_next")} disabled={count < 2} onClick={() => find.next()}>
          <ChevronDown />
        </button>
      </div>
      <p className="exav-viewer-muted exav-viewer-find-status" role="status">
        {status}
      </p>
    </div>
  );
}

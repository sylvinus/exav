import { useState } from "react";

import { shownText } from "../core/names.js";
import type { ElementDetails, PropertySet, Selection } from "../core/types.js";
import { useViewerContext } from "./context.js";

/**
 * What the file says of the element tapped, under its name: its GlobalId, type
 * and materials, and its property sets and quantity sets, each opened on its
 * own. Every string is the file's text, drawn as text (never as markup), cut
 * to `MAX_TEXT` and with what may not show as itself replaced (`shownText`).
 */
export function ElementDetailsView({ selection }: { selection: Selection }) {
  const { t } = useViewerContext();
  const details = selection.details;
  return (
    <>
      {selection.globalId && (
        <p className="exav-viewer-truncate exav-viewer-muted" title={shownText(selection.globalId)}>
          {t("selection_global_id")} <span className="exav-viewer-mono">{shownText(selection.globalId)}</span>
        </p>
      )}
      {details === "waiting" && (
        <p className="exav-viewer-faint" role="status">
          {t("selection_details_waiting")}
        </p>
      )}
      {details === "unavailable" && <p className="exav-viewer-faint">{t("selection_details_unavailable")}</p>}
      {typeof details === "object" && <DetailsBody details={details} />}
    </>
  );
}

function DetailsBody({ details }: { details: ElementDetails }) {
  const { t } = useViewerContext();
  const empty = !details.type && details.materials.length === 0 && details.sets.length === 0;
  return (
    <div className="exav-viewer-details">
      {details.type && (
        <p className="exav-viewer-truncate exav-viewer-muted" title={`${shownText(details.type.class)} ${shownText(details.type.name)}`}>
          {t("selection_type")} <span className="exav-viewer-strong">{shownText(details.type.name) || shownText(details.type.class)}</span>
        </p>
      )}
      {details.materials.length > 0 && (
        <p className="exav-viewer-muted exav-viewer-wrap">
          {t("selection_material")} <span className="exav-viewer-strong">{details.materials.map(shownText).join(", ")}</span>
        </p>
      )}
      {details.sets.map((set, i) => (
        <SetView key={i} set={set} initiallyOpen={i === 0} />
      ))}
      {empty && <p className="exav-viewer-faint">{t("selection_details_none")}</p>}
      {details.truncated && <p className="exav-viewer-faint">{t("selection_details_cut")}</p>}
    </div>
  );
}

/** A set: its name and how many it holds, and its entries once opened (a closed set is not in the page). */
function SetView({ set, initiallyOpen }: { set: PropertySet; initiallyOpen: boolean }) {
  const { t } = useViewerContext();
  const [open, setOpen] = useState(initiallyOpen);
  const name = shownText(set.name) || t("selection_unnamed");
  return (
    <div className="exav-viewer-set">
      <button type="button" className="exav-viewer-set-toggle" aria-expanded={open} onClick={() => setOpen(!open)}>
        <span aria-hidden="true">{open ? "▾" : "▸"}</span>
        <span className="exav-viewer-truncate" title={name}>
          {name}
        </span>
        <span className="exav-viewer-faint">{set.items.length}</span>
      </button>
      {set.fromType && <p className="exav-viewer-faint exav-viewer-set-tag">{t("selection_set_type")}</p>}
      {open && (
        <dl className="exav-viewer-props">
          {set.items.map((item, i) => (
            <Entry key={i} name={item.name} value={item.value} unit={item.unit} />
          ))}
        </dl>
      )}
    </div>
  );
}

function Entry({ name, value, unit }: { name: string; value: string; unit: string }) {
  const shownName = shownText(name);
  const shownValue = shownText(value);
  return (
    <>
      <dt title={shownName}>{shownName}</dt>
      <dd>
        {shownValue}
        {unit && <span className="exav-viewer-faint"> {shownText(unit)}</span>}
      </dd>
    </>
  );
}

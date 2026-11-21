import type { FormatId } from "../core/types.js";
import { useViewerContext } from "./context.js";

/**
 * The unit a model format's coordinates are in. glTF says metres. STL says
 * nothing, and slicers read millimetres. OBJ and PLY say nothing and have no
 * convention: their figures have none. A file that states its unit (3MF) says
 * it in `info.unit`, which wins.
 */
const UNITS: Readonly<Record<string, string>> = { stl: "mm", gltf: "m" };

/** The unit of a format's figures, or none. */
export function unitOf(format: FormatId | null | undefined): string | undefined {
  return format && Object.hasOwn(UNITS, format) ? UNITS[format] : undefined;
}

/** The units a file may state (3MF's six), by their size in metres. */
const FILE_UNITS: readonly (readonly [number, string])[] = [
  [1e-6, "µm"],
  [1e-3, "mm"],
  [1e-2, "cm"],
  [0.0254, "in"],
  [0.3048, "ft"],
  [1, "m"],
];

/** The symbol of the unit of `metres` metres that a file may state, or none. */
export function fileUnit(metres: number | undefined): string | undefined {
  return FILE_UNITS.find(([size]) => size === metres)?.[1];
}

/** A figure with about four significant digits, whole once it is over a thousand. */
export function formatFigure(n: number, locale?: string): string {
  const options: Intl.NumberFormatOptions = Math.abs(n) >= 1000 ? { maximumFractionDigits: 0 } : { maximumSignificantDigits: 4 };
  try {
    return new Intl.NumberFormat(locale, options).format(n);
  } catch {
    // A locale tag the browser does not know.
    return new Intl.NumberFormat(undefined, options).format(n);
  }
}

const POWERS = ["", "", "²", "³"];

/**
 * What the model's `info` says of its part: size, surface, volume, pieces and
 * the state of its edges, in the file's unit where it has one. The volume of
 * a surface that is not closed is not given, and the figures of a file read
 * in part say so.
 */
export function PartInfo({ info, format }: { info: Record<string, number>; format?: FormatId | null }) {
  const { t, locale } = useViewerContext();
  const unit = info.unit !== undefined ? fileUnit(info.unit) : unitOf(format);
  const f = (n: number) => formatFigure(n, locale);
  const withUnit = (text: string, power = 1) => (unit ? `${text} ${unit}${POWERS[power]}` : text);
  const { sizeX, sizeY, sizeZ, area, volume, shells, triangles, points } = info;
  // The reader's figures come after the model: waiting (0), made (1), not available (-1).
  const waiting = info.figures === 0;
  const unavailable = info.figures === -1;
  const measured = info.figures === 1 && shells !== undefined;
  const problems = (
    [
      ["info_open", info.openEdges],
      ["info_nonmanifold", info.nonManifoldEdges],
      ["info_flipped", info.flippedEdges],
    ] as const
  ).filter(([, count]) => (count ?? 0) > 0);
  // STL: a convention of the slicers. OBJ and PLY: nothing. glTF: its specification. 3MF: the file.
  const note = info.figures === undefined ? null : format === "stl" ? "info_unit_mm" : unit ? null : "info_unit_none";
  return (
    <div className="exav-viewer-rail-section">
      <dl className="exav-viewer-figures">
        {sizeX !== undefined && sizeY !== undefined && sizeZ !== undefined && (
          <>
            <dt>{t("info_size")}</dt>
            <dd>{withUnit(`${f(sizeX)} × ${f(sizeY)} × ${f(sizeZ)}`)}</dd>
          </>
        )}
        {area !== undefined && (
          <>
            <dt>{t("info_area")}</dt>
            <dd>{withUnit(f(area), 2)}</dd>
          </>
        )}
        {measured && (
          <>
            <dt>{t("info_volume")}</dt>
            <dd>{volume !== undefined ? withUnit(f(volume), 3) : <span className="exav-viewer-faint">{t("info_volume_none")}</span>}</dd>
            <dt>{t("info_shells")}</dt>
            <dd>{f(shells)}</dd>
          </>
        )}
        {triangles !== undefined && (triangles > 0 || points === undefined) && (
          <>
            <dt>{t("info_triangles")}</dt>
            <dd>{f(triangles)}</dd>
          </>
        )}
        {points !== undefined && (
          <>
            <dt>{t("info_points")}</dt>
            <dd>{f(points)}</dd>
          </>
        )}
      </dl>
      {measured && (problems.length === 0 ? <p className="exav-viewer-muted">{t("info_watertight")}</p> : problems.map(([key, count]) => <p key={key}>{t(key, { count: count ?? 0 })}</p>))}
      {measured && (info.noArea ?? 0) > 0 && <p className="exav-viewer-faint">{t("info_no_area", { count: info.noArea ?? 0 })}</p>}
      {waiting && (
        <p className="exav-viewer-faint" role="status">
          {t("info_measuring")}
        </p>
      )}
      {unavailable && <p className="exav-viewer-faint">{t("info_unavailable")}</p>}
      {note && <p className="exav-viewer-faint">{t(note)}</p>}
      {info.partial === 1 && <p className="exav-viewer-faint">{t("info_partial")}</p>}
    </div>
  );
}

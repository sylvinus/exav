import type { ModelMeta, ModelStats } from "./engine.js";

/** What the figures of a part are: being measured, not available, or the reader's. */
export type Figures = "waiting" | "failed" | ModelStats;

/**
 * The model's `info` controller: `triangles`, the triangles drawn, `points`
 * (a point cloud's, only when it has any: a PLY file without faces has no
 * triangle and no figures), and the box they fill (`sizeX`, `sizeY`, `sizeZ`,
 * along the file's own axes), known when the model is shown. For STL, OBJ, PLY, glTF and 3MF, `figures` says
 * where the rest is: 0 while the engine measures (it takes the time of a sort
 * of the corners, and the model is shown meanwhile), -1 when it could not (the
 * engine stopped, or took too long), 1 once it has, with `noArea` (the
 * triangles of the file that have no area: they are not drawn, so they are not
 * in `triangles`, but the figures count them, as they close the gaps they lie
 * in), `vertices`, `area`, `volume` (only when the surface is closed),
 * `shells`, `openEdges`, `nonManifoldEdges`, `flippedEdges` and `partial` (1
 * when the file holds more triangles than were read). All in the units of the
 * file's coordinates: millimetres for STL by the convention of slicers,
 * metres for glTF, none for OBJ and PLY, and for a file that states its unit
 * (3MF) that one, given as `unit`: its size in metres.
 */
export function modelInfo(meta: ModelMeta, triangles: number, figures?: Figures, points = 0): Record<string, number> {
  const info: Record<string, number> = { triangles };
  if (points > 0) info.points = points;
  if (meta.unit) info.unit = meta.unit.metres;
  const b = meta.bounds;
  if (b && triangles + points > 0) {
    info.sizeX = b[3] - b[0];
    info.sizeY = b[4] - b[1];
    info.sizeZ = b[5] - b[2];
  }
  if (figures === "waiting") info.figures = 0;
  else if (figures === "failed") info.figures = -1;
  else if (figures) {
    info.figures = 1;
    info.noArea = figures.noArea;
    info.vertices = figures.vertices;
    info.shells = figures.shells;
    info.area = figures.area;
    if (figures.volume !== null) info.volume = figures.volume;
    info.openEdges = figures.openEdges;
    info.nonManifoldEdges = figures.nonManifoldEdges;
    info.flippedEdges = figures.flippedEdges;
    info.partial = figures.partial ? 1 : 0;
  }
  return info;
}

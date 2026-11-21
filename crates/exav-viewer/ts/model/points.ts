/**
 * How a point cloud (a PLY file without faces) is drawn: unlit points, as big
 * in the scene as the cloud is dense, so that a picture drawn at any size, in
 * tiles or not, shows the same points as the viewer.
 */
import type * as THREE from "three";

type Three = typeof THREE;

/** The line of three's points vertex shader that sizes a point by its distance. */
export const SIZING = "if ( isPerspective ) gl_PointSize *= ( scale / - mvPosition.z );";

/**
 * Sizes a point in the scene's own units, from the projection and not from the
 * height of the canvas drawn: three's `scale` is that height over two, which
 * for a tile of a larger picture is the tile's, so its points came out smaller
 * than the picture's others. `projectionMatrix[1][1]` carries the picture's
 * scale, tile or not, for a perspective camera and an orthographic one.
 */
export const SIZED = "gl_PointSize *= scale * projectionMatrix[ 1 ][ 1 ] / ( isPerspective ? - mvPosition.z : 1.0 );";

/** Smallest and largest point, as a share of the cloud's longest side. */
const SMALLEST = 1 / 1000;
const LARGEST = 1 / 20;

/**
 * The size of a point: the spacing of `count` points spread over the faces of
 * the box that holds them (the surface a scan lies on, at most), kept within
 * a share of the longest side so that a few points are seen and a very dense
 * cloud is not a grain.
 */
export function pointSize(count: number, size: { x: number; y: number; z: number }): number {
  const span = Math.max(size.x, size.y, size.z) || 1;
  const area = size.x * size.y + size.y * size.z + size.z * size.x;
  const spacing = Math.sqrt(area / Math.max(1, count));
  return Math.min(span * LARGEST, Math.max(span * SMALLEST, spacing));
}

/** The material of a cloud: the file's colours as they are written (no light, no tone mapping), else `color`. */
export function cloudMaterial(three: Three, o: { size: number; coloured: boolean; color: number }): THREE.PointsMaterial {
  const material = new three.PointsMaterial({ size: o.size, sizeAttenuation: true, vertexColors: o.coloured, color: o.coloured ? 0xffffff : o.color, toneMapped: false });
  material.onBeforeCompile = (shader) => {
    shader.vertexShader = shader.vertexShader.replace(SIZING, SIZED);
  };
  return material;
}

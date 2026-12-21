/**
 * How a point cloud (a PLY file without faces) is drawn: unlit squares that
 * face the camera, as big in the scene as the cloud is dense, so that a
 * picture drawn at any size, in tiles or not, shows the same points as the
 * viewer.
 *
 * They are triangles, not GL points: a wide GL point whose centre is outside
 * the view is drawn by some drivers and dropped by others, which leaves seams
 * between the tiles of a picture and points that vanish at the edge of the
 * view, and WebGL guarantees no point wider than 1 px. Triangles are clipped
 * the same way everywhere.
 */
import type * as THREE from "three";

type Three = typeof THREE;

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

/**
 * The corner of a square is added to its point's centre in view space, after
 * the model-view transform and before the projection: the square is `size`
 * wide in the scene's units and faces the camera, whatever the camera.
 */
const CENTRE_PARS = "attribute vec3 centre;";
const CORNER = "vec4 mvPosition = modelViewMatrix * vec4( centre, 1.0 );\nmvPosition.xy += position.xy;\ngl_Position = projectionMatrix * mvPosition;";

/**
 * The cloud as one square (4 vertices, 2 triangles) drawn once for each of the
 * points of `points`. The instances' centres and colours are the arrays of the
 * attributes `position` and `color` of `points`, not copies. The box and the
 * sphere are those of the points, so that culling does not take the cloud for
 * the one square; the sphere is widened by the square's half diagonal.
 * `points` must have its bounding box.
 */
function cloudGeometry(three: Three, points: THREE.BufferGeometry, size: number): THREE.InstancedBufferGeometry {
  const geometry = new three.InstancedBufferGeometry();
  const h = size / 2;
  geometry.setAttribute("position", new three.BufferAttribute(new Float32Array([-h, -h, 0, h, -h, 0, h, h, 0, -h, h, 0]), 3));
  geometry.setIndex([0, 1, 2, 0, 2, 3]);
  for (const [from, to] of [["position", "centre"], ["color", "color"]] as const) {
    const attribute = points.getAttribute(from);
    if (attribute) geometry.setAttribute(to, new three.InstancedBufferAttribute(attribute.array as Float32Array, attribute.itemSize));
  }
  const position = points.getAttribute("position");
  geometry.instanceCount = position ? position.count : 0;
  const box = points.boundingBox!;
  geometry.boundingBox = box.clone();
  geometry.boundingSphere = new three.Sphere(box.getCenter(new three.Vector3()), box.getSize(new three.Vector3()).length() / 2 + h * Math.SQRT2);
  return geometry;
}

/** The material of a cloud: the file's colours as they are written (no light, no tone mapping), else `color`. */
function cloudMaterial(three: Three, o: { coloured: boolean; color: number }): THREE.MeshBasicMaterial {
  const material = new three.MeshBasicMaterial({ vertexColors: o.coloured, color: o.coloured ? 0xffffff : o.color, toneMapped: false });
  material.onBeforeCompile = (shader) => {
    shader.vertexShader = shader.vertexShader.replace("#include <common>", `#include <common>\n${CENTRE_PARS}`).replace("#include <project_vertex>", CORNER);
  };
  return material;
}

/** The cloud of the points of `points` (a geometry of `position` and maybe `color`, with its bounding box), drawn as squares of side `size`. */
export function cloudMesh(
  three: Three,
  points: THREE.BufferGeometry,
  o: { size: number; coloured: boolean; color: number },
): THREE.Mesh<THREE.InstancedBufferGeometry, THREE.MeshBasicMaterial> {
  return new three.Mesh(cloudGeometry(three, points, o.size), cloudMaterial(three, o));
}

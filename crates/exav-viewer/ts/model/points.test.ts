import * as three from "three";
import type * as THREE from "three";
import { describe, expect, it } from "vitest";

import { cloudMesh, pointSize } from "./points.js";

/** A geometry of the points a reader gives: `position`, and `color` when coloured. */
const pointsOf = (position: number[], colour?: number[]) => {
  const g = new three.BufferGeometry();
  g.setAttribute("position", new three.BufferAttribute(new Float32Array(position), 3));
  if (colour) g.setAttribute("color", new three.BufferAttribute(new Float32Array(colour), 3));
  g.computeBoundingBox();
  return g;
};

describe("a point cloud's points", () => {
  it("are triangles placed in the vertex shader, not GL points", () => {
    const mesh = cloudMesh(three, pointsOf([0, 0, 0]), { size: 0.5, coloured: false, color: 0x112233 });
    const basic = three.ShaderLib.basic.vertexShader;
    // A three that words these otherwise must be looked at again.
    expect(basic).toContain("#include <common>");
    expect(basic).toContain("#include <project_vertex>");
    const shader = { vertexShader: basic } as THREE.WebGLProgramParametersWithUniforms;
    mesh.material.onBeforeCompile(shader, null as never);
    expect(shader.vertexShader).not.toContain("gl_PointSize");
    expect(shader.vertexShader).not.toContain("#include <project_vertex>");
    expect(shader.vertexShader).toContain("attribute vec3 centre;");
    // The corner is added to the centre after the model-view transform.
    expect(shader.vertexShader).toMatch(/mvPosition = modelViewMatrix \* vec4\( centre, 1\.0 \);\s*mvPosition\.xy \+= position\.xy;\s*gl_Position = projectionMatrix \* mvPosition;/);
    expect(mesh.isMesh).toBe(true);
    expect((mesh as unknown as THREE.Points).isPoints).toBeUndefined();
  });

  it("are one square drawn once for each point, sharing the reader's arrays", () => {
    const points = pointsOf([0, 0, 0, 10, 0, 0, 0, 4, 2], [1, 0, 0, 0, 1, 0, 0, 0, 1]);
    const { geometry } = cloudMesh(three, points, { size: 2, coloured: true, color: 0x112233 });
    expect(geometry.isInstancedBufferGeometry).toBe(true);
    expect(geometry.instanceCount).toBe(3);
    // The square: 4 vertices of side 2 around the origin, 2 triangles.
    expect(Array.from(geometry.getAttribute("position").array)).toEqual([-1, -1, 0, 1, -1, 0, 1, 1, 0, -1, 1, 0]);
    expect(geometry.index!.count).toBe(6);
    const centre = geometry.getAttribute("centre") as THREE.InstancedBufferAttribute;
    const colour = geometry.getAttribute("color") as THREE.InstancedBufferAttribute;
    expect(centre.isInstancedBufferAttribute).toBe(true);
    expect(colour.isInstancedBufferAttribute).toBe(true);
    expect(centre.array).toBe(points.getAttribute("position").array);
    expect(colour.array).toBe(points.getAttribute("color").array);
    // No colours in the file: none in the geometry.
    const plain = cloudMesh(three, pointsOf([0, 0, 0, 1, 1, 1]), { size: 1, coloured: false, color: 0 }).geometry;
    expect(plain.instanceCount).toBe(2);
    expect(plain.hasAttribute("color")).toBe(false);
  });

  it("have the points' box, and a sphere around the points and their squares", () => {
    const { geometry } = cloudMesh(three, pointsOf([0, 0, 0, 10, 0, 0, 0, 4, 2]), { size: 1, coloured: false, color: 0 });
    expect(geometry.boundingBox!.min.toArray()).toEqual([0, 0, 0]);
    expect(geometry.boundingBox!.max.toArray()).toEqual([10, 4, 2]);
    const sphere = geometry.boundingSphere!;
    expect(sphere.center.toArray()).toEqual([5, 2, 1]);
    // Half the box's diagonal and a square's half diagonal.
    expect(sphere.radius).toBeCloseTo(Math.hypot(10, 4, 2) / 2 + Math.SQRT1_2, 10);
  });

  it("are unlit, in the file's colours as they are written, else the surface colour", () => {
    const plain = cloudMesh(three, pointsOf([0, 0, 0]), { size: 1, coloured: false, color: 0x112233 }).material;
    expect(plain.toneMapped).toBe(false);
    expect(plain.vertexColors).toBe(false);
    expect(plain.color.getHex()).toBe(0x112233);
    const coloured = cloudMesh(three, pointsOf([0, 0, 0], [1, 1, 1]), { size: 1, coloured: true, color: 0x112233 }).material;
    expect(coloured.vertexColors).toBe(true);
    expect(coloured.color.getHex()).toBe(0xffffff);
  });

  it("are as big as the cloud is sparse, within a share of its longest side", () => {
    const flat = { x: 100, y: 100, z: 0 };
    // 10000 points over a 100 by 100 square: a spacing of 1.
    expect(pointSize(10000, flat)).toBeCloseTo(1, 10);
    // Four times the points, half the size.
    expect(pointSize(40000, flat)).toBeCloseTo(0.5, 10);
    // Very dense: the smallest, a thousandth of the side.
    expect(pointSize(1e9, flat)).toBeCloseTo(0.1, 10);
    // A few: the largest, a twentieth.
    expect(pointSize(1, flat)).toBeCloseTo(5, 10);
    // A single point, a line, nothing: no size of zero or not a number.
    for (const size of [{ x: 0, y: 0, z: 0 }, { x: 5, y: 0, z: 0 }]) {
      const s = pointSize(1, size);
      expect(s).toBeGreaterThan(0);
      expect(Number.isFinite(s)).toBe(true);
    }
  });
});

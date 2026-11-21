import * as three from "three";
import type * as THREE from "three";
import { describe, expect, it } from "vitest";

import { cloudMaterial, pointSize, SIZED, SIZING } from "./points.js";

describe("a point cloud's points", () => {
  it("are sized by the line of three's shader that this replaces", () => {
    // A three that words the line otherwise must be looked at again.
    expect(three.ShaderLib.points.vertexShader).toContain(SIZING);
  });

  it("have the shader's sizing patched in, and nothing else in it changed", () => {
    const material = cloudMaterial(three, { size: 0.5, coloured: false, color: 0x112233 });
    const shader = { vertexShader: three.ShaderLib.points.vertexShader } as THREE.WebGLProgramParametersWithUniforms;
    material.onBeforeCompile(shader, null as never);
    expect(shader.vertexShader).toContain(SIZED);
    expect(shader.vertexShader).not.toContain(SIZING);
    expect(shader.vertexShader.replace(SIZED, SIZING)).toBe(three.ShaderLib.points.vertexShader);
    expect(material.sizeAttenuation).toBe(true);
    expect(material.toneMapped).toBe(false);
    expect(material.vertexColors).toBe(false);
    expect(material.color.getHex()).toBe(0x112233);
    // The file's colours as written.
    const coloured = cloudMaterial(three, { size: 1, coloured: true, color: 0x112233 });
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

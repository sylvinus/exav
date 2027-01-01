import * as three from "three";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { ImageMeta, MapMeta, MaterialMeta } from "./engine.js";
import { batchMaterial, createTextures, decodeImages } from "./materials.js";

afterEach(() => vi.unstubAllGlobals());

const bitmap = (width: number, height: number) => ({ width, height, close: vi.fn() }) as unknown as ImageBitmap;

describe("the images of a glTF", () => {
  const image = (width: number, height: number, decode: [number, number]): ImageMeta => ({ mime: "image/png", width, height, decode });
  const signal = new AbortController().signal;

  it("are decoded at the size the engine allowed, scaled by the browser while it decodes", async () => {
    const calls: Record<string, unknown>[] = [];
    vi.stubGlobal(
      "createImageBitmap",
      vi.fn(async (_blob: Blob, options: Record<string, unknown>) => {
        calls.push(options);
        return bitmap((options.resizeWidth as number) ?? 100, (options.resizeHeight as number) ?? 50);
      }),
    );
    const { bitmaps, failed } = await decodeImages([image(100, 50, [100, 50]), image(16_384, 8_192, [8_192, 4_096])], [new Uint8Array(1), new Uint8Array(1)], signal);
    expect(failed).toBe(0);
    expect(bitmaps.map((b) => [b!.width, b!.height])).toEqual([
      [100, 50],
      [8_192, 4_096],
    ]);
    // Colour, alpha and orientation as the file has them; a resize only for the image that was scaled.
    expect(calls[0]).toMatchObject({ premultiplyAlpha: "none", colorSpaceConversion: "none", imageOrientation: "none" });
    expect(calls[0]).not.toHaveProperty("resizeWidth");
    expect(calls[1]).toMatchObject({ resizeWidth: 8_192, resizeHeight: 4_096, resizeQuality: "high" });
  });

  it("are drawn smaller when the browser ignored the resize, and one it cannot decode is counted", async () => {
    const drawn: number[][] = [];
    class Canvas {
      constructor(
        public width: number,
        public height: number,
      ) {}
      getContext() {
        return { imageSmoothingQuality: "low", drawImage: (_: unknown, ...a: number[]) => drawn.push(a) };
      }
    }
    vi.stubGlobal("OffscreenCanvas", Canvas);
    let n = 0;
    vi.stubGlobal(
      "createImageBitmap",
      vi.fn(async (source: unknown) => {
        if (source instanceof Canvas) return bitmap(source.width, source.height);
        // The first decodes whole, the second does not decode.
        if (n++ === 1) throw new Error("bad image");
        return bitmap(400, 200);
      }),
    );
    const { bitmaps, failed } = await decodeImages([image(400, 200, [100, 50]), image(8, 8, [8, 8])], [new Uint8Array(1), new Uint8Array(1)], signal);
    expect(drawn).toEqual([[0, 0, 100, 50]]);
    expect(bitmaps[0]).toMatchObject({ width: 100, height: 50 });
    expect(bitmaps[1]).toBeNull();
    expect(failed).toBe(1);
  });

  it("are closed, and the decoding stops, when the session is", async () => {
    const abort = new AbortController();
    const made: ImageBitmap[] = [];
    vi.stubGlobal(
      "createImageBitmap",
      vi.fn(async () => {
        abort.abort();
        made.push(bitmap(1, 1));
        return made.at(-1)!;
      }),
    );
    const images = Array.from({ length: 10 }, () => image(1, 1, [1, 1]));
    await expect(decodeImages(images, images.map(() => new Uint8Array(1)), abort.signal)).rejects.toThrow("aborted");
    expect(made.length).toBeLessThan(10);
    for (const b of made) expect(b.close).toHaveBeenCalled();
  });
});

describe("the textures of a glTF material", () => {
  const map = (o: Partial<MapMeta> = {}): MapMeta => ({ image: 0, coord: 0, wrapS: "repeat", wrapT: "repeat", nearest: false, transform: null, ...o });
  const material = (o: Partial<MaterialMeta> = {}): MaterialMeta => ({
    alpha: "opaque",
    cutoff: 0,
    opacity: 1,
    unlit: false,
    doubleSided: true,
    emissive: [0, 0, 0],
    pbr: false,
    metallic: 1,
    roughness: 1,
    specGloss: null,
    ior: null,
    specular: null,
    clearcoat: null,
    base: null,
    emissiveMap: null,
    normal: null,
    normalScale: 1,
    occlusion: null,
    occlusionStrength: 1,
    metalRough: null,
    ...o,
  });

  it("are the image seen through the map's wrap, sampling, coordinates and transform, in the colour space of what they hold", () => {
    const textures = createTextures(three, [bitmap(4, 4)]);
    const base = textures.texture(map({ wrapS: "clamp", wrapT: "mirror", nearest: true, coord: 1, transform: [0, 4, 0.5, -2, 0, 0.25] }), true)!;
    expect(base.colorSpace).toBe(three.SRGBColorSpace);
    expect([base.wrapS, base.wrapT]).toEqual([three.ClampToEdgeWrapping, three.MirroredRepeatWrapping]);
    expect(base.magFilter).toBe(three.NearestFilter);
    expect(base.channel).toBe(1);
    expect(base.flipY).toBe(false);
    expect(base.matrixAutoUpdate).toBe(false);
    // Row by row: (u, v) goes to (4 v + 0.5, -2 u + 0.25).
    expect(base.matrix.toArray()).toEqual([0, -2, 0, 4, 0, 0, 0.5, 0.25, 1]);
    const data = textures.texture(map(), false)!;
    expect(data.colorSpace).toBe(three.NoColorSpace);
    expect(data.magFilter).toBe(three.LinearFilter);
    // One upload for an image, whatever way it is sampled.
    expect(data.source).toBe(base.source);
    // No map, or an image that did not decode, is none.
    expect(textures.texture(null, true)).toBeNull();
    expect(createTextures(three, [null]).texture(map(), true)).toBeNull();
    const bitmaps = [bitmap(4, 4)];
    createTextures(three, bitmaps).dispose();
    expect(bitmaps[0]!.close).toHaveBeenCalled();
  });

  it("are the colour the surface is drawn in, white where a map or the vertices give it", () => {
    const textures = createTextures(three, [bitmap(4, 4)]);
    const draw = (material: MaterialMeta | null, coloured = false) => batchMaterial(three, { material, coloured, surface: 0x123456, textures });
    const plain = draw(null) as three.MeshStandardMaterial;
    expect([plain.color.getHex(), plain.vertexColors]).toEqual([0x123456, false]);
    expect((draw(null, true) as three.MeshStandardMaterial).color.getHex()).toBe(0xffffff);
    // A glTF material is its own colour, white with nothing to multiply; another format's takes the viewer's.
    for (const own of [{ pbr: true }, { unlit: true }]) expect((draw(material(own)) as three.MeshStandardMaterial).color.getHex()).toBe(0xffffff);
    expect((draw(material()) as three.MeshStandardMaterial).color.getHex()).toBe(0x123456);
    const dressed = draw(material({ base: map(), normal: map({ coord: 1 }), normalScale: 0.5, occlusion: map(), occlusionStrength: 0.25 })) as three.MeshStandardMaterial;
    expect(dressed.color.getHex()).toBe(0xffffff);
    expect(dressed.map).not.toBeNull();
    expect(dressed.normalMap!.channel).toBe(1);
    // Y turned over, as three.js needs without tangents in the geometry.
    expect(dressed.normalScale.toArray()).toEqual([0.5, -0.5]);
    expect([dressed.aoMap !== null, dressed.aoMapIntensity]).toEqual([true, 0.25]);
  });

  it("hide their back unless they are double sided; the plain material shows both sides", () => {
    const textures = createTextures(three, [bitmap(4, 4)]);
    const draw = (m: MaterialMeta | null) => batchMaterial(three, { material: m, coloured: false, surface: 0, textures });
    expect(draw(null).side).toBe(three.DoubleSide);
    expect(draw(material()).side).toBe(three.DoubleSide);
    expect(draw(material({ doubleSided: false })).side).toBe(three.FrontSide);
    expect(draw(material({ doubleSided: false, unlit: true })).side).toBe(three.FrontSide);
    expect(draw(material({ doubleSided: false, alpha: "blend" })).side).toBe(three.FrontSide);
  });

  it("have the alpha mode, the unlit colour and the metal and rough the file says, and the viewer's own values where it says none", () => {
    const textures = createTextures(three, [bitmap(4, 4)]);
    const draw = (m: MaterialMeta) => batchMaterial(three, { material: m, coloured: false, surface: 0, textures });
    const mask = draw(material({ alpha: "mask", cutoff: 0.3, opacity: 0.5 }));
    expect([mask.alphaTest, mask.transparent, mask.opacity]).toEqual([0.3, false, 0.5]);
    const blend = draw(material({ alpha: "blend", opacity: 0.4 }));
    expect([blend.transparent, blend.depthWrite, blend.opacity]).toEqual([true, false, 0.4]);
    const opaque = draw(material());
    expect([opaque.transparent, opaque.alphaTest]).toEqual([false, 0]);
    const unlit = draw(material({ unlit: true, base: map() }));
    expect(unlit).toBeInstanceOf(three.MeshBasicMaterial);
    expect(unlit.toneMapped).toBe(false);
    // A material of a format with no metal and rough of its own has the viewer's.
    const without = draw(material({ metallic: 1, roughness: 1 })) as three.MeshStandardMaterial;
    expect([without.metalness, without.roughness, without.metalnessMap]).toEqual([0.15, 0.55, null]);
    const factors = draw(material({ pbr: true, metallic: 1, roughness: 0.2 })) as three.MeshStandardMaterial;
    expect([factors.metalness, factors.roughness, factors.metalnessMap]).toEqual([1, 0.2, null]);
    const mr = draw(material({ pbr: true, metalRough: map(), metallic: 0.8, roughness: 0.3 })) as three.MeshStandardMaterial;
    expect([mr.metalness, mr.roughness]).toEqual([0.8, 0.3]);
    expect(mr.metalnessMap).toBe(mr.roughnessMap);
    const glow = draw(material({ emissive: [0.5, 0.25, 1] })) as three.MeshStandardMaterial;
    expect(glow.emissive.toArray()).toEqual([0.5, 0.25, 1]);
  });

  it("take the index of refraction, the specular and the clearcoat layer of a physical material", () => {
    const textures = createTextures(three, [bitmap(4, 4)]);
    const draw = (m: MaterialMeta) => batchMaterial(three, { material: m, coloured: false, surface: 0, textures }) as three.MeshPhysicalMaterial;
    expect(draw(material({ pbr: true })).type).toBe("MeshStandardMaterial");
    const ior = draw(material({ pbr: true, ior: 2, metallic: 0, roughness: 0.4 }));
    expect([ior.type, ior.ior, ior.metalness, ior.roughness]).toEqual(["MeshPhysicalMaterial", 2, 0, 0.4]);
    const specular = draw(material({ pbr: true, specular: { factor: 0.5, color: [1, 0.5, 2], map: map(), colorMap: map({ coord: 1 }) } }));
    expect([specular.ior, specular.specularIntensity, specular.specularColor.toArray()]).toEqual([1.5, 0.5, [1, 0.5, 2]]);
    expect([specular.specularIntensityMap!.colorSpace, specular.specularColorMap!.colorSpace, specular.specularColorMap!.channel]).toEqual([three.NoColorSpace, three.SRGBColorSpace, 1]);
    const coat = draw(material({ pbr: true, clearcoat: { factor: 0.8, roughness: 0.1, map: map(), roughnessMap: map(), normal: map(), normalScale: 0.5 } }));
    expect([coat.clearcoat, coat.clearcoatRoughness, coat.clearcoatNormalScale.toArray()]).toEqual([0.8, 0.1, [0.5, -0.5]]);
    expect([coat.clearcoatMap !== null, coat.clearcoatRoughnessMap !== null, coat.clearcoatNormalMap !== null]).toEqual([true, true, true]);
  });

  it("make metal and rough of specular and glossiness in the shader of a material that has maps of them", () => {
    const textures = createTextures(three, [bitmap(4, 4)]);
    const made = batchMaterial(three, {
      material: material({ pbr: true, base: map(), specGloss: { specular: [1, 0.5, 0], glossiness: 0.75, map: map({ coord: 1 }) } }),
      coloured: false,
      surface: 0,
      textures,
    }) as three.MeshStandardMaterial;
    expect([made.metalnessMap, made.roughnessMap!.colorSpace, made.roughnessMap!.channel]).toEqual([null, three.SRGBColorSpace, 1]);
    const shader = { uniforms: {} as Record<string, { value: unknown }>, fragmentShader: three.ShaderLib.standard.fragmentShader };
    made.onBeforeCompile(shader as unknown as Parameters<three.Material["onBeforeCompile"]>[0], {} as three.WebGLRenderer);
    expect((shader.uniforms.specGlossSpecular!.value as three.Vector3).toArray()).toEqual([1, 0.5, 0]);
    expect(shader.uniforms.specGlossGlossiness!.value).toBe(0.75);
    // Both of three.js's chunks are replaced, so neither factor is its own.
    expect(shader.fragmentShader).not.toContain("#include <roughnessmap_fragment>");
    expect(shader.fragmentShader).not.toContain("#include <metalnessmap_fragment>");
    expect(shader.fragmentShader).toContain("float roughnessFactor = 1.0 - specGlossTexel.a;");
    expect(shader.fragmentShader).toContain("metalnessFactor = clamp(");
  });
});

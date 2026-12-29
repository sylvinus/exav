/**
 * The images of a glTF, OBJ or 3MF model decoded by the browser, and the
 * three.js materials they dress. The engine has already checked each image's size from
 * its header against the limits (`maxTextureBytes`, `maxTextureSize`,
 * `maxTextures`): nothing here decodes an image it did not send.
 */
import type * as THREE from "three";

import type { ImageMeta, MapMeta, MaterialMeta } from "./engine.js";

type Three = typeof THREE;

/** Images decoded at once. */
const DECODING = 4;

/** Light and rough, where the file says nothing of a material's own. */
const METALNESS = 0.15;
const ROUGHNESS = 0.55;

/**
 * Draws `bitmap` at `width` by `height`, for a browser that did not scale it
 * while decoding.
 */
async function shrink(bitmap: ImageBitmap, width: number, height: number): Promise<ImageBitmap> {
  const canvas = typeof OffscreenCanvas === "function" ? new OffscreenCanvas(width, height) : Object.assign(document.createElement("canvas"), { width, height });
  const ctx = canvas.getContext("2d") as CanvasRenderingContext2D | OffscreenCanvasRenderingContext2D | null;
  if (!ctx) return bitmap;
  ctx.imageSmoothingQuality = "high";
  ctx.drawImage(bitmap, 0, 0, width, height);
  const out = await createImageBitmap(canvas, { premultiplyAlpha: "none" });
  bitmap.close();
  return out;
}

/** One image as the browser reads it, scaled to what the engine said while it decodes. */
async function decode(image: ImageMeta, bytes: Uint8Array): Promise<ImageBitmap> {
  const [width, height] = image.decode;
  const scaled = width !== image.width || height !== image.height;
  const blob = new Blob([bytes as BlobPart], { type: image.mime });
  const bitmap = await createImageBitmap(blob, {
    premultiplyAlpha: "none",
    colorSpaceConversion: "none",
    imageOrientation: "none",
    ...(scaled && { resizeWidth: width, resizeHeight: height, resizeQuality: "high" as const }),
  });
  return bitmap.width > width || bitmap.height > height ? shrink(bitmap, width, height) : bitmap;
}

/**
 * The bitmap of each image, null for one the browser could not decode, and
 * how many those are. Stops at once when `signal` aborts, closing what it has.
 */
export async function decodeImages(images: ImageMeta[], bytes: Uint8Array[], signal: AbortSignal): Promise<{ bitmaps: (ImageBitmap | null)[]; failed: number }> {
  const bitmaps: (ImageBitmap | null)[] = images.map(() => null);
  let failed = 0;
  if (typeof createImageBitmap !== "function") return { bitmaps, failed: images.length };
  let next = 0;
  const worker = async () => {
    while (next < images.length && !signal.aborted) {
      const i = next++;
      try {
        bitmaps[i] = await decode(images[i]!, bytes[i]!);
      } catch {
        failed++;
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(DECODING, images.length) }, worker));
  if (signal.aborted) {
    for (const b of bitmaps) b?.close();
    throw new DOMException("aborted", "AbortError");
  }
  return { bitmaps, failed };
}

/** The textures of a model, made of its decoded images. */
export interface Textures {
  /** A texture of `map`, null where there is no map or its image did not decode. `colour`: the image is sRGB colour, not data. */
  texture(map: MapMeta | null, colour: boolean): THREE.Texture | null;
  /** Frees the textures and closes the bitmaps. */
  dispose(): void;
}

const WRAPS = { repeat: "RepeatWrapping", mirror: "MirroredRepeatWrapping", clamp: "ClampToEdgeWrapping" } as const;

export function createTextures(three: Three, bitmaps: (ImageBitmap | null)[]): Textures {
  // One source for each image, shared by the textures that differ in the way they sample it.
  const roots = new Map<number, THREE.Texture>();
  const made: THREE.Texture[] = [];
  return {
    texture(map, colour) {
      const bitmap = map && bitmaps[map.image];
      if (!map || !bitmap) return null;
      let root = roots.get(map.image);
      if (!root) {
        // The engine gives coordinates that start at the top of the image (an OBJ's and a 3MF's it turns), which is how it is uploaded.
        root = new three.Texture(bitmap);
        root.flipY = false;
        roots.set(map.image, root);
      }
      const t = root.clone();
      t.colorSpace = colour ? three.SRGBColorSpace : three.NoColorSpace;
      t.wrapS = three[WRAPS[map.wrapS]];
      t.wrapT = three[WRAPS[map.wrapT]];
      if (map.nearest) {
        t.magFilter = three.NearestFilter;
        t.minFilter = three.NearestMipmapLinearFilter;
      }
      t.channel = map.coord;
      if (map.transform) {
        const [a, b, c, d, e, f] = map.transform;
        t.matrixAutoUpdate = false;
        t.matrix.set(a, b, c, d, e, f, 0, 0, 1);
      }
      made.push(t);
      return t;
    },
    dispose() {
      for (const t of made) t.dispose();
      for (const b of bitmaps) b?.close();
    },
  };
}

/**
 * What a batch of triangles is drawn with. `material` null is the plain one:
 * the vertices' colours, or `surface`, on both sides. The batch's colour
 * factor is already in its vertices' colours, which `coloured` says it has. A
 * material that is not `doubleSided` hides the back of its triangles.
 */
export function batchMaterial(three: Three, o: { material: MaterialMeta | null; coloured: boolean; surface: number; textures: Textures }): THREE.Material {
  const { material: m, coloured, surface, textures } = o;
  if (!m) return new three.MeshStandardMaterial({ color: coloured ? 0xffffff : surface, vertexColors: coloured, metalness: METALNESS, roughness: ROUGHNESS, side: three.DoubleSide });
  const map = textures.texture(m.base, true);
  const common = {
    // What the texture or the vertices multiply. A glTF material with neither is white.
    color: coloured || map || m.pbr || m.unlit ? 0xffffff : surface,
    vertexColors: coloured,
    map,
    side: m.doubleSided ? three.DoubleSide : three.FrontSide,
    opacity: m.opacity,
    ...(m.alpha === "mask" && { alphaTest: m.cutoff }),
    ...(m.alpha === "blend" && { transparent: true, depthWrite: false }),
  };
  // The colour as it is: no light, no tone mapping.
  if (m.unlit) return new three.MeshBasicMaterial({ ...common, toneMapped: false });
  const rough = textures.texture(m.metalRough, false);
  const normal = textures.texture(m.normal, false);
  const lit = {
    ...common,
    metalness: m.pbr ? m.metallic : METALNESS,
    roughness: m.pbr ? m.roughness : ROUGHNESS,
    metalnessMap: rough,
    roughnessMap: rough,
    emissive: new three.Color().setRGB(m.emissive[0], m.emissive[1], m.emissive[2], three.LinearSRGBColorSpace),
    emissiveMap: textures.texture(m.emissiveMap, true),
    normalMap: normal,
    // No tangents are given, so three.js takes them from the texture
    // coordinates, which start at the top: the map's Y points the other way.
    normalScale: new three.Vector2(m.normalScale, -m.normalScale),
    aoMap: textures.texture(m.occlusion, false),
    aoMapIntensity: m.occlusionStrength,
  };
  if (m.specGloss) return specGlossMaterial(three, lit, m.specGloss, textures);
  if (m.ior === null && !m.specular && !m.clearcoat) return new three.MeshStandardMaterial(lit);
  const { specular: s, clearcoat: c } = m;
  return new three.MeshPhysicalMaterial({
    ...lit,
    ...(m.ior !== null && { ior: m.ior }),
    ...(s && {
      specularIntensity: s.factor,
      specularColor: new three.Color().setRGB(s.color[0], s.color[1], s.color[2], three.LinearSRGBColorSpace),
      // Its alpha is read.
      specularIntensityMap: textures.texture(s.map, false),
      specularColorMap: textures.texture(s.colorMap, true),
    }),
    ...(c && {
      clearcoat: c.factor,
      clearcoatRoughness: c.roughness,
      clearcoatMap: textures.texture(c.map, false),
      clearcoatRoughnessMap: textures.texture(c.roughnessMap, false),
      clearcoatNormalMap: textures.texture(c.normal, false),
      clearcoatNormalScale: new three.Vector2(c.normalScale, -c.normalScale),
    }),
  });
}

/**
 * The conversion Khronos publishes with `KHR_materials_pbrSpecularGlossiness`,
 * as the engine does it for a material with no map. `diffuseColor` holds the
 * diffuse colour; `specGlossTexel` the specular colour and, in alpha, the glossiness.
 */
const SPEC_GLOSS = `
float metalnessFactor;
{
  vec3 specGlossDiffuse = diffuseColor.rgb;
  vec3 specGlossColor = specGlossTexel.rgb;
  float oneMinusStrength = 1.0 - max( specGlossColor.r, max( specGlossColor.g, specGlossColor.b ) );
  vec3 weights = vec3( 0.299, 0.587, 0.114 );
  float specularBrightness = sqrt( dot( weights, specGlossColor * specGlossColor ) );
  metalnessFactor = 0.0;
  if ( specularBrightness >= 0.04 ) {
    float b = sqrt( dot( weights, specGlossDiffuse * specGlossDiffuse ) ) * oneMinusStrength / 0.96 + specularBrightness - 0.08;
    float c = 0.04 - specularBrightness;
    metalnessFactor = clamp( ( sqrt( max( b * b - 0.16 * c, 0.0 ) ) - b ) / 0.08, 0.0, 1.0 );
  }
  vec3 fromDiffuse = specGlossDiffuse * oneMinusStrength / 0.96 / max( 1.0 - metalnessFactor, 1e-6 );
  vec3 fromSpecular = ( specGlossColor - 0.04 * ( 1.0 - metalnessFactor ) ) / max( metalnessFactor, 1e-6 );
  diffuseColor.rgb = clamp( mix( fromDiffuse, fromSpecular, metalnessFactor * metalnessFactor ), 0.0, 1.0 );
}
`;

/** A standard material whose metal and rough are made of specular and glossiness in its shader. */
function specGlossMaterial(three: Three, lit: THREE.MeshStandardMaterialParameters, s: NonNullable<MaterialMeta["specGloss"]>, textures: Textures): THREE.Material {
  // In the roughness map's place, for three.js to give it its coordinates.
  const map = textures.texture(s.map, true);
  const material = new three.MeshStandardMaterial({ ...lit, metalnessMap: null, roughnessMap: map });
  material.onBeforeCompile = (shader) => {
    shader.uniforms.specGlossSpecular = { value: new three.Vector3(...s.specular) };
    shader.uniforms.specGlossGlossiness = { value: s.glossiness };
    shader.fragmentShader =
      "uniform vec3 specGlossSpecular;\nuniform float specGlossGlossiness;\n" +
      shader.fragmentShader
        .replace(
          "#include <roughnessmap_fragment>",
          `vec4 specGlossTexel = vec4( specGlossSpecular, specGlossGlossiness );
#ifdef USE_ROUGHNESSMAP
  specGlossTexel *= texture2D( roughnessMap, vRoughnessMapUv );
#endif
float roughnessFactor = 1.0 - specGlossTexel.a;`,
        )
        .replace("#include <metalnessmap_fragment>", SPEC_GLOSS);
  };
  return material;
}

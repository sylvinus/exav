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
    // What the texture or the vertices multiply.
    color: coloured || map ? 0xffffff : surface,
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
  return new three.MeshStandardMaterial({
    ...common,
    // The factors apply to the map's channels; without a map they are not the file's say here.
    metalness: rough ? m.metallic : METALNESS,
    roughness: rough ? m.roughness : ROUGHNESS,
    metalnessMap: rough,
    roughnessMap: rough,
    emissive: new three.Color().setRGB(m.emissive[0], m.emissive[1], m.emissive[2], three.LinearSRGBColorSpace),
    emissiveMap: textures.texture(m.emissiveMap, true),
    normalMap: normal,
    normalScale: new three.Vector2(m.normalScale, m.normalScale),
    aoMap: textures.texture(m.occlusion, false),
    aoMapIntensity: m.occlusionStrength,
  });
}

//! glTF materials, and the images their maps are made of.
//!
//! Read from a material: `baseColorFactor` and `baseColorTexture` (or, with
//! `KHR_materials_pbrSpecularGlossiness`, `diffuseFactor` and
//! `diffuseTexture`), `alphaMode` and `alphaCutoff`, `emissiveFactor`
//! (times `KHR_materials_emissive_strength`) and `emissiveTexture`,
//! `normalTexture`, `occlusionTexture`, `metallicRoughnessTexture` with the
//! metallic and roughness factors, `KHR_materials_unlit` and `doubleSided`:
//! a material that is not double sided hides the back of its triangles, as
//! the specification says, the default material of a primitive with none
//! included. Each map's
//! `texCoord` (0 or 1), `KHR_texture_transform`, sampler (wrap modes and
//! nearest sampling) and image (PNG, JPEG or WebP, from a buffer view, a
//! `data:` URI or a file among those given).
//!
//! Not read: every other material extension (clearcoat, transmission,
//! sheen, specular, volume, iridescence...), the specular and glossiness
//! texture, `KHR_texture_basisu` and other formats of image, texture
//! coordinates from the third set on, and vertex alpha.

use std::borrow::Cow;
use std::collections::HashMap;

use super::{Doc, Value, base64};
use crate::formats::mesh::{AlphaMode, Map, Material, Materials, UV_SETS, Wrap};

/// Where an image's bytes are.
#[derive(PartialEq, Eq, Hash)]
enum Source {
    /// A buffer view.
    View(usize),
    /// A file, by the URI the document writes it.
    File(String),
    /// A `data:` URI: the image's own number, not the text.
    Embedded(usize),
}

/// What the document's materials and images have come to so far.
#[derive(Default)]
pub(super) struct Table {
    resolved: HashMap<usize, Resolved>,
    /// The materials and images, for the scene.
    pub all: Materials,
    sources: HashMap<Source, Option<u32>>,
    /// The material of a primitive with none, once it is made.
    default: Option<Resolved>,
}

impl Table {
    /// A table that copies at most `max_copy` bytes of images.
    pub(super) fn with_room(max_copy: u64) -> Self {
        Self {
            all: Materials::with_room(max_copy),
            ..Self::default()
        }
    }
}

/// A material as the reader of primitives uses it.
#[derive(Clone, Copy)]
pub(super) struct Resolved {
    /// Linear, multiplied into the vertices' colours.
    pub factor: [f32; 3],
    /// Linear, added to them: the emission of a material with no map.
    pub emissive: [f32; 3],
    /// The material the triangles are drawn with; `None` for one the
    /// vertices' colours say everything of.
    pub id: Option<u32>,
    /// The sets of texture coordinates its maps use, one bit each.
    pub sets: u8,
}

/// A finite number, else `default`.
fn finite(v: Option<f64>, default: f64) -> f64 {
    v.filter(|v| v.is_finite()).unwrap_or(default)
}

/// `N` numbers, each finite or else its `default`; all of them `default` for
/// anything that is not `N` numbers.
fn numbers<const N: usize>(v: Option<&Value>, default: [f64; N]) -> [f64; N] {
    v.and_then(|v| v.numbers(N)).map_or(default, |v| {
        std::array::from_fn(|i| finite(Some(v[i]), default[i]))
    })
}

impl<'a> Doc<'a> {
    /// The material of a primitive: `None` is glTF's default one.
    pub(super) fn resolve(&mut self, index: Option<usize>) -> Resolved {
        let Some(index) = index else {
            return self.default();
        };
        if let Some(r) = self.table.resolved.get(&index) {
            return *r;
        }
        let r = match self.list("materials").get(index) {
            Some(m) => self.build(m),
            None => self.default(),
        };
        self.table.resolved.insert(index, r);
        r
    }

    /// The default material: white, with no light of its own, and, as every
    /// material that does not say otherwise, drawn on its front side only.
    fn default(&mut self) -> Resolved {
        if let Some(r) = self.table.default {
            return r;
        }
        let r = Resolved {
            factor: [1.0; 3],
            emissive: [0.0; 3],
            id: Some(self.table.all.add(Material {
                double_sided: false,
                ..Material::default()
            })),
            sets: 0,
        };
        self.table.default = Some(r);
        r
    }

    fn build(&mut self, m: &'a Value) -> Resolved {
        let ext = |name: &str| m.get("extensions").and_then(|e| e.get(name));
        let pbr = m.get("pbrMetallicRoughness");
        // The specification says to use this in place of the metallic and
        // roughness model where both are given.
        let glossy = ext("KHR_materials_pbrSpecularGlossiness");
        let unlit = ext("KHR_materials_unlit").is_some();
        let (colour, base_map) = match glossy {
            Some(g) => (g.get("diffuseFactor"), g.get("diffuseTexture")),
            None => (
                pbr.and_then(|p| p.get("baseColorFactor")),
                pbr.and_then(|p| p.get("baseColorTexture")),
            ),
        };
        let colour = numbers(colour, [1.0; 4]);
        let alpha = match m.get("alphaMode").and_then(Value::str) {
            Some("MASK") => AlphaMode::Mask(
                finite(m.get("alphaCutoff").and_then(Value::f64), 0.5).clamp(0.0, 1.0) as f32,
            ),
            Some("BLEND") => AlphaMode::Blend,
            _ => AlphaMode::Opaque,
        };
        let mut material = Material {
            alpha,
            opacity: match alpha {
                AlphaMode::Opaque => 1.0,
                _ => colour[3].clamp(0.0, 1.0) as f32,
            },
            unlit,
            double_sided: m.get("doubleSided").and_then(Value::bool).unwrap_or(false),
            ..Material::default()
        };
        let mut sets = 0u8;
        material.base = base_map.and_then(|t| self.map(t, &mut sets));
        if !unlit {
            material.emissive_map = m
                .get("emissiveTexture")
                .and_then(|t| self.map(t, &mut sets));
            if let Some(t) = m.get("normalTexture") {
                material.normal = self.map(t, &mut sets);
                material.normal_scale = finite(t.get("scale").and_then(Value::f64), 1.0) as f32;
            }
            if let Some(t) = m.get("occlusionTexture") {
                material.occlusion = self.map(t, &mut sets);
                material.occlusion_strength =
                    finite(t.get("strength").and_then(Value::f64), 1.0).clamp(0.0, 1.0) as f32;
            }
            if glossy.is_none()
                && let Some(p) = pbr
                && let Some(t) = p.get("metallicRoughnessTexture")
            {
                material.metal_rough = self.map(t, &mut sets);
                if material.metal_rough.is_some() {
                    material.metallic = finite(p.get("metallicFactor").and_then(Value::f64), 1.0)
                        .clamp(0.0, 1.0) as f32;
                    material.roughness = finite(p.get("roughnessFactor").and_then(Value::f64), 1.0)
                        .clamp(0.0, 1.0) as f32;
                }
            }
        }
        // The emission, as glTF gives it, is not drawn by a lit material
        // that has a map to dress: it goes to the material. Without any map,
        // adding it to the vertices' colours is as good, and merges the
        // material with the others that differ only by colour.
        let strength = finite(
            ext("KHR_materials_emissive_strength")
                .and_then(|s| s.get("emissiveStrength"))
                .and_then(Value::f64),
            1.0,
        );
        // A factor is the multiplier of a texture: with one that cannot be
        // drawn, there is no emission.
        let emission =
            if unlit || m.get("emissiveTexture").is_some() && material.emissive_map.is_none() {
                [0.0; 3]
            } else {
                numbers(m.get("emissiveFactor"), [0.0; 3])
                    .map(|v| v * strength)
                    .map(|v| {
                        if v.is_finite() {
                            v.max(0.0) as f32
                        } else {
                            0.0
                        }
                    })
            };
        let mut resolved = Resolved {
            factor: [colour[0] as f32, colour[1] as f32, colour[2] as f32],
            emissive: [0.0; 3],
            id: None,
            sets,
        };
        if material.base.is_some() || material.emissive_map.is_some() {
            material.emissive = emission;
        } else {
            resolved.emissive = emission.map(|v| v.min(1.0));
        }
        if material != Material::default() {
            resolved.id = Some(self.table.all.add(material));
        }
        resolved
    }

    /// A texture reference (`textureInfo`) as a map, noting its set of
    /// coordinates in `sets`; `None` when it cannot be drawn here.
    fn map(&mut self, info: &Value, sets: &mut u8) -> Option<Map> {
        let texture = self.list("textures").get(info.get("index")?.usize()?)?;
        let mut coord = info.get("texCoord").and_then(Value::usize).unwrap_or(0);
        let mut transform = None;
        if let Some(t) = info
            .get("extensions")
            .and_then(|e| e.get("KHR_texture_transform"))
        {
            if let Some(c) = t.get("texCoord").and_then(Value::usize) {
                coord = c;
            }
            let offset = numbers(t.get("offset"), [0.0, 0.0]);
            let scale = numbers(t.get("scale"), [1.0, 1.0]);
            let rotation = finite(t.get("rotation").and_then(Value::f64), 0.0);
            let (s, c) = rotation.sin_cos();
            // Translation times rotation times scale.
            let m = [
                c * scale[0],
                s * scale[1],
                offset[0],
                -s * scale[0],
                c * scale[1],
                offset[1],
            ];
            transform = Some(m.map(|v| v as f32));
        }
        if coord >= UV_SETS {
            self.unsupported("texture coordinates from the third set");
            return None;
        }
        // A WebP image is the one a browser that reads it is meant to take.
        let source = texture
            .get("extensions")
            .and_then(|e| e.get("EXT_texture_webp"))
            .and_then(|w| w.get("source"))
            .or_else(|| texture.get("source"))
            .and_then(Value::usize);
        let Some(source) = source else {
            self.unsupported("texture without a PNG, JPEG or WebP image");
            return None;
        };
        let image = self.image(source)?;
        let sampler = texture
            .get("sampler")
            .and_then(Value::usize)
            .and_then(|s| self.list("samplers").get(s));
        let wrap = |key: &str| match sampler.and_then(|s| s.get(key)).and_then(Value::usize) {
            Some(33071) => Wrap::Clamp,
            Some(33648) => Wrap::Mirror,
            _ => Wrap::Repeat,
        };
        *sets |= 1 << coord;
        Some(Map {
            image,
            coord: coord as u8,
            wrap_s: wrap("wrapS"),
            wrap_t: wrap("wrapT"),
            nearest: sampler
                .and_then(|s| s.get("magFilter"))
                .and_then(Value::usize)
                == Some(9728),
            transform,
        })
    }

    /// The scene's number of the image `index`, read once.
    fn image(&mut self, index: usize) -> Option<u32> {
        let def = self.list("images").get(index);
        let source =
            def.and_then(
                |d| match (d.get("uri").and_then(Value::str), d.get("bufferView")) {
                    (Some(u), _) if u.starts_with("data:") => Some(Source::Embedded(index)),
                    (Some(u), _) => Some(Source::File(u.to_string())),
                    (None, Some(v)) => v.usize().map(Source::View),
                    _ => None,
                },
            );
        let Some(source) = source else {
            self.table.all.unreadable = self.table.all.unreadable.saturating_add(1);
            return None;
        };
        if let Some(&known) = self.table.sources.get(&source) {
            return known;
        }
        let found = self.image_bytes(&source, def);
        let copied = self.table.all.copy(found.as_deref());
        let id = self.table.all.keep(copied);
        self.table.sources.insert(source, id);
        id
    }

    fn image_bytes(&self, source: &Source, def: Option<&Value>) -> Option<Cow<'_, [u8]>> {
        match source {
            Source::File(uri) => self
                .files
                .iter()
                .find(|(f, _)| f == uri)
                .map(|(_, d)| Cow::Borrowed(*d)),
            Source::Embedded(_) => {
                let uri = def?.get("uri")?.str()?;
                let (_, payload) = uri.split_once(";base64,")?;
                base64(payload.as_bytes()).map(Cow::Owned)
            }
            Source::View(view) => {
                let length = self
                    .list("bufferViews")
                    .get(*view)?
                    .get("byteLength")?
                    .usize()?;
                let run = self.run(*view, 0, 1, length, Some(1)).ok()?;
                Some(Cow::Borrowed(run.bytes))
            }
        }
    }
}

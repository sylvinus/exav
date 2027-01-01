//! What a renderer needs to dress the triangles of a [`Scene`]: materials and
//! the images their maps are made of.
//!
//! A [`Material`] is the part of a glTF material that is drawn: its alpha,
//! emission, whether it is lit, which sides it draws, its metal and rough, the
//! layers over them and their maps. The base colour factor and the vertex
//! colours are not here: they are already multiplied into the vertices'
//! colours. An [`Image`] holds the
//! file's own bytes (PNG, JPEG or WebP, for a browser to decode) with the size
//! its header declares and the size the renderer is asked to decode it to,
//! both checked against [`TextureLimits`] before the bytes go anywhere. The
//! OBJ and 3MF readers make the same materials for their textures.

/// Most bytes of decoded RGBA (four a pixel) that the images of a model may
/// come to, by default.
pub const DEFAULT_MAX_TEXTURE_BYTES: u64 = 256 * 1024 * 1024;
/// Longest side, in pixels, an image is decoded at by default; a larger one
/// is scaled down.
pub const DEFAULT_MAX_TEXTURE_SIZE: u32 = 8192;
/// Most images of a model, by default.
pub const DEFAULT_MAX_TEXTURES: usize = 512;

/// What the images of a model may take. The maximum of each type is no limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextureLimits {
    /// Decoded RGBA of all the images, as the renderer will make them. An
    /// image that alone would take more as the file declares it is left out
    /// too: decoding it before scaling it down would take that much.
    pub max_bytes: u64,
    /// Longest side of a decoded image. A larger image is scaled to it.
    pub max_size: u32,
    /// Images; the ones the base colour and the emission use are kept first.
    pub max_count: usize,
}

impl Default for TextureLimits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_TEXTURE_BYTES,
            max_size: DEFAULT_MAX_TEXTURE_SIZE,
            max_count: DEFAULT_MAX_TEXTURES,
        }
    }
}

/// How a material's alpha is read.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum AlphaMode {
    #[default]
    Opaque,
    /// Fragments under the cutoff are not drawn.
    Mask(f32),
    Blend,
}

/// What a map does outside 0..1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Wrap {
    #[default]
    Repeat,
    Mirror,
    Clamp,
}

/// An image seen through a sampler, a set of texture coordinates and a
/// transform of them.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Map {
    /// Index into [`Scene::images`].
    pub image: u32,
    /// Index of the coordinates in [`Batch::uvs`](super::Batch::uvs).
    pub coord: u8,
    pub wrap_s: Wrap,
    pub wrap_t: Wrap,
    /// Nearest-neighbour sampling instead of a smooth one.
    pub nearest: bool,
    /// `KHR_texture_transform`: `[a, b, c, d, e, f]` takes `(u, v)` to
    /// `(a u + b v + c, d u + e v + f)`. `None` for the identity.
    pub transform: Option<[f32; 6]>,
}

/// One material of a model, as far as the viewer draws it. The coordinates
/// of its maps start at the top left of the image.
#[derive(Debug, Clone, PartialEq)]
pub struct Material {
    pub alpha: AlphaMode,
    /// The alpha of the base colour factor.
    pub opacity: f32,
    /// `KHR_materials_unlit`: drawn with its colour as it is.
    pub unlit: bool,
    /// Whether both sides of a triangle are drawn; else only the side whose
    /// corners run counterclockwise. A batch with no material has both.
    pub double_sided: bool,
    /// Linear RGB light the surface gives. Zero when it is already added to
    /// the vertices' colours (a material with no map at all).
    pub emissive: [f32; 3],
    /// Whether `metallic` and `roughness` are the file's, to be drawn with.
    /// Else the renderer has a look of its own.
    pub pbr: bool,
    /// Linear factors, which a metal and rough map is multiplied by.
    pub metallic: f32,
    pub roughness: f32,
    /// A specular and glossiness material with a map: the renderer makes
    /// metal and rough of it texel by texel, with the base colour as the
    /// diffuse one. A material with no map is converted by the reader.
    pub spec_gloss: Option<SpecGloss>,
    /// `KHR_materials_ior`; `None` for 1.5.
    pub ior: Option<f32>,
    /// `KHR_materials_specular`.
    pub specular: Option<Specular>,
    /// `KHR_materials_clearcoat`, for a factor over zero.
    pub clearcoat: Option<Clearcoat>,
    pub base: Option<Map>,
    pub emissive_map: Option<Map>,
    pub normal: Option<Map>,
    pub normal_scale: f32,
    pub occlusion: Option<Map>,
    pub occlusion_strength: f32,
    pub metal_rough: Option<Map>,
}

/// What `KHR_materials_pbrSpecularGlossiness` says, beside the diffuse colour.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpecGloss {
    /// Linear.
    pub specular: [f32; 3],
    pub glossiness: f32,
    /// Specular colour (sRGB) and glossiness (alpha).
    pub map: Option<Map>,
}

/// The strength and colour of a dielectric's reflection.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Specular {
    pub factor: f32,
    /// Linear.
    pub color: [f32; 3],
    /// Its alpha multiplies `factor`.
    pub map: Option<Map>,
    /// sRGB, multiplies `color`.
    pub color_map: Option<Map>,
}

/// A clear layer over the material.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Clearcoat {
    pub factor: f32,
    pub roughness: f32,
    /// Its red multiplies `factor`.
    pub map: Option<Map>,
    /// Its green multiplies `roughness`.
    pub roughness_map: Option<Map>,
    pub normal: Option<Map>,
    pub normal_scale: f32,
}

impl Default for Material {
    /// The plain material, which a batch with none has: opaque, white, no
    /// light of its own, both sides.
    fn default() -> Self {
        Self {
            alpha: AlphaMode::Opaque,
            opacity: 1.0,
            unlit: false,
            double_sided: true,
            emissive: [0.0; 3],
            pbr: false,
            metallic: 1.0,
            roughness: 1.0,
            spec_gloss: None,
            ior: None,
            specular: None,
            clearcoat: None,
            base: None,
            emissive_map: None,
            normal: None,
            normal_scale: 1.0,
            occlusion: None,
            occlusion_strength: 1.0,
            metal_rough: None,
        }
    }
}

impl Material {
    /// Its maps, from the one that matters most to the one that matters least
    /// (the order images are kept in when they do not all fit).
    pub fn maps_mut(&mut self) -> Vec<&mut Option<Map>> {
        let mut maps = vec![
            &mut self.base,
            &mut self.emissive_map,
            &mut self.normal,
            &mut self.occlusion,
            &mut self.metal_rough,
        ];
        if let Some(s) = &mut self.spec_gloss {
            maps.push(&mut s.map);
        }
        if let Some(c) = &mut self.clearcoat {
            maps.extend([&mut c.map, &mut c.roughness_map, &mut c.normal]);
        }
        if let Some(s) = &mut self.specular {
            maps.extend([&mut s.map, &mut s.color_map]);
        }
        maps
    }

    /// Whether any map is set.
    pub fn textured(&self) -> bool {
        self.base.is_some()
            || self.emissive_map.is_some()
            || self.normal.is_some()
            || self.occlusion.is_some()
            || self.metal_rough.is_some()
            || self.spec_gloss.is_some_and(|s| s.map.is_some())
            || self
                .clearcoat
                .is_some_and(|c| c.map.is_some() || c.roughness_map.is_some() || c.normal.is_some())
            || self
                .specular
                .is_some_and(|s| s.map.is_some() || s.color_map.is_some())
    }
}

/// An image the file holds, as bytes for a browser to decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    /// Its media type: `image/png`, `image/jpeg` or `image/webp`.
    pub mime: &'static str,
    pub data: Vec<u8>,
    /// The size its header declares.
    pub width: u32,
    pub height: u32,
    /// The size to decode it to: its own, or smaller when it is past
    /// [`TextureLimits::max_size`].
    pub target: (u32, u32),
}

impl Image {
    /// An image as the file holds it, not yet checked against any limit.
    pub fn new(mime: &'static str, data: Vec<u8>) -> Self {
        Self {
            mime,
            data,
            width: 0,
            height: 0,
            target: (0, 0),
        }
    }
}

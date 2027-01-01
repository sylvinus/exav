//! The materials and images a reader meets in a file, kept once each and held
//! to the [`TextureLimits`]: what the glTF, OBJ and 3MF readers share.

use std::collections::HashMap;

use super::{Image, Material, Scene, TextureLimits};
use crate::formats::pixels::{self, Kind};

/// What became of the bytes of an image: see [`Materials::copy`].
pub(crate) enum Copied {
    Image(Image),
    /// Usable, and the copies would pass the room.
    Over,
    /// A KTX2 image, which is not read.
    Ktx2,
    /// Not there, not a PNG, JPEG or WebP image, or with no size.
    Unreadable,
}

/// What a reader has collected of a file's materials and images so far.
#[derive(Default)]
pub(crate) struct Materials {
    list: Vec<Material>,
    known: HashMap<String, u32>,
    images: Vec<Image>,
    /// Bytes of the images copied so far, and the most to copy.
    copied: u64,
    max_copy: u64,
    /// Images that are not there, not PNG, JPEG or WebP, or not readable.
    pub unreadable: u32,
    /// Images not copied for want of room.
    pub over_bytes: u32,
    /// KTX2 images, which are not read.
    pub ktx2: u32,
    /// Materials with an effect that is not drawn (glTF).
    pub simplified: u32,
}

/// The first bytes of a KTX2 file.
const KTX2_MAGIC: &[u8] = b"\xABKTX 20\xBB\r\n\x1A\n";

impl Materials {
    /// A collection that copies at most `max_copy` bytes of images.
    pub fn with_room(max_copy: u64) -> Self {
        Self {
            max_copy,
            ..Self::default()
        }
    }

    /// The number of `material`, which is kept once however often it is added.
    pub fn add(&mut self, material: Material) -> u32 {
        let key = format!("{material:?}");
        if let Some(&id) = self.known.get(&key) {
            return id;
        }
        let id = self.list.len() as u32;
        self.list.push(material);
        self.known.insert(key, id);
        id
    }

    /// Copies the image `bytes` are, if they are a PNG, JPEG or WebP image
    /// with a size and the copies stay within the room: the copy is made
    /// after that is checked, as views of one buffer may overlap. `keep`
    /// takes the result in.
    pub fn copy(&self, bytes: Option<&[u8]>) -> Copied {
        if bytes.is_some_and(|b| b.starts_with(KTX2_MAGIC)) {
            return Copied::Ktx2;
        }
        let Some((kind, b)) = bytes
            .and_then(|b| Some((Kind::of(b)?, b)))
            .filter(|(kind, b)| {
                matches!(kind, Kind::Png | Kind::Jpeg | Kind::Webp)
                    && pixels::size(b).is_some_and(|(w, h)| w > 0 && h > 0)
            })
        else {
            return Copied::Unreadable;
        };
        if self.copied.saturating_add(b.len() as u64) > self.max_copy {
            return Copied::Over;
        }
        Copied::Image(Image::new(kind.mime(), b.to_vec()))
    }

    /// The number of the image `copied` is, once it is kept; `None`, and
    /// counted, for one that is not.
    pub fn keep(&mut self, copied: Copied) -> Option<u32> {
        match copied {
            Copied::Image(i) => {
                self.copied = self.copied.saturating_add(i.data.len() as u64);
                self.images.push(i);
                Some(self.images.len() as u32 - 1)
            }
            Copied::Over => {
                self.over_bytes = self.over_bytes.saturating_add(1);
                None
            }
            Copied::Unreadable => {
                self.unreadable = self.unreadable.saturating_add(1);
                None
            }
            Copied::Ktx2 => {
                self.ktx2 = self.ktx2.saturating_add(1);
                None
            }
        }
    }

    /// `keep` of the `copy` of `bytes`: none for no bytes.
    #[cfg(any(feature = "obj", feature = "threemf"))]
    pub fn image(&mut self, bytes: Option<&[u8]>) -> Option<u32> {
        let copied = self.copy(bytes);
        self.keep(copied)
    }

    /// Puts the materials and the images the limits allow in `scene`, and
    /// counts the others in its warnings.
    pub fn dress(self, scene: &mut Scene, limits: &TextureLimits) {
        scene.materials = self.list;
        scene.images = self.images;
        scene.warnings.textures_unreadable = self.unreadable;
        scene.warnings.textures_over_bytes = self.over_bytes;
        scene.warnings.textures_ktx2 = self.ktx2;
        scene.warnings.materials_simplified = self.simplified;
        fit(scene, limits);
    }
}

/// The scene's images the limits allow, with each map pointing at them; a
/// map whose image does not fit is dropped and counted in `warnings`.
///
/// Images are taken in the order of the maps that need them
/// ([`Material::maps_mut`]), then in the order the file has them. One whose header cannot be read, or says zero, is counted in
/// `textures_unreadable`.
fn fit(scene: &mut Scene, limits: &TextureLimits) {
    let Scene {
        materials,
        images,
        warnings,
        ..
    } = scene;
    if images.is_empty() {
        return;
    }
    // The first map that uses each image, by rank.
    let mut rank = vec![u8::MAX; images.len()];
    for m in materials.iter_mut() {
        for (r, slot) in m.maps_mut().into_iter().enumerate() {
            if let Some(map) = slot
                && let Some(x) = rank.get_mut(map.image as usize)
            {
                *x = (*x).min(r as u8);
            }
        }
    }
    let mut order: Vec<usize> = (0..images.len()).collect();
    order.sort_by_key(|&i| (rank[i], i));
    let mut kept: Vec<Option<u32>> = vec![None; images.len()];
    let (mut count, mut bytes) = (0usize, 0u64);
    let mut keep = Vec::new();
    for i in order {
        let image = &mut images[i];
        let Some((w, h)) = pixels::size(&image.data).filter(|&(w, h)| w > 0 && h > 0) else {
            warnings.textures_unreadable = warnings.textures_unreadable.saturating_add(1);
            continue;
        };
        (image.width, image.height) = (w, h);
        let source = u64::from(w) * u64::from(h) * 4;
        let longest = w.max(h);
        // Scaled to no side at all: nothing a model may show.
        if limits.max_size == 0 {
            warnings.textures_over_bytes = warnings.textures_over_bytes.saturating_add(1);
            continue;
        }
        let target = if longest > limits.max_size {
            let scale = |v: u32| {
                (u64::from(v) * u64::from(limits.max_size) + u64::from(longest) / 2)
                    .checked_div(u64::from(longest))
                    .unwrap_or(1)
                    .max(1) as u32
            };
            (scale(w), scale(h))
        } else {
            (w, h)
        };
        let decoded = u64::from(target.0) * u64::from(target.1) * 4;
        if source > limits.max_bytes || bytes.saturating_add(decoded) > limits.max_bytes {
            warnings.textures_over_bytes = warnings.textures_over_bytes.saturating_add(1);
            continue;
        }
        if count >= limits.max_count {
            warnings.textures_over_count = warnings.textures_over_count.saturating_add(1);
            continue;
        }
        if target != (w, h) {
            warnings.textures_scaled = warnings.textures_scaled.saturating_add(1);
        }
        image.target = target;
        count += 1;
        bytes += decoded;
        keep.push(i);
    }
    // Back in the file's order.
    keep.sort_unstable();
    let mut list = Vec::with_capacity(keep.len());
    let mut all = std::mem::take(images);
    for (new, &old) in keep.iter().enumerate() {
        kept[old] = Some(new as u32);
        list.push(std::mem::replace(&mut all[old], Image::new("", Vec::new())));
    }
    *images = list;
    for m in materials.iter_mut() {
        for slot in m.maps_mut() {
            if let Some(map) = slot {
                match kept.get(map.image as usize).copied().flatten() {
                    Some(new) => map.image = new,
                    None => *slot = None,
                }
            }
        }
    }
}

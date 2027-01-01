//! The WebAssembly half of `@exav/viewer`. Built once a feature (see
//! `Cargo.toml`): with `image`, exav-render's raster decoders; with `dwg`,
//! its DWG and DXF engine; with `model`, its IFC, STEP, STL, OBJ, PLY and
//! glTF meshes; with `threemf`, its 3MF meshes;
//! with `text`, its Markdown reader and JSON, XML and diff lines, and
//! exav-unpack's rule for how a file is read as text; with `invoice`, its
//! reader of electronic invoices; with `dicom`, its DICOM reader; with `sheets`, its
//! XLS, ODS and Numbers to XLSX converter; with `slides`,
//! its PPT, ODP, Keynote, ODG and VSDX to PPTX converter; with `docs`,
//! its DOC, ODT, RTF, Word 2003 XML and Pages to DOCX converter; with
//! `table`, its CSV to XLSX converter; with `sniff`, exav's detection of what a file is from its first bytes, and
//! exav-unpack's reader of a ZIP's central directory; with `pdf`, exav-render's
//! PDF pages, text and outline; with `office-docx`,
//! `office-pptx` and `office-xlsx`, the pages and sheets of the exav-render
//! Office crates. Each runs in a
//! worker, and only finished pixels, vertex buffers or lists cross back to
//! the page.

#![forbid(unsafe_code)]

#[cfg(feature = "image")]
mod image {
    use exav_render::image::{Error, Format, decode_any, raw};
    use wasm_bindgen::prelude::*;

    /// A decoded image, as RGBA8.
    #[wasm_bindgen]
    pub struct DecodedImage {
        width: u32,
        height: u32,
        rgba: Vec<u8>,
        small_preview: bool,
        uncorrected: bool,
    }

    #[wasm_bindgen]
    impl DecodedImage {
        /// A camera RAW file shown by a preview far smaller than the photo.
        #[wasm_bindgen(getter, js_name = smallPreview)]
        pub fn small_preview(&self) -> bool {
            self.small_preview
        }

        /// A camera RAW file developed without a lens or sensor correction
        /// that the file says is mandatory.
        #[wasm_bindgen(getter)]
        pub fn uncorrected(&self) -> bool {
            self.uncorrected
        }

        #[wasm_bindgen(getter)]
        pub fn width(&self) -> u32 {
            self.width
        }

        #[wasm_bindgen(getter)]
        pub fn height(&self) -> u32 {
            self.height
        }

        /// `width * height * 4` bytes, row-major. Moves the pixels out: a
        /// second call returns nothing.
        #[wasm_bindgen(js_name = takeRgba)]
        pub fn take_rgba(&mut self) -> Vec<u8> {
            std::mem::take(&mut self.rgba)
        }
    }

    /// The format the first bytes name, or `undefined`.
    #[wasm_bindgen(js_name = imageFormat)]
    pub fn image_format(head: &[u8]) -> Option<String> {
        Format::detect(head).map(|f| f.name().to_string())
    }

    /// Decode within `max_bytes` of decoded pixels (as RGBA8, the form the
    /// page gets them in, so the limit is what the page will hold).
    #[wasm_bindgen(js_name = decodeImage)]
    pub fn decode_image(bytes: &[u8], max_bytes: f64) -> Result<DecodedImage, JsError> {
        // Saturating: Infinity is no limit but the module's memory, NaN and
        // anything not positive refuse every image.
        let max = max_bytes as u64;
        // A camera RAW file says whether its picture is only a thumbnail, or
        // lacks a correction.
        let decoded = match raw::may_be(bytes).then(|| raw::preview(bytes, max)) {
            Some(Ok((p, info))) => Ok((p, info.thumbnail, info.uncorrected)),
            None | Some(Err(Error::Unsupported)) => {
                decode_any(bytes, max).map(|p| (p, false, false))
            }
            Some(Err(e)) => Err(e),
        };
        let (p, small_preview, uncorrected) = decoded.map_err(|e| {
            JsError::new(match e {
                Error::Unsupported => "unsupported",
                Error::TooLarge => "too-large",
                Error::NoPreview => "no-preview",
                _ => "undecodable",
            })
        })?;
        // Checked before converting: a grey image takes four times its
        // decoded size as RGBA8.
        if (u64::from(p.width) * u64::from(p.height)).saturating_mul(4) > max {
            return Err(JsError::new("too-large"));
        }
        Ok(DecodedImage {
            width: p.width,
            height: p.height,
            rgba: p.to_rgba8(),
            small_preview,
            uncorrected,
        })
    }
}

#[cfg(feature = "dwg")]
mod dwg {
    use exav_render::dwg;
    use wasm_bindgen::prelude::*;

    /// A tessellated layout. Each buffer getter moves its buffer out, so
    /// the page can transfer it rather than copy it again.
    #[wasm_bindgen]
    pub struct Drawing(dwg::Drawing);

    #[wasm_bindgen]
    impl Drawing {
        #[wasm_bindgen(getter)]
        pub fn layout(&self) -> String {
            self.0.layout.clone()
        }

        #[wasm_bindgen(js_name = takeStrokes)]
        pub fn take_strokes(&mut self) -> Vec<u8> {
            std::mem::take(&mut self.0.strokes)
        }

        #[wasm_bindgen(js_name = takeFills)]
        pub fn take_fills(&mut self) -> Vec<u8> {
            std::mem::take(&mut self.0.fills)
        }

        #[wasm_bindgen(js_name = takeTexts)]
        pub fn take_texts(&mut self) -> Vec<u8> {
            std::mem::take(&mut self.0.texts)
        }

        #[wasm_bindgen(js_name = takeTextStrings)]
        pub fn take_text_strings(&mut self) -> Vec<u8> {
            std::mem::take(&mut self.0.text_strings)
        }

        #[wasm_bindgen(js_name = takeClips)]
        pub fn take_clips(&mut self) -> Vec<u8> {
            std::mem::take(&mut self.0.clips)
        }

        #[wasm_bindgen(js_name = takeStrokeTiles)]
        pub fn take_stroke_tiles(&mut self) -> Vec<u8> {
            std::mem::take(&mut self.0.stroke_tiles)
        }

        #[wasm_bindgen(js_name = takeFillTiles)]
        pub fn take_fill_tiles(&mut self) -> Vec<u8> {
            std::mem::take(&mut self.0.fill_tiles)
        }

        #[wasm_bindgen(js_name = takeTranslucentRuns)]
        pub fn take_translucent_runs(&mut self) -> Vec<u8> {
            std::mem::take(&mut self.0.translucent_runs)
        }

        pub fn origin(&self) -> Vec<f64> {
            self.0.origin.to_vec()
        }

        pub fn extents(&self) -> Vec<f32> {
            self.0.extents.to_vec()
        }

        #[wasm_bindgen(js_name = maxOrder)]
        pub fn max_order(&self) -> u32 {
            self.0.max_order
        }

        #[wasm_bindgen(js_name = opaqueStrokes)]
        pub fn opaque_strokes(&self) -> usize {
            self.0.opaque_strokes
        }

        #[wasm_bindgen(js_name = opaqueFills)]
        pub fn opaque_fills(&self) -> usize {
            self.0.opaque_fills
        }

        #[wasm_bindgen(js_name = opaqueStrokeTiles)]
        pub fn opaque_stroke_tiles(&self) -> usize {
            self.0.opaque_stroke_tiles
        }

        #[wasm_bindgen(js_name = opaqueFillTiles)]
        pub fn opaque_fill_tiles(&self) -> usize {
            self.0.opaque_fill_tiles
        }

        #[wasm_bindgen(js_name = layersJson)]
        pub fn layers_json(&self) -> String {
            self.0.layers_json()
        }

        #[wasm_bindgen(js_name = warningsJson)]
        pub fn warnings_json(&self) -> String {
            self.0.warnings_json()
        }

        #[wasm_bindgen(js_name = sheetJson)]
        pub fn sheet_json(&self) -> String {
            self.0.sheet_json()
        }
    }

    /// A parsed DWG or DXF.
    #[wasm_bindgen]
    pub struct Document(dwg::Document);

    #[wasm_bindgen]
    impl Document {
        /// `[{name, isModel}]`, model space first.
        #[wasm_bindgen(js_name = layoutsJson)]
        pub fn layouts_json(&self) -> String {
            self.0.layouts_json()
        }

        /// The files external references name that are not bound yet, as a
        /// JSON array of the paths the drawing wrote.
        #[wasm_bindgen(js_name = xrefPathsJson)]
        pub fn xref_paths_json(&self) -> String {
            self.0.xref_paths_json()
        }

        /// Bind the drawing in `bytes`, the file `path` names, into the
        /// references to it; how many blocks it filled.
        #[wasm_bindgen(js_name = attachXref)]
        pub fn attach_xref(
            &mut self,
            path: &str,
            bytes: &[u8],
            max_decompressed_bytes: f64,
            max_entities: f64,
        ) -> Result<u32, JsError> {
            self.0
                .attach_xref(path, bytes, &limits(max_decompressed_bytes, max_entities))
                .map(|n| u32::try_from(n).unwrap_or(u32::MAX))
                .map_err(|e| JsError::new(&e.to_string()))
        }

        /// One layout; none, empty or unknown is model space. `background` is
        /// the RGB the drawing is shown on, which indexed colours resolve
        /// against. Stops at `max_primitives` strokes and fill vertices.
        pub fn tessellate(
            &self,
            layout: Option<String>,
            background: Option<Vec<u8>>,
            max_primitives: f64,
        ) -> Drawing {
            let bg = background.and_then(|b| (b.len() >= 3).then(|| [b[0], b[1], b[2]]));
            // Saturating: Infinity is no limit but the module's memory, NaN
            // and anything not positive draw nothing.
            let budget = max_primitives as usize;
            Drawing(self.0.tessellate_within(layout.as_deref(), bg, budget))
        }
    }

    /// The thumbnail a drawing was saved with, as an image file.
    #[wasm_bindgen]
    pub struct Preview(exav_render::cad::Preview);

    #[wasm_bindgen]
    impl Preview {
        /// `image/png` or `image/bmp`.
        #[wasm_bindgen(getter)]
        pub fn mime(&self) -> String {
            self.0.format.mime().to_string()
        }

        #[wasm_bindgen(js_name = takeData)]
        pub fn take_data(&mut self) -> Vec<u8> {
            std::mem::take(&mut self.0.data)
        }
    }

    /// A DWG's or an ASCII DXF's thumbnail, read without reading the
    /// drawing: from where the DWG file header points, from the end of the
    /// DXF.
    #[wasm_bindgen(js_name = drawingPreview)]
    pub fn drawing_preview(bytes: &[u8]) -> Option<Preview> {
        exav_render::cad::preview(bytes).map(Preview)
    }

    /// The version ID of a DWG of a release the engine does not read
    /// (`AC1.x`, before release 2.1), from its first bytes.
    #[wasm_bindgen(js_name = unsupportedDrawingVersion)]
    pub fn unsupported_drawing_version(bytes: &[u8]) -> Option<String> {
        exav_render::cad::unsupported_dwg_version(bytes).map(str::to_string)
    }

    /// How far each character of `text` advances in a face, in cap heights,
    /// as the tessellator measures (no kerning): the search's boxes. `face` is
    /// a text record's face byte; a byte of no face answers nothing.
    #[wasm_bindgen(js_name = faceAdvances)]
    pub fn face_advances(face: u8, text: &str) -> Vec<f32> {
        let stroke = dwg::ShapeFont::ALL
            .into_iter()
            .map(dwg::Face::Stroke)
            .find(|f| f.to_byte() == face);
        let outline = (face < dwg::FACE_COUNT).then(|| {
            dwg::Face::TrueType(dwg::TrueTypeFace {
                family: match face / 4 {
                    0 => dwg::Family::Sans,
                    1 => dwg::Family::Serif,
                    _ => dwg::Family::Mono,
                },
                bold: face & 2 != 0,
                italic: face & 1 != 0,
            })
        });
        let Some(face) = stroke.or(outline) else {
            return Vec::new();
        };
        let metrics = dwg::Metrics::for_face(face);
        text.chars().map(|c| metrics.advance(c) as f32).collect()
    }

    /// Parse a DWG or a DXF, told apart by its first bytes. A DWG whose
    /// compressed sections expand past `max_decompressed_bytes` is refused;
    /// the entities past `max_entities` are left out.
    #[wasm_bindgen(js_name = parseDrawing)]
    pub fn parse_drawing(
        bytes: &[u8],
        max_decompressed_bytes: f64,
        max_entities: f64,
    ) -> Result<Document, JsError> {
        dwg::Document::parse_with(bytes, &limits(max_decompressed_bytes, max_entities))
            .map(Document)
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// The limits of a drawing. Saturating: Infinity is no limit, NaN and
    /// anything not positive refuse every compressed section and every entity.
    fn limits(max_decompressed_bytes: f64, max_entities: f64) -> exav_render::cad::Limits {
        exav_render::cad::Limits {
            max_decompressed_bytes: max_decompressed_bytes as u64,
            max_entities: max_entities as usize,
            ..exav_render::cad::Limits::default()
        }
    }
}

// The `model` module's meshes and the `threemf` module's are the same buffers:
// what only the first has (IFC's properties, and the readers) is under
// `feature = "model"`.
#[cfg(any(feature = "model", feature = "threemf"))]
mod model {
    use crate::json::{number, string};
    use exav_render::mesh::Scene;
    use wasm_bindgen::prelude::*;

    /// A meshed model: every batch's buffers end to end, and `metaJson`
    /// saying where each batch's part starts. Each `take` getter moves its
    /// buffer out.
    #[wasm_bindgen]
    pub struct Model {
        positions: Vec<f32>,
        normals: Vec<f32>,
        indices: Vec<u32>,
        edges: Vec<f32>,
        colors: Vec<u8>,
        /// Texture coordinates of each set, the batches that have the set one after the other.
        uvs: [Vec<f32>; exav_render::mesh::UV_SETS],
        /// The images the materials' maps are made of, as the file holds them.
        images: Vec<Vec<u8>>,
        points: Vec<f32>,
        point_colors: Vec<u8>,
        meta: String,
        /// The points and triangles of an STL, OBJ, PLY, glTF or 3MF, until `statsJson`.
        kept: Option<Scene>,
        /// An IFC file, indexed, for `propertiesJson`, until the model is freed.
        #[cfg(feature = "model")]
        props: Option<exav_render::ifc::Props>,
    }

    #[cfg(feature = "model")]
    #[wasm_bindgen]
    impl Model {
        /// What an IFC file says of its element `#id` (the `id` of the
        /// elements `metaJson` lists): `{globalId, class, name, type:
        /// {class, name} or null, materials: [name], sets: [{name,
        /// quantities, fromType, items: [{name, value, unit}]}], truncated}`,
        /// with every text the file's. Its names and values come to at most
        /// `max_bytes` (0: no limit; a negative number or NaN: none); past
        /// that `truncated` is true. `null` for a model that was not made by
        /// `openIfc` and for an instance that is not there. The file stays in
        /// the model for the next question, until it is freed.
        #[wasm_bindgen(js_name = propertiesJson)]
        pub fn properties_json(&mut self, id: u32, max_bytes: f64) -> String {
            let limits = exav_render::ifc::PropertyLimits {
                max_bytes: if max_bytes == 0.0 {
                    usize::MAX
                } else if max_bytes >= 1.0 {
                    max_bytes as usize
                } else {
                    0
                },
            };
            let Some(d) = self.props.as_mut().and_then(|p| p.element(id, &limits)) else {
                return "null".to_string();
            };
            let mut o = String::from("{\"globalId\":");
            string(&mut o, &d.global_id);
            o.push_str(",\"class\":");
            string(&mut o, &d.class);
            o.push_str(",\"name\":");
            string(&mut o, &d.name);
            o.push_str(",\"type\":");
            match &d.type_info {
                Some(t) => {
                    o.push_str("{\"class\":");
                    string(&mut o, &t.class);
                    o.push_str(",\"name\":");
                    string(&mut o, &t.name);
                    o.push('}');
                }
                None => o.push_str("null"),
            }
            o.push_str(",\"materials\":[");
            for (i, m) in d.materials.iter().enumerate() {
                if i > 0 {
                    o.push(',');
                }
                string(&mut o, m);
            }
            o.push_str("],\"sets\":[");
            for (i, s) in d.sets.iter().enumerate() {
                if i > 0 {
                    o.push(',');
                }
                o.push_str("{\"name\":");
                string(&mut o, &s.name);
                o.push_str(&format!(
                    ",\"quantities\":{},\"fromType\":{},\"items\":[",
                    s.kind == exav_render::ifc::SetKind::Quantities,
                    s.from_type
                ));
                for (k, item) in s.items.iter().enumerate() {
                    if k > 0 {
                        o.push(',');
                    }
                    o.push_str("{\"name\":");
                    string(&mut o, &item.name);
                    o.push_str(",\"value\":");
                    string(&mut o, &item.value);
                    o.push_str(",\"unit\":");
                    string(&mut o, &item.unit);
                    o.push('}');
                }
                o.push_str("]}");
            }
            o.push_str(&format!("],\"truncated\":{}}}", d.truncated));
            o
        }
    }

    #[wasm_bindgen]
    impl Model {
        /// The figures of the triangles read (`{triangles, noArea, vertices,
        /// area, volume, shells, openEdges, nonManifoldEdges, flippedEdges,
        /// partial}`, `volume` null unless the surface is closed), or `null`
        /// for a model that has none (IFC, no triangle, already asked).
        /// `triangles` counts the file's, `noArea` of them having none and
        /// not being drawn. Frees what it measured. The work is a sort of
        /// the corners, which the page waits for after the model is shown.
        #[wasm_bindgen(js_name = statsJson)]
        pub fn stats_json(&mut self) -> String {
            let Some(scene) = self.kept.take() else {
                return "null".to_string();
            };
            let Some(s) = exav_render::mesh::measure(&scene) else {
                return "null".to_string();
            };
            let mut o = String::new();
            o.push_str(&format!(
                "{{\"triangles\":{},\"noArea\":{},\"vertices\":{},\"area\":",
                s.triangles, s.no_area, s.vertices
            ));
            number(&mut o, s.area);
            o.push_str(",\"volume\":");
            match s.volume {
                Some(v) => number(&mut o, v),
                None => o.push_str("null"),
            }
            o.push_str(&format!(
                ",\"shells\":{},\"openEdges\":{},\"nonManifoldEdges\":{},\"flippedEdges\":{},\"partial\":{}}}",
                s.shells, s.open_edges, s.non_manifold_edges, s.flipped_edges, s.partial
            ));
            o
        }

        /// xyz per vertex, relative to the origin `metaJson` gives.
        #[wasm_bindgen(js_name = takePositions)]
        pub fn take_positions(&mut self) -> Vec<f32> {
            std::mem::take(&mut self.positions)
        }

        #[wasm_bindgen(js_name = takeNormals)]
        pub fn take_normals(&mut self) -> Vec<f32> {
            std::mem::take(&mut self.normals)
        }

        /// Three per triangle, each batch's into its own vertices.
        #[wasm_bindgen(js_name = takeIndices)]
        pub fn take_indices(&mut self) -> Vec<u32> {
            std::mem::take(&mut self.indices)
        }

        /// Pairs of xyz: the outline.
        #[wasm_bindgen(js_name = takeEdges)]
        pub fn take_edges(&mut self) -> Vec<f32> {
            std::mem::take(&mut self.edges)
        }

        /// RGB per vertex, for the batches that colour their vertices.
        #[wasm_bindgen(js_name = takeColors)]
        pub fn take_colors(&mut self) -> Vec<u8> {
            std::mem::take(&mut self.colors)
        }

        /// uv per vertex of the set of texture coordinates `set` (0 or 1), for
        /// the batches that `metaJson` says have it; empty for another set.
        #[wasm_bindgen(js_name = takeUvs)]
        pub fn take_uvs(&mut self, set: u32) -> Vec<f32> {
            self.uvs
                .get_mut(set as usize)
                .map(std::mem::take)
                .unwrap_or_default()
        }

        /// The bytes of the image `index` of the `images` `metaJson` lists, as
        /// the file holds them (PNG, JPEG or WebP); empty for another number.
        #[wasm_bindgen(js_name = takeImage)]
        pub fn take_image(&mut self, index: u32) -> Vec<u8> {
            self.images
                .get_mut(index as usize)
                .map(std::mem::take)
                .unwrap_or_default()
        }

        /// xyz per point of a point cloud (a PLY file without faces),
        /// relative to the origin `metaJson` gives; empty for any other model.
        #[wasm_bindgen(js_name = takePoints)]
        pub fn take_points(&mut self) -> Vec<f32> {
            std::mem::take(&mut self.points)
        }

        /// RGB per point, when the file colours them; else empty.
        #[wasm_bindgen(js_name = takePointColors)]
        pub fn take_point_colors(&mut self) -> Vec<u8> {
            std::mem::take(&mut self.point_colors)
        }

        /// `{origin, bounds, framing, unit, batches: [{class, color, storey,
        /// vertex, vertices, index, indices, edge, edges, color0, material,
        /// uv}], elements:
        /// [{id, globalId, class, name, node, storey, ranges: [[batch, first,
        /// count]]}], materials: [{alpha, cutoff, opacity, unlit,
        /// doubleSided, emissive,
        /// metallic, roughness, base, emissiveMap, normal, normalScale,
        /// occlusion, occlusionStrength, metalRough}], images: [{mime, width,
        /// height, decode}], nodes: [{id, class, name, parent, elevation}],
        /// warnings}` (`material` indexes `materials`, null for a batch
        /// whose vertices' colours say all; `uv` is where each set's
        /// coordinates start in `takeUvs`, in vertices, -1 for none; a map is
        /// `{image, coord, wrapS, wrapT, nearest, transform}`, `image`
        /// indexing `images`, whose bytes are `takeImage`'s; `storey` and `parent` index `nodes`; `elevation`
        /// is a storey's, in metres, or null; `bounds` and `framing` are
        /// min xyz, max xyz relative to `origin`, `framing` being the
        /// IFC reader's box to frame the view by, null for the other
        /// formats; `unit` is `{name, metres}`, the 3MF name of the unit the
        /// file's coordinates are in and its size in metres, null for the
        /// formats that do not say);
        /// offsets in elements of their arrays (`color0` in bytes, -1 for
        /// none).
        #[wasm_bindgen(js_name = metaJson)]
        pub fn meta_json(&self) -> String {
            self.meta.clone()
        }
    }

    /// A map as `{image, coord, wrapS, wrapT, nearest, transform}`, or null.
    fn map(out: &mut String, m: &Option<exav_render::mesh::Map>) {
        use exav_render::mesh::Wrap;
        let Some(m) = m else {
            out.push_str("null");
            return;
        };
        let wrap = |w: Wrap| match w {
            Wrap::Repeat => "repeat",
            Wrap::Mirror => "mirror",
            Wrap::Clamp => "clamp",
        };
        out.push_str(&format!(
            "{{\"image\":{},\"coord\":{},\"wrapS\":\"{}\",\"wrapT\":\"{}\",\"nearest\":{},\"transform\":",
            m.image,
            m.coord,
            wrap(m.wrap_s),
            wrap(m.wrap_t),
            m.nearest
        ));
        match m.transform {
            Some(t) => {
                out.push('[');
                for (k, v) in t.iter().enumerate() {
                    if k > 0 {
                        out.push(',');
                    }
                    number(out, f64::from(*v));
                }
                out.push(']');
            }
            None => out.push_str("null"),
        }
        out.push('}');
    }

    /// A material as `{alpha, cutoff, opacity, unlit, doubleSided, emissive,
    /// pbr, metallic, roughness, base, emissiveMap, normal, normalScale,
    /// occlusion, occlusionStrength, metalRough, specGloss: {specular,
    /// glossiness, map} | null, ior: number | null, specular: {factor, color,
    /// map, colorMap} | null, clearcoat: {factor, roughness, map,
    /// roughnessMap, normal, normalScale} | null}`: the colours linear.
    fn material(out: &mut String, m: &exav_render::mesh::Material) {
        use exav_render::mesh::AlphaMode;
        let (alpha, cutoff) = match m.alpha {
            AlphaMode::Opaque => ("opaque", 0.0),
            AlphaMode::Mask(c) => ("mask", c),
            AlphaMode::Blend => ("blend", 0.0),
        };
        out.push_str(&format!("{{\"alpha\":\"{alpha}\",\"cutoff\":"));
        number(out, f64::from(cutoff));
        out.push_str(",\"opacity\":");
        number(out, f64::from(m.opacity));
        out.push_str(&format!(
            ",\"unlit\":{},\"doubleSided\":{},\"emissive\":[",
            m.unlit, m.double_sided
        ));
        for (k, v) in m.emissive.iter().enumerate() {
            if k > 0 {
                out.push(',');
            }
            number(out, f64::from(*v));
        }
        out.push_str(&format!("],\"pbr\":{},\"metallic\":", m.pbr));
        number(out, f64::from(m.metallic));
        out.push_str(",\"roughness\":");
        number(out, f64::from(m.roughness));
        out.push_str(",\"base\":");
        map(out, &m.base);
        out.push_str(",\"emissiveMap\":");
        map(out, &m.emissive_map);
        out.push_str(",\"normal\":");
        map(out, &m.normal);
        out.push_str(",\"normalScale\":");
        number(out, f64::from(m.normal_scale));
        out.push_str(",\"occlusion\":");
        map(out, &m.occlusion);
        out.push_str(",\"occlusionStrength\":");
        number(out, f64::from(m.occlusion_strength));
        out.push_str(",\"metalRough\":");
        map(out, &m.metal_rough);
        out.push_str(",\"specGloss\":");
        match &m.spec_gloss {
            Some(s) => {
                out.push_str("{\"specular\":");
                numbers(out, &s.specular);
                out.push_str(",\"glossiness\":");
                number(out, f64::from(s.glossiness));
                out.push_str(",\"map\":");
                map(out, &s.map);
                out.push('}');
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"ior\":");
        match m.ior {
            Some(ior) => number(out, f64::from(ior)),
            None => out.push_str("null"),
        }
        out.push_str(",\"specular\":");
        match &m.specular {
            Some(s) => {
                out.push_str("{\"factor\":");
                number(out, f64::from(s.factor));
                out.push_str(",\"color\":");
                numbers(out, &s.color);
                out.push_str(",\"map\":");
                map(out, &s.map);
                out.push_str(",\"colorMap\":");
                map(out, &s.color_map);
                out.push('}');
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"clearcoat\":");
        match &m.clearcoat {
            Some(c) => {
                out.push_str("{\"factor\":");
                number(out, f64::from(c.factor));
                out.push_str(",\"roughness\":");
                number(out, f64::from(c.roughness));
                out.push_str(",\"map\":");
                map(out, &c.map);
                out.push_str(",\"roughnessMap\":");
                map(out, &c.roughness_map);
                out.push_str(",\"normal\":");
                map(out, &c.normal);
                out.push_str(",\"normalScale\":");
                number(out, f64::from(c.normal_scale));
                out.push('}');
            }
            None => out.push_str("null"),
        }
        out.push('}');
    }

    /// Numbers as an array.
    fn numbers(out: &mut String, v: &[f32]) {
        out.push('[');
        for (k, v) in v.iter().enumerate() {
            if k > 0 {
                out.push(',');
            }
            number(out, f64::from(*v));
        }
        out.push(']');
    }

    /// A box as `[min x, y, z, max x, y, z]`, or null.
    fn corners(out: &mut String, b: Option<[[f32; 3]; 2]>) {
        let Some(b) = b else {
            out.push_str("null");
            return;
        };
        out.push('[');
        for (k, v) in b.iter().flatten().enumerate() {
            if k > 0 {
                out.push(',');
            }
            number(out, f64::from(*v));
        }
        out.push(']');
    }

    /// The model's buffers and meta; with `keep`, the points and triangles
    /// stay in the model for `statsJson` (the rest of the scene goes).
    fn pack(mut scene: Scene, keep: bool) -> Model {
        let vertices: usize = scene.batches.iter().map(|b| b.positions.len()).sum();
        let mut m = Model {
            positions: Vec::with_capacity(vertices),
            normals: Vec::with_capacity(vertices),
            indices: Vec::with_capacity(scene.batches.iter().map(|b| b.indices.len()).sum()),
            edges: Vec::with_capacity(scene.batches.iter().map(|b| b.edges.len()).sum()),
            colors: Vec::new(),
            uvs: Default::default(),
            images: scene
                .images
                .iter_mut()
                .map(|i| std::mem::take(&mut i.data))
                .collect(),
            points: std::mem::take(&mut scene.points),
            point_colors: scene.point_colors.take().unwrap_or_default(),
            meta: String::new(),
            kept: None,
            #[cfg(feature = "model")]
            props: None,
        };
        let o = &mut m.meta;
        o.push_str("{\"origin\":[");
        for (k, v) in scene.origin.iter().enumerate() {
            if k > 0 {
                o.push(',');
            }
            number(o, *v);
        }
        o.push_str("],\"bounds\":");
        corners(o, scene.bounds);
        o.push_str(",\"framing\":");
        corners(o, scene.framing);
        o.push_str(",\"unit\":");
        match scene.unit {
            Some(u) => {
                o.push_str("{\"name\":");
                string(o, u.name());
                o.push_str(",\"metres\":");
                number(o, u.metres());
                o.push('}');
            }
            None => o.push_str("null"),
        }
        o.push_str(",\"batches\":[");
        for (i, b) in scene.batches.iter().enumerate() {
            if i > 0 {
                o.push(',');
            }
            o.push_str("{\"class\":");
            string(o, &b.class);
            o.push_str(",\"color\":");
            match b.color {
                Some(c) => {
                    o.push('[');
                    for (k, v) in c.iter().enumerate() {
                        if k > 0 {
                            o.push(',');
                        }
                        number(o, f64::from(*v));
                    }
                    o.push(']');
                }
                None => o.push_str("null"),
            }
            let color0 = match &b.colors {
                Some(c) => {
                    let at = m.colors.len() as i64;
                    m.colors.extend_from_slice(c);
                    at
                }
                None => -1,
            };
            match b.storey {
                Some(s) => o.push_str(&format!(",\"storey\":{s}")),
                None => o.push_str(",\"storey\":null"),
            }
            // Where each set's coordinates start, in vertices, -1 for none.
            let mut uv = [-1i64; exav_render::mesh::UV_SETS];
            for (set, coords) in b.uvs.iter().enumerate() {
                if !coords.is_empty() {
                    uv[set] = (m.uvs[set].len() / 2) as i64;
                    m.uvs[set].extend_from_slice(coords);
                }
            }
            let uv = uv.map(|v| v.to_string()).join(",");
            let material = b.material.map_or("null".to_string(), |i| i.to_string());
            o.push_str(&format!(
                ",\"vertex\":{},\"vertices\":{},\"index\":{},\"indices\":{},\"edge\":{},\"edges\":{},\"color0\":{},\"material\":{},\"uv\":[{}]}}",
                m.positions.len() / 3,
                b.positions.len() / 3,
                m.indices.len(),
                b.indices.len(),
                m.edges.len() / 3,
                b.edges.len() / 3,
                color0,
                material,
                uv
            ));
            m.positions.extend_from_slice(&b.positions);
            m.normals.extend_from_slice(&b.normals);
            m.indices.extend_from_slice(&b.indices);
            m.edges.extend_from_slice(&b.edges);
        }
        o.push_str("],\"elements\":[");
        for (i, e) in scene.elements.iter().enumerate() {
            if i > 0 {
                o.push(',');
            }
            o.push_str(&format!("{{\"id\":{},\"globalId\":", e.id));
            string(o, &e.global_id);
            o.push_str(",\"class\":");
            string(o, &e.class);
            o.push_str(",\"name\":");
            string(o, &e.name);
            match e.node {
                Some(n) => o.push_str(&format!(",\"node\":{n}")),
                None => o.push_str(",\"node\":null"),
            }
            match e.storey {
                Some(s) => o.push_str(&format!(",\"storey\":{s}")),
                None => o.push_str(",\"storey\":null"),
            }
            o.push_str(",\"ranges\":[");
            for (k, r) in e.ranges.iter().enumerate() {
                if k > 0 {
                    o.push(',');
                }
                o.push_str(&format!("[{},{},{}]", r.batch, r.first, r.count));
            }
            o.push_str("]}");
        }
        o.push_str("],\"materials\":[");
        for (i, mat) in scene.materials.iter().enumerate() {
            if i > 0 {
                o.push(',');
            }
            material(o, mat);
        }
        o.push_str("],\"images\":[");
        for (i, image) in scene.images.iter().enumerate() {
            if i > 0 {
                o.push(',');
            }
            o.push_str("{\"mime\":");
            string(o, image.mime);
            o.push_str(&format!(
                ",\"width\":{},\"height\":{},\"decode\":[{},{}]}}",
                image.width, image.height, image.target.0, image.target.1
            ));
        }
        o.push_str("],\"nodes\":[");
        for (i, n) in scene.nodes.iter().enumerate() {
            if i > 0 {
                o.push(',');
            }
            o.push_str(&format!("{{\"id\":{},\"class\":", n.id));
            string(o, &n.class);
            o.push_str(",\"name\":");
            string(o, &n.name);
            match n.parent {
                Some(p) => o.push_str(&format!(",\"parent\":{p}")),
                None => o.push_str(",\"parent\":null"),
            }
            match n.elevation {
                Some(e) => o.push_str(&format!(",\"elevation\":{e}}}")),
                None => o.push_str(",\"elevation\":null}"),
            }
        }
        let w = &scene.warnings;
        o.push_str("],\"warnings\":{\"unsupported\":{");
        for (i, (k, v)) in w.unsupported.iter().enumerate() {
            if i > 0 {
                o.push(',');
            }
            string(o, k);
            o.push_str(&format!(":{v}"));
        }
        o.push_str(&format!(
            "}},\"invalid\":{},\"booleansSkipped\":{},\"truncated\":{},\"inexactFaces\":{},\"damaged\":{},\"libraries\":{},\"textures\":{{\"unreadable\":{},\"ktx2\":{},\"scaled\":{},\"overBytes\":{},\"overCount\":{}}},\"simplified\":{}}}}}",
            w.invalid,
            w.booleans_skipped,
            w.truncated,
            w.inexact_faces,
            w.damaged,
            w.libraries_missing,
            w.textures_unreadable,
            w.textures_ktx2,
            w.textures_scaled,
            w.textures_over_bytes,
            w.textures_over_count,
            w.materials_simplified
        ));
        if keep {
            // What the figures need: the points, the triangles, the box and
            // whether the file was read whole.
            for b in &mut scene.batches {
                b.normals = Vec::new();
                b.edges = Vec::new();
                b.colors = None;
                b.uvs = Default::default();
            }
            scene.elements = Vec::new();
            scene.materials = Vec::new();
            scene.images = Vec::new();
            m.kept = Some(scene);
        }
        m
    }

    /// Saturating: Infinity is no limit but the module's memory, NaN and
    /// anything not positive draw nothing.
    fn budget(max_triangles: f64) -> usize {
        max_triangles as usize
    }

    /// A limit that 0 lifts: a positive number is the limit (saturating), and
    /// anything else that is not a count (a negative number, NaN) allows none.
    fn bound(limit: f64) -> u64 {
        if limit == 0.0 {
            u64::MAX
        } else if limit >= 1.0 {
            limit as u64
        } else {
            0
        }
    }

    /// What a model's images may take; each limit as `bound` says.
    #[cfg(any(feature = "model", feature = "threemf"))]
    fn texture_limits(bytes: f64, size: f64, count: f64) -> exav_render::mesh::TextureLimits {
        exav_render::mesh::TextureLimits {
            max_bytes: bound(bytes),
            max_size: bound(size).min(u64::from(u32::MAX)) as u32,
            max_count: bound(count).min(usize::MAX as u64) as usize,
        }
    }

    /// Reads an IFC model within `max_triangles`.
    #[cfg(feature = "model")]
    #[wasm_bindgen(js_name = parseIfc)]
    pub fn parse_ifc(bytes: &[u8], max_triangles: f64) -> Result<Model, JsError> {
        let limits = exav_render::ifc::Limits {
            max_triangles: budget(max_triangles),
        };
        exav_render::ifc::read(bytes, &limits)
            .map(|scene| pack(scene, false))
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// Reads a STEP part or assembly within `max_triangles` and `max_parts`
    /// occurrences (0: no limit).
    #[cfg(feature = "model")]
    #[wasm_bindgen(js_name = parseStep)]
    pub fn parse_step(bytes: &[u8], max_triangles: f64, max_parts: f64) -> Result<Model, JsError> {
        let limits = exav_render::step::Limits {
            max_triangles: budget(max_triangles),
            max_parts: bound(max_parts).min(usize::MAX as u64) as usize,
        };
        exav_render::step::read(bytes, &limits)
            .map(|scene| pack(scene, false))
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// Keeps an IFC file, indexed, in a model with no geometry, for
    /// `propertiesJson`. The page opens it in a worker of its own, after the
    /// worker that read the file (and holds far more memory) has stopped.
    #[cfg(feature = "model")]
    #[wasm_bindgen(js_name = openIfc)]
    pub fn open_ifc(bytes: Vec<u8>) -> Result<Model, JsError> {
        let props = exav_render::ifc::open(bytes).map_err(|e| JsError::new(&e.to_string()))?;
        let mut m = pack(Scene::default(), false);
        m.props = Some(props);
        Ok(m)
    }

    /// Reads a binary or ASCII STL within `max_triangles`.
    #[cfg(feature = "model")]
    #[wasm_bindgen(js_name = parseStl)]
    pub fn parse_stl(bytes: &[u8], max_triangles: f64) -> Result<Model, JsError> {
        exav_render::stl::read(bytes, budget(max_triangles))
            .map(|s| pack(s, true))
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// The files of `names`, as `(name, bytes)`: `names[i]` is the file whose
    /// bytes are the `lengths[i]` bytes of `files` after those before.
    #[cfg(feature = "model")]
    fn given<'a>(
        names: &'a [String],
        files: &'a [u8],
        lengths: &[u32],
    ) -> Result<Vec<(&'a str, &'a [u8])>, JsError> {
        let mut at = 0usize;
        let mut out: Vec<(&str, &[u8])> = Vec::new();
        for (name, len) in names.iter().zip(lengths) {
            let end = at
                .checked_add(*len as usize)
                .filter(|e| *e <= files.len())
                .ok_or_else(|| JsError::new("a file is longer than the bytes given"))?;
            out.push((name.as_str(), files.get(at..end).unwrap_or(&[])));
            at = end;
        }
        Ok(out)
    }

    /// A JSON array of strings.
    #[cfg(feature = "model")]
    fn names_json(names: &[String]) -> String {
        let quoted: Vec<String> = names
            .iter()
            .map(|n| {
                let mut o = String::new();
                string(&mut o, n);
                o
            })
            .collect();
        format!("[{}]", quoted.join(","))
    }

    /// Reads a Wavefront OBJ within `max_triangles`, dressed with the
    /// material libraries and images among the files given (see
    /// [`parse_gltf_with`] for how they are given; none is allowed); its
    /// images are held as a glTF's are (see [`parse_gltf`]).
    #[cfg(feature = "model")]
    #[allow(clippy::too_many_arguments)]
    #[wasm_bindgen(js_name = parseObj)]
    pub fn parse_obj(
        bytes: &[u8],
        max_triangles: f64,
        max_texture_bytes: f64,
        max_texture_size: f64,
        max_textures: f64,
        names: Vec<String>,
        files: &[u8],
        lengths: Vec<u32>,
    ) -> Result<Model, JsError> {
        let given = given(&names, files, &lengths)?;
        let textures = texture_limits(max_texture_bytes, max_texture_size, max_textures);
        exav_render::obj::read_with(bytes, budget(max_triangles), &given, &textures)
            .map(|s| pack(s, true))
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// The files an OBJ's material libraries are in, as it writes their
    /// names: a JSON array of strings, empty when it names none.
    #[cfg(feature = "model")]
    #[wasm_bindgen(js_name = objFiles)]
    pub fn obj_files(bytes: &[u8]) -> String {
        names_json(&exav_render::obj::libraries(bytes))
    }

    /// The files the images of the material libraries given are in, as the
    /// libraries write their names: a JSON array of strings. The libraries
    /// are given as for [`parse_obj`].
    #[cfg(feature = "model")]
    #[wasm_bindgen(js_name = mtlFiles)]
    pub fn mtl_files(
        names: Vec<String>,
        files: &[u8],
        lengths: Vec<u32>,
    ) -> Result<String, JsError> {
        let given = given(&names, files, &lengths)?;
        Ok(names_json(&exav_render::obj::images(&given)))
    }

    /// Reads a Stanford PLY, ASCII or binary, within `max_triangles`; a file
    /// without faces is a cloud of at most `max_points` points (0: no limit).
    #[cfg(feature = "model")]
    #[wasm_bindgen(js_name = parsePly)]
    pub fn parse_ply(bytes: &[u8], max_triangles: f64, max_points: f64) -> Result<Model, JsError> {
        let limits = exav_render::ply::Limits {
            max_triangles: budget(max_triangles),
            max_points: bound(max_points).min(usize::MAX as u64) as usize,
        };
        exav_render::ply::read_with(bytes, &limits)
            .map(|s| pack(s, true))
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// Reads a glTF 2.0 document or GLB file within `max_triangles`; its
    /// images are held to `max_texture_bytes` of decoded RGBA, a longest side
    /// of `max_texture_size` pixels (a larger one is scaled down) and
    /// `max_textures` of them, each 0 for no limit.
    #[cfg(feature = "model")]
    #[wasm_bindgen(js_name = parseGltf)]
    pub fn parse_gltf(
        bytes: &[u8],
        max_triangles: f64,
        max_texture_bytes: f64,
        max_texture_size: f64,
        max_textures: f64,
    ) -> Result<Model, JsError> {
        let textures = texture_limits(max_texture_bytes, max_texture_size, max_textures);
        exav_render::gltf::read_with_limits(bytes, budget(max_triangles), &[], &textures)
            .map(|s| pack(s, true))
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// Reads a 3MF package within `max_triangles`; its model parts, the root
    /// and the others it names, may hold `max_part_bytes` together once
    /// inflated, 0 for no limit. Anything else that is not a count of bytes (a
    /// negative number, NaN) allows none. Its texture parts may hold
    /// `max_image_bytes` together, and its images are held to
    /// `max_texture_bytes` of decoded RGBA, a longest side of
    /// `max_texture_size` pixels and `max_textures` of them, each as the
    /// others.
    #[cfg(feature = "threemf")]
    #[allow(clippy::too_many_arguments)]
    #[wasm_bindgen(js_name = parseThreemf)]
    pub fn parse_threemf(
        bytes: &[u8],
        max_triangles: f64,
        max_part_bytes: f64,
        max_image_bytes: f64,
        max_texture_bytes: f64,
        max_texture_size: f64,
        max_textures: f64,
    ) -> Result<Model, JsError> {
        let limits = exav_render::threemf::Limits {
            max_triangles: budget(max_triangles),
            max_part_bytes: bound(max_part_bytes),
            max_image_bytes: bound(max_image_bytes),
            textures: texture_limits(max_texture_bytes, max_texture_size, max_textures),
        };
        exav_render::threemf::read(bytes, &limits)
            .map(|s| pack(s, true))
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// The files a glTF document's buffers, then its images, are in, as the
    /// URIs it writes them: a JSON array of strings, empty when it needs none.
    #[cfg(feature = "model")]
    #[wasm_bindgen(js_name = gltfFiles)]
    pub fn gltf_files(bytes: &[u8]) -> Result<String, JsError> {
        let fail = |e: exav_render::gltf::Error| JsError::new(&e.to_string());
        let mut names = exav_render::gltf::external_buffers(bytes).map_err(fail)?;
        for image in exav_render::gltf::external_images(bytes).map_err(fail)? {
            if !names.contains(&image) {
                names.push(image);
            }
        }
        Ok(names_json(&names))
    }

    /// [`parse_gltf`], given the files of the buffers and the images:
    /// `names[i]` is the URI whose bytes are the `lengths[i]` bytes of `files`
    /// after those before.
    #[cfg(feature = "model")]
    #[allow(clippy::too_many_arguments)]
    #[wasm_bindgen(js_name = parseGltfWith)]
    pub fn parse_gltf_with(
        bytes: &[u8],
        max_triangles: f64,
        max_texture_bytes: f64,
        max_texture_size: f64,
        max_textures: f64,
        names: Vec<String>,
        files: &[u8],
        lengths: Vec<u32>,
    ) -> Result<Model, JsError> {
        let given = given(&names, files, &lengths)?;
        let textures = texture_limits(max_texture_bytes, max_texture_size, max_textures);
        exav_render::gltf::read_with_limits(bytes, budget(max_triangles), &given, &textures)
            .map(|s| pack(s, true))
            .map_err(|e| JsError::new(&e.to_string()))
    }
}

/// The values of the JSON the modules answer with.
#[cfg(any(
    feature = "model",
    feature = "threemf",
    feature = "pdf",
    feature = "office-docx",
    feature = "office-pptx",
    feature = "office-xlsx"
))]
mod json {
    pub(crate) fn string(out: &mut String, s: &str) {
        out.push('"');
        for c in s.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                c => out.push(c),
            }
        }
        out.push('"');
    }

    #[cfg(any(feature = "model", feature = "threemf", feature = "pdf"))]
    pub(crate) fn number(out: &mut String, v: f64) {
        if v.is_finite() {
            out.push_str(&format!("{v}"));
        } else {
            out.push_str("null");
        }
    }
}

#[cfg(feature = "pdf")]
mod pdf;

#[cfg(any(
    feature = "office-docx",
    feature = "office-pptx",
    feature = "office-xlsx"
))]
mod office;

#[cfg(feature = "sheets")]
mod sheets;

#[cfg(feature = "slides")]
mod slides;

#[cfg(feature = "docs")]
mod docs;

#[cfg(feature = "table")]
mod table;

#[cfg(feature = "sniff")]
mod sniff;

#[cfg(feature = "dicom")]
mod dicom {
    use exav_render::dicom::{Dicom, Frame, Limits, Why};
    use wasm_bindgen::prelude::*;

    /// A read DICOM file and the frame of it decoded last, so that a change
    /// of window decodes nothing again.
    #[wasm_bindgen]
    pub struct DicomFile {
        file: Dicom,
        frame: Option<(usize, Frame)>,
    }

    /// Red, green, blue and alpha of a frame, and the window applied to it.
    #[wasm_bindgen]
    pub struct DicomPicture {
        pub width: u32,
        pub height: u32,
        #[wasm_bindgen(getter_with_clone)]
        pub rgba: Vec<u8>,
        /// Absent for a colour frame.
        pub center: Option<f64>,
        pub window: Option<f64>,
        /// The data of the frame ends early.
        pub cut: bool,
    }

    /// The error a page takes its message by: the code, then what it is about.
    fn error(why: Why) -> JsError {
        JsError::new(&format!("{}:{}", why.code(), why.detail()))
    }

    /// Read the elements of a file. The limits are the reader's `Limits`,
    /// 0 for none.
    #[wasm_bindgen(js_name = openDicom)]
    pub fn open(
        bytes: Vec<u8>,
        max_inflated: f64,
        max_frame_bytes: f64,
        max_elements: f64,
        max_tags: f64,
    ) -> Result<DicomFile, JsError> {
        // A negative or a NaN becomes 0.
        let limits = Limits {
            max_inflated: max_inflated as u64,
            max_frame_bytes: max_frame_bytes as u64,
            max_elements: max_elements as usize,
            max_tags: max_tags as usize,
        };
        Dicom::open(bytes, limits)
            .map(|file| DicomFile { file, frame: None })
            .map_err(error)
    }

    #[wasm_bindgen]
    impl DicomFile {
        /// `Dicom::info_json`.
        pub fn info(&self) -> String {
            self.file.info_json()
        }

        /// The bytes of the encapsulated document.
        pub fn document(&self) -> Option<Vec<u8>> {
            self.file.document().map(|(_, bytes)| bytes.to_vec())
        }

        /// Frame `index` through the window, or through the file's own when
        /// either number is absent.
        pub fn render(
            &mut self,
            index: usize,
            center: Option<f64>,
            window: Option<f64>,
        ) -> Result<DicomPicture, JsError> {
            if self.frame.as_ref().is_none_or(|(i, _)| *i != index) {
                self.frame = None;
                self.frame = Some((index, self.file.frame(index).map_err(error)?));
            }
            let Some((_, frame)) = &self.frame else {
                return Err(error(Why::NoPicture));
            };
            let picture = self.file.render(frame, index, center.zip(window));
            Ok(DicomPicture {
                width: picture.width,
                height: picture.height,
                rgba: picture.rgba,
                center: picture.window.map(|w| w.0),
                window: picture.window.map(|w| w.1),
                cut: picture.cut,
            })
        }
    }
}

#[cfg(feature = "invoice")]
mod invoice {
    use exav_render::invoice::{Limits, read, signed_content};
    use wasm_bindgen::prelude::*;

    /// The XML inside a signed envelope (`.p7m`), undefined for another file.
    #[wasm_bindgen(js_name = invoiceContent)]
    pub fn invoice_content(bytes: &[u8]) -> Option<Vec<u8>> {
        signed_content(bytes).map(std::borrow::Cow::into_owned)
    }

    /// The JSON of an invoice's page (`Invoice::to_json`). `max_bytes` and
    /// `max_memory` are the reader's `Limits`, 0 for none. Throws "too large",
    /// "not an invoice" or why the XML does not parse.
    #[wasm_bindgen(js_name = parseInvoice)]
    pub fn parse_invoice(bytes: &[u8], max_bytes: f64, max_memory: f64) -> Result<String, JsError> {
        let bound = |n: f64| if n > 0.0 { n as u64 } else { 0 };
        let limits = Limits {
            max_bytes: bound(max_bytes),
            max_memory: bound(max_memory),
        };
        read(bytes, &limits)
            .map(|i| i.to_json())
            .map_err(|e| JsError::new(&e.to_string()))
    }
}

#[cfg(feature = "text")]
mod text {
    use wasm_bindgen::prelude::*;

    /// How a file is read as text: `bytes[start, end)` in the encoding of the
    /// WHATWG label, for a `TextDecoder` with `ignoreBOM`.
    #[wasm_bindgen]
    pub struct FileReading(exav_unpack::text::Reading);

    #[wasm_bindgen]
    impl FileReading {
        /// The WHATWG label of the encoding.
        #[wasm_bindgen(getter)]
        pub fn encoding(&self) -> String {
            self.0.encoding.label().to_owned()
        }

        /// After the byte-order mark.
        #[wasm_bindgen(getter)]
        pub fn start(&self) -> usize {
            self.0.start
        }

        /// Before the character a partial read cut.
        #[wasm_bindgen(getter)]
        pub fn end(&self) -> usize {
            self.0.end
        }
    }

    /// How `bytes` are read as text by exav-unpack's rule, or `undefined` when
    /// they are not text. `partial`: `bytes` are the start of a longer file.
    #[wasm_bindgen(js_name = fileReading)]
    pub fn file_reading(bytes: &[u8], partial: bool) -> Option<FileReading> {
        exav_unpack::text::file_reading(bytes, partial).map(FileReading)
    }

    /// How a page is read, as `FileReading` says of a file.
    #[wasm_bindgen]
    pub struct PageReading(exav_unpack::html::Reading);

    #[wasm_bindgen]
    impl PageReading {
        /// The WHATWG name of the encoding.
        #[wasm_bindgen(getter)]
        pub fn encoding(&self) -> String {
            self.0.encoding.name().to_owned()
        }

        /// After the byte-order mark.
        #[wasm_bindgen(getter)]
        pub fn start(&self) -> usize {
            self.0.start
        }

        #[wasm_bindgen(getter)]
        pub fn end(&self) -> usize {
            self.0.end
        }
    }

    /// How `bytes`, a page shown as its source, are read: in the encoding the
    /// scanner reads a page in (`exav_unpack::html::reading`: a byte-order
    /// mark, its `<meta charset>`, else UTF-8 when valid, else windows-1252),
    /// or `undefined` when `fileReading` says they are not text.
    #[wasm_bindgen(js_name = pageReading)]
    pub fn page_reading(bytes: &[u8], partial: bool) -> Option<PageReading> {
        exav_unpack::text::file_reading(bytes, partial)?;
        Some(PageReading(exav_unpack::html::reading(bytes)))
    }

    /// JSON indented (exav-render's `text_view`) as the JSON of its
    /// `Formatted`, or `undefined` when `text` is not JSON.
    #[wasm_bindgen(js_name = formatJson)]
    pub fn format_json(text: &str, max_lines: usize) -> Option<String> {
        exav_render::text_view::format_json(text, max_lines).map(|f| f.to_json())
    }

    /// XML indented, as the JSON of its `Formatted`, or `undefined` when
    /// `text` does not start with markup.
    #[wasm_bindgen(js_name = formatXml)]
    pub fn format_xml(text: &str, max_lines: usize) -> Option<String> {
        exav_render::text_view::format_xml(text, max_lines).map(|f| f.to_json())
    }

    /// A diff's lines marked, as the JSON of its `Formatted`.
    #[wasm_bindgen(js_name = formatDiff)]
    pub fn format_diff(text: &str, max_lines: usize) -> String {
        exav_render::text_view::format_diff(text, max_lines).to_json()
    }

    /// Reads Markdown into the JSON of `exav_render::markdown::Document`.
    #[wasm_bindgen(js_name = parseMarkdown)]
    pub fn parse_markdown(source: &str) -> String {
        exav_render::markdown::parse(source).to_json()
    }
}

//! exav's own: a presentation kept open for a viewer.

use std::collections::HashMap;
use std::sync::PoisonError;

use exav_render_ooxml::shim::guard;
use exav_render_ooxml::view::{
    self, Drawn, END_OF_LINE, Entry, Limits, Link, Needs, RTL, Target, TextData,
};
use exav_render_ooxml::{Error, failed};

use super::{Presentation, RenderOptions};
use crate::pptx_render::{
    PositionedTextRun, Primitive, RenderedSlide, SlideRenderer, TextLinkTarget, TextParagraph,
    Transform,
};

/// CSS pixels, which slides are laid out in, to points.
const POINTS: f64 = 0.75;
/// The most slides whose layout is kept.
const KEPT: usize = 16;

struct Laid {
    slide: RenderedSlide,
    fallback: Option<SlideRenderer>,
    /// What laying it out left out.
    gaps: Vec<String>,
}

pub struct Document {
    deck: Presentation,
    limits: Limits,
    needs: Needs,
    gaps: Vec<String>,
    count: usize,
    laid: HashMap<usize, Laid>,
    fallbacks: std::collections::HashSet<(u64, usize, bool, bool)>,
}

impl Document {
    /// Reads `data`, a PPTX package.
    pub fn open(data: &[u8], limits: &Limits) -> Result<Self, Error> {
        let (opened, mut gaps) = view::call(limits, || {
            let needs = view::needs(data, limits)?;
            let mut deck = Presentation::open_with_limits(data, &crate::draw::pptx_limits())
                .map_err(failed)?;
            // The first family registered is the one a missing family gets.
            for (bold, italic, bytes) in exav_render_ooxml::base_latin::faces() {
                deck.register_font(exav_render_ooxml::base_latin::FAMILY, bold, italic, bytes)
                    .map_err(failed)?;
            }
            let count = deck.snapshot().map_err(failed)?.slides.len();
            Ok((deck, needs, count))
        })?;
        let (deck, needs, mut count) = opened;
        if limits.max_pages != 0 && count as u64 > limits.max_pages {
            count = limits.max_pages as usize;
            gaps.push("slides past the limit are left out".to_owned());
        }
        Ok(Self {
            deck,
            limits: *limits,
            needs,
            gaps,
            count,
            laid: HashMap::new(),
            fallbacks: Default::default(),
        })
    }

    pub fn font_needs(&self) -> Needs {
        self.needs.clone()
    }

    pub fn register_font(
        &mut self,
        family: &str,
        bold: bool,
        italic: bool,
        data: &[u8],
    ) -> Result<(), Error> {
        let data = view::face(data, bold)?;
        self.deck
            .register_font(family, bold, italic, &data)
            .map_err(failed)?;
        // One face of the same bytes and style under another name adds no glyph.
        let key = (view::digest(&data), data.len(), bold, italic);
        if self.fallbacks.insert(key) {
            self.deck
                .register_fallback_font(family, bold, italic, &data)
                .map_err(failed)?;
        }
        self.laid.clear();
        Ok(())
    }

    pub fn layout(&mut self) -> Result<usize, Error> {
        Ok(self.count)
    }

    /// The speaker notes of each slide, empty where it has none.
    pub fn notes(&self) -> Vec<String> {
        self.deck
            .slides()
            .iter()
            .map(|slide| slide.notes.clone())
            .collect()
    }

    pub fn gaps(&self) -> Vec<String> {
        self.gaps.clone()
    }

    /// Lays `slide` out if it is not kept.
    fn slide(&mut self, slide: usize) -> Result<&Laid, Error> {
        if slide >= self.count {
            return Err(failed("no such page"));
        }
        if !self.laid.contains_key(&slide) {
            let deck = &mut self.deck;
            let ((rendered, fallback), gaps) = view::call(&self.limits, || {
                deck.render_slide_with_renderer(slide, Default::default())
                    .map_err(failed)
            })?;
            if self.laid.len() >= KEPT {
                self.laid.clear();
            }
            let laid = Laid {
                slide: rendered,
                fallback,
                gaps,
            };
            self.laid.insert(slide, laid);
        }
        self.laid
            .get(&slide)
            .ok_or_else(|| failed("the slide was not laid out"))
    }

    pub fn page_size(&mut self, slide: usize) -> Result<(f64, f64), Error> {
        let list = &self.slide(slide)?.slide.display_list;
        Ok((
            f64::from(list.width) * POINTS,
            f64::from(list.height) * POINTS,
        ))
    }

    /// The `width` x `height` pixels whose first is the slide's point
    /// `(x, y) / scale`; `scale` is pixels a point.
    #[allow(clippy::too_many_arguments)]
    pub fn draw(
        &mut self,
        slide: usize,
        scale: f64,
        x: f64,
        y: f64,
        width: u32,
        height: u32,
        background: u32,
    ) -> Result<Drawn, Error> {
        self.slide(slide)?;
        let Some(laid) = self.laid.get_mut(&slide) else {
            return Err(failed("no such page"));
        };
        let (rendered, fallback) = (&laid.slide, &mut laid.fallback);
        let deck = &mut self.deck;
        let options = RenderOptions {
            scale: (scale * POINTS) as f32,
            window: Some((x as f32, y as f32, width, height)),
            background: super::Background::Color(view::hex_color(background)),
            ..Default::default()
        };
        let (rgba, mut gaps) = view::call(&self.limits, move || {
            let mut images: crate::pptx_raster::AssetMap<'_> = deck
                .media()
                .iter()
                .map(|part| (part.part_path.as_str(), part.bytes.as_slice()))
                .collect();
            let pending: Vec<(&str, Vec<u8>)> = rendered
                .display_list
                .primitives
                .iter()
                .filter_map(|primitive| match primitive {
                    Primitive::Image {
                        asset_id: Some(id), ..
                    } if id.starts_with("pending-media:") => Some(id.as_str()),
                    _ => None,
                })
                .map(|id| deck.media_bytes(id).map(|bytes| (id, bytes)))
                .collect::<super::Result<_>>()
                .map_err(failed)?;
            images.extend(pending.iter().map(|(id, bytes)| (*id, bytes.as_slice())));
            let built_in = fallback.is_some();
            let shared;
            let renderer = match fallback {
                Some(renderer) => renderer,
                None => {
                    shared = deck.renderer();
                    &*shared
                }
            };
            let resources = crate::pptx_raster::RenderResources::new(renderer.fonts(), &images)
                .with_label_font(renderer.fallback_font());
            let mut shared_glyphs = deck
                .caches()
                .glyphs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut own_glyphs = Default::default();
            // A face of the built-in renderer has ids of its own.
            let glyphs = if built_in {
                &mut own_glyphs
            } else {
                &mut *shared_glyphs
            };
            let mut cached = deck
                .caches()
                .images
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            crate::pptx_raster::render_slide_shared(
                &rendered.display_list,
                &resources,
                &options,
                glyphs,
                &mut cached,
            )
            .map(|picture| view::straight(picture.bytes))
            .map_err(failed)
        })?;
        view::add(&mut gaps, &laid.gaps);
        Ok(Drawn { rgba, gaps })
    }

    /// The slide's text, a run a line piece, in the order it is painted.
    pub fn text(&mut self, slide: usize) -> Result<(TextData, Vec<String>), Error> {
        let limits = self.limits;
        let rendered = &self.slide(slide)?.slide;
        view::call(&limits, || {
            let mut data = TextData::new();
            each_box(&rendered.display_list.primitives, &mut |block| {
                for line in block.lines {
                    let runs = line.runs.len();
                    for (at, run) in line.runs.iter().enumerate() {
                        if !guard::work(1 + run.glyphs.len() as u64) {
                            return;
                        }
                        let Some(edges) = edges(run) else { continue };
                        let base = line.baseline - run.baseline_offset_px;
                        let flags = if edges.rtl { RTL } else { 0 }
                            | if at + 1 == runs { END_OF_LINE } else { 0 };
                        data.push(
                            &run.text,
                            block.affine(run.x, base),
                            f64::from(run.font_size_px) * POINTS,
                            f64::from(run.width) * POINTS,
                            flags,
                            &edges.spans,
                        );
                    }
                }
            });
            Ok(data)
        })
    }

    pub fn links(&mut self, slide: usize) -> Result<Vec<Link>, Error> {
        let (count, limits) = (self.count, self.limits);
        let rendered = &self.slide(slide)?.slide;
        let (links, _) = view::call(&limits, || {
            let mut links: Vec<Link> = Vec::new();
            each_box(&rendered.display_list.primitives, &mut |block| {
                // A link's offsets are of its paragraph; a line's, of the story,
                // where each paragraph ends with one unit.
                let mut start = 0;
                for paragraph in block.paragraphs {
                    let length = paragraph
                        .runs
                        .iter()
                        .map(|run| run.text.encode_utf16().count() as u32)
                        .sum::<u32>();
                    for link in &paragraph.links {
                        let to = match &link.target {
                            TextLinkTarget::Url { href } => Target::Url(href.clone()),
                            TextLinkTarget::Slide { index } if (*index as usize) < count => {
                                Target::Place {
                                    page: *index as usize,
                                    y: 0.0,
                                }
                            }
                            _ => continue,
                        };
                        let areas = block.areas(start + link.start, start + link.end);
                        if !areas.is_empty() {
                            links.push(Link { areas, to });
                        }
                    }
                    start += length + 1;
                }
            });
            Ok(links)
        })?;
        Ok(links)
    }

    /// The titles of the slides, those that one budget for all of them gives.
    pub fn outline(
        &mut self,
        _max_depth: u32,
        max_entries: usize,
    ) -> Result<(Vec<Entry>, Vec<String>), Error> {
        let limits = self.limits;
        view::call(&limits, || Ok(self.titles(max_entries)))
    }

    fn titles(&mut self, max_entries: usize) -> Vec<Entry> {
        let mut entries = Vec::new();
        for page in 0..self.count {
            if max_entries != 0 && entries.len() >= max_entries {
                break;
            }
            // Not kept: it may be cut for the slides before it.
            let laid;
            let rendered = match self.laid.get(&page) {
                Some(kept) => &kept.slide,
                None => match self.deck.render_slide_with_renderer(page, Default::default()) {
                    Ok(now) if guard::work(laying_out(&now.0)) => {
                        laid = now.0;
                        &laid
                    }
                    _ if guard::stopped() => break,
                    _ => {
                        guard::left_out(guard::Reason::LeftOut);
                        continue;
                    }
                },
            };
            let Some(title) = &rendered.display_list.title_shape else {
                continue;
            };
            let mut text = String::new();
            let mut top = 0.0;
            each_box(&rendered.display_list.primitives, &mut |block| {
                if block.shape == Some(title.as_str()) && text.is_empty() {
                    top = f64::from(block.frame[1]) * POINTS;
                    for line in block.lines {
                        if !text.is_empty() {
                            text.push(' ');
                        }
                        line.runs.iter().for_each(|run| text.push_str(&run.text));
                    }
                }
            });
            if !text.is_empty() {
                entries.push(Entry {
                    level: 1,
                    title: text,
                    page,
                    y: top,
                });
            }
        }
        // They are said when their slide is drawn.
        guard::take_missing_glyphs();
        entries
    }
}

/// The work of laying a slide out, which is nearly all in its text.
fn laying_out(slide: &RenderedSlide) -> u64 {
    let mut work = 1000;
    each_box(&slide.display_list.primitives, &mut |block| {
        for run in block.lines.iter().flat_map(|line| &line.runs) {
            work += 100 + 100 * run.glyphs.len() as u64;
        }
    });
    work
}

/// A text box and how it is placed.
struct Block<'a> {
    shape: Option<&'a str>,
    frame: [f32; 4],
    transform: &'a Transform,
    paragraphs: &'a [TextParagraph],
    lines: &'a [crate::pptx_render::PositionedTextLine],
}

impl Block<'_> {
    /// From a run at `(x, y)` of the slide to the page.
    fn affine(&self, x: f32, y: f32) -> [f64; 6] {
        let [bx, by, w, h] = self.frame.map(f64::from);
        let (cx, cy) = (bx + w / 2.0, by + h / 2.0);
        let angle = f64::from(self.transform.rotation_deg).to_radians();
        let (sin, cos) = (
            f64::from(exav_render_ooxml::shim::libm::sinf(angle as f32)),
            f64::from(exav_render_ooxml::shim::libm::cosf(angle as f32)),
        );
        let fx = if self.transform.flip_h { -1.0 } else { 1.0 };
        let fy = if self.transform.flip_v { -1.0 } else { 1.0 };
        // Turned and mirrored about the middle of the box, as it is painted.
        let (a, b, c, d) = (cos * fx, sin * fx, -sin * fy, cos * fy);
        let (dx, dy) = (f64::from(x) - cx, f64::from(y) - cy);
        [
            a,
            b,
            c,
            d,
            (cx + a * dx + c * dy) * POINTS,
            (cy + b * dx + d * dy) * POINTS,
        ]
    }

    /// The boxes of the text between two offsets of the story.
    fn areas(&self, start: u32, end: u32) -> Vec<[f64; 4]> {
        let mut areas = Vec::new();
        for line in self.lines {
            for run in &line.runs {
                if !guard::work(1) {
                    return areas;
                }
                // UTF-8 is never shorter than UTF-16.
                let past = run.start.saturating_add(run.text.len() as u32);
                if run.start >= end || past <= start {
                    continue;
                }
                if !guard::work(run.glyphs.len() as u64) {
                    return areas;
                }
                let Some(edges) = edges(run) else { continue };
                let mut unit = run.start;
                let mut span: Option<(f32, f32)> = None;
                for (character, [from, to]) in run.text.chars().zip(edges.spans) {
                    if unit >= start && unit < end {
                        let (low, high) = span.unwrap_or((f32::MAX, f32::MIN));
                        span = Some((low.min(from).min(to), high.max(from).max(to)));
                    }
                    unit += character.len_utf16() as u32;
                }
                let Some((low, high)) = span else { continue };
                // The box around the two ends, turned as the text is.
                let x = run.x + (f64::from(low) / POINTS) as f32;
                let right = run.x + (f64::from(high) / POINTS) as f32;
                let corners = [
                    (x, line.y),
                    (right, line.y),
                    (x, line.y + line.height),
                    (right, line.y + line.height),
                ]
                .map(|(x, y)| {
                    let at = self.affine(x, y);
                    (at[4], at[5])
                });
                let min =
                    |v: fn(&(f64, f64)) -> f64| corners.iter().map(v).fold(f64::INFINITY, f64::min);
                let max = |v: fn(&(f64, f64)) -> f64| {
                    corners.iter().map(v).fold(f64::NEG_INFINITY, f64::max)
                };
                let (left, top) = (min(|c| c.0), min(|c| c.1));
                areas.push([left, top, max(|c| c.0) - left, max(|c| c.1) - top]);
            }
        }
        areas
    }
}

fn each_box<'a>(primitives: &'a [Primitive], f: &mut impl FnMut(Block<'a>)) {
    for primitive in primitives {
        match primitive {
            Primitive::TextBox {
                shape_id,
                x,
                y,
                w,
                h,
                transform,
                paragraphs,
                lines,
                ..
            } => f(Block {
                shape: shape_id.as_deref(),
                frame: [*x, *y, *w, *h],
                transform,
                paragraphs,
                lines,
            }),
            Primitive::Chart { primitives, .. } | Primitive::Table { primitives, .. } => {
                each_box(primitives, f);
            }
            _ => {}
        }
    }
}

struct Edges {
    /// Start and end of each character from the run's start, in points.
    spans: Vec<[f32; 2]>,
    rtl: bool,
}

/// Where each character of `run` starts and ends: a cluster's room is shared by
/// its characters.
fn edges(run: &PositionedTextRun) -> Option<Edges> {
    // The first place of each cluster, by where its text starts.
    let mut clusters: Vec<(u32, f32)> = run.glyphs.iter().map(|g| (g.cluster, g.x)).collect();
    clusters.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.total_cmp(&b.1)));
    clusters.dedup_by_key(|c| c.0);
    let first = clusters.first()?.0;
    let rtl = clusters.len() > 1 && clusters[0].1 > clusters[clusters.len() - 1].1;
    // Each cluster ends where the next one to its right starts.
    let mut places: Vec<f32> = clusters.iter().map(|c| c.1).collect();
    places.sort_unstable_by(f32::total_cmp);
    let end = run.x + run.width;
    let ends = |x: f32| {
        places
            .get(places.partition_point(|&next| next <= x))
            .copied()
            .unwrap_or(end)
            .max(x)
    };
    let mut starts = Vec::new();
    let mut unit = first;
    for character in run.text.chars() {
        starts.push(unit);
        unit += character.len_utf16() as u32;
    }
    let at = |unit: u32| clusters.partition_point(|c| c.0 <= unit).saturating_sub(1);
    let mut spans = Vec::with_capacity(starts.len());
    let mut index = 0;
    while index < starts.len() {
        let cluster = at(starts[index]);
        // The characters up to the next cluster's first.
        let next = clusters.get(cluster + 1).map_or(u32::MAX, |c| c.0);
        let after = index + starts[index..].partition_point(|&unit| unit < next).max(1);
        let x = clusters[cluster].1;
        let each = (ends(x) - x) / (after - index) as f32;
        for part in 0..after - index {
            let part = if rtl { after - index - 1 - part } else { part };
            let from = (f64::from(x + each * part as f32 - run.x) * POINTS) as f32;
            let to = (f64::from(x + each * (part + 1) as f32 - run.x) * POINTS) as f32;
            spans.push(if rtl { [to, from] } else { [from, to] });
        }
        index = after;
    }
    Some(Edges { spans, rtl })
}

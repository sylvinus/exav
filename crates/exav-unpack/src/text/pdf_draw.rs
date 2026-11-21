//! What the device that reads a PDF's text keeps of the shapes the page
//! paints: a [`Scene`] per page. The shapes come from the same interpretation
//! as the text, so a page is interpreted once for both.
//!
//! Shapes are flattened to polygons in device space (the page as a person
//! sees it). A curve is cut so that no piece strays from it by more than a
//! 512th of the contour it belongs to (or by half a unit of a glyph's, if
//! that is more), which bounds the vertices a curve makes whatever its size.
//! A shape outside the page, or with a coordinate that is not finite, is left
//! out. Paint other than a plain colour is not
//! modelled: a soft mask is noted on the fills it covers, a shading is not
//! drawn (its bounds are kept), a tiling pattern is drawn cell by cell by the
//! device.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::rc::Rc;
use std::time::{Duration, Instant};

use hayro_interpret::font::OutlineGlyph;
use hayro_interpret::{FillRule as PdfRule, Image, StrokeProps};
use hayro_syntax::object::{Array, Dict, Name, ObjRef, Object, ObjectIdentifier, Stream};
use hayro_syntax::page::{Page, Resources};
use hayro_syntax::xref::XRef;
use kurbo::{Affine, BezPath, PathEl, Point, Rect, Shape, Stroke, StrokeOpts};

use crate::formats::pdf_parse::parse::MAX_DEPTH;
use crate::formats::pdf_parse::types::Primitive;
use crate::formats::pdf_raster::{Inlined, colour_space, inline_picture};
use crate::scene::{Clip, Fill, FillRule, Gap, Picture, SOFT_MASK, Scene};
use crate::{Budget, RasterSpace};

/// A contour is cut into pieces that stray from the curve by at most this
/// part of its own size.
const FLATTEN_PARTS: f64 = 512.0;

/// How deep the interpreter draws forms in forms: it leaves out the ones past
/// this.
const NESTED_FORMS: u32 = 50;

/// The pieces of a glyph's outline, in the glyph's units (a thousand to the
/// em), flattened once.
pub(super) struct GlyphShape {
    points: Vec<[f32; 2]>,
    ends: Vec<u32>,
}

impl GlyphShape {
    pub(super) fn of(glyph: &OutlineGlyph) -> Option<Self> {
        let mut shape = GlyphShape {
            points: Vec::new(),
            ends: Vec::new(),
        };
        flatten_into(&glyph.outline(), 0.5, &mut shape.points, &mut shape.ends)?;
        Some(shape)
    }
}

/// What a recorder is allowed to spend on a drawing.
pub(super) struct Settings {
    /// Contours kept on a page.
    pub max_shapes: Option<u64>,
    /// Inline picture pixels decoded on a page.
    pub max_picture_pixels: Option<u64>,
    /// Time a page's shapes may take to be kept.
    pub max_time: Option<Duration>,
}

pub(super) struct Recorder<'p> {
    settings: Settings,
    scene: Scene,
    /// Maps the interpreter's space to device space: the page as a person
    /// sees it (its crop box at the origin, turned by its rotation, y down).
    display: Affine,
    /// The page in the interpreter's space.
    user: Rect,
    /// The clip each `push_clip` made, the last being the one in force.
    clips: Vec<Option<u32>>,
    /// Whether each open transparency group has a soft mask.
    groups: Vec<bool>,
    masked: u32,
    shapes: u64,
    picture_pixels: u64,
    /// Bytes the inline pictures of the page hold.
    picture_bytes: u64,
    /// The file's total as the walk left it: what the inline pictures decode
    /// to is charged to it.
    budget: Budget,
    deadline: Option<Instant>,
    /// Nothing more is kept of the page.
    full: bool,
    layers: Layers,
    glyphs: HashMap<u128, Option<Rc<GlyphShape>>>,
    /// The resources of the page: where an inline picture finds the colour
    /// space it names.
    resources: Option<Resources<'p>>,
    /// The annotations of the page.
    annots: Option<Array<'p>>,
    /// What the page's colour spaces, as the pictures named them, came to.
    spaces: HashMap<String, Option<RasterSpace>>,
    /// The names of the page's colour spaces that other resources define
    /// differently, once a picture needed them: `Some(None)` when the walk was
    /// cut.
    shadowed: Option<Option<HashSet<String>>>,
}

/// What the walk for [`Recorder::shadowed_spaces`] carries.
struct Shadows<'p> {
    /// The colour spaces of the page.
    page: Dict<'p>,
    /// The objects whose resources were looked at, and the dictionaries of
    /// resources more than one object names.
    seen: HashSet<ObjectIdentifier>,
    names: HashSet<String>,
}

impl Shadows<'_> {
    /// Whether the object `id` is new to the walk. A dictionary inside another
    /// object has none and is always new: the object holding it is walked once.
    fn first(&mut self, id: Option<ObjectIdentifier>) -> bool {
        id.is_none_or(|id| self.seen.insert(id))
    }
}

impl<'p> Recorder<'p> {
    pub(super) fn new(settings: Settings, layers: Layers, budget: Budget) -> Self {
        Recorder {
            settings,
            scene: Scene::default(),
            display: Affine::IDENTITY,
            user: Rect::ZERO,
            clips: Vec::new(),
            groups: Vec::new(),
            masked: 0,
            shapes: 0,
            picture_pixels: 0,
            picture_bytes: 0,
            budget,
            deadline: None,
            full: false,
            layers,
            glyphs: HashMap::new(),
            resources: None,
            annots: None,
            spaces: HashMap::new(),
            shadowed: None,
        }
    }

    /// Start the drawing of `page`.
    pub(super) fn begin(&mut self, page: &Page<'p>) {
        let (width, height) = page.render_dimensions();
        let crop = page.intersected_crop_box();
        self.scene = Scene {
            bounds: [0.0, 0.0, width, height],
            ..Scene::default()
        };
        self.display = Affine::new(page.initial_transform(true).as_coeffs());
        self.user = Rect::new(crop.x0, crop.y0, crop.x1, crop.y1);
        self.clips.clear();
        self.groups.clear();
        self.masked = 0;
        self.shapes = 0;
        self.picture_pixels = 0;
        self.picture_bytes = 0;
        self.full = false;
        self.resources = Some(page.resources().clone());
        self.annots = page.raw().get::<Array<'p>>(b"Annots");
        self.spaces.clear();
        self.shadowed = None;
        self.deadline = self
            .settings
            .max_time
            .and_then(|t| Instant::now().checked_add(t));
        if !self.layers.is_empty() && self.hides_xobject(page.resources(), 0, &mut HashSet::new()) {
            self.scene.gap(Gap::HiddenLayer);
        }
    }

    /// Whether the XObjects `resources` names, or the resources of the forms
    /// among them, include one hidden by default by its own `/OC` entry: the
    /// interpreter skips it without telling the device. Every entry of an
    /// XObject dictionary looked at counts as a shape, and a form is followed
    /// once.
    fn hides_xobject(
        &mut self,
        resources: &Resources<'_>,
        nesting: u32,
        seen: &mut HashSet<ObjectIdentifier>,
    ) -> bool {
        for name in resources.x_objects.keys() {
            if self.done() || !self.count(1) {
                return false;
            }
            let Some(xobject) = resources.x_objects.get::<Stream<'_>>(&*name) else {
                continue;
            };
            let dict = xobject.dict();
            if let Some(oc) = dict.get::<Dict<'_>>(b"OC")
                && self
                    .layers
                    .hides_xobject(&oc, dict.get_ref(b"OC").map(ObjectIdentifier::from))
            {
                return true;
            }
            let is_form = dict
                .get::<Name<'_>>(b"Subtype")
                .is_some_and(|s| &*s == b"Form");
            if !is_form || nesting >= NESTED_FORMS || !seen.insert(xobject.obj_id()) {
                continue;
            }
            let own = dict.get::<Dict<'_>>(b"Resources").map(Resources::new);
            if self.hides_xobject(own.as_ref().unwrap_or(resources), nesting + 1, seen) {
                return true;
            }
        }
        false
    }

    /// The drawing of the page, which the recorder starts anew.
    pub(super) fn finish(&mut self) -> Scene {
        std::mem::take(&mut self.scene)
    }

    pub(super) fn display(&self) -> Affine {
        self.display
    }

    /// Whether nothing more is kept: the shapes or the time ran out.
    pub(super) fn done(&mut self) -> bool {
        if !self.full
            && let Some(d) = self.deadline
            && Instant::now() >= d
        {
            self.stop(Gap::Time);
        }
        self.full
    }

    /// Shapes the page may still add.
    pub(super) fn room(&self) -> u64 {
        self.settings
            .max_shapes
            .map_or(u64::MAX, |max| max.saturating_sub(self.shapes))
    }

    fn stop(&mut self, gap: Gap) {
        self.full = true;
        self.scene.gap(gap);
    }

    /// The page asks for more shapes than it may have: no more are kept.
    pub(super) fn cut(&mut self) {
        self.stop(Gap::Shapes);
    }

    /// A glyph or a pattern is not followed: it is nested past the bound.
    pub(super) fn nested(&mut self) {
        self.scene.gap(Gap::Nesting);
    }

    /// The marked content that begins is an optional content group hidden by
    /// default: the interpreter leaves out what it holds.
    pub(super) fn marked(&mut self, tag: &[u8], properties: Option<&Dict<'_>>) {
        if tag == b"OC"
            && let Some(p) = properties
            && self.layers.hides(p)
        {
            self.scene.gap(Gap::HiddenLayer);
        }
    }

    pub(super) fn group(&mut self, masked: bool) {
        self.groups.push(masked);
        self.masked += u32::from(masked);
    }

    pub(super) fn end_group(&mut self) {
        if self.groups.pop() == Some(true) {
            self.masked -= 1;
        }
    }

    /// A clip, under the one in force.
    pub(super) fn push_clip(&mut self, path: &BezPath, to_display: Affine, rule: PdfRule) {
        let parent = self.clips.last().copied().flatten();
        let mut now = parent;
        if !self.done() {
            // A clip with no area on the page (or none that is finite) lets
            // nothing through: it is kept with no contours.
            let contours = self.add(path, to_display, 0.0).unwrap_or_else(|| {
                let at = u32::try_from(self.scene.contour_ends.len()).unwrap_or(u32::MAX);
                at..at
            });
            self.scene.clips.push(Clip {
                contours,
                rule: rule_of(rule),
                parent,
            });
            now = u32::try_from(self.scene.clips.len() - 1).ok();
        }
        self.clips.push(now);
    }

    pub(super) fn pop_clip(&mut self) {
        self.clips.pop();
    }

    /// A shape of `grey` painted under the clip in force.
    pub(super) fn fill(
        &mut self,
        path: &BezPath,
        to_display: Affine,
        rule: PdfRule,
        grey: u8,
        masked: bool,
    ) {
        if self.done() {
            return;
        }
        if let Some(contours) = self.add(path, to_display, 0.0) {
            self.push_fill(contours, rule_of(rule), grey, masked);
        }
    }

    fn push_fill(&mut self, contours: Range<u32>, rule: FillRule, grey: u8, masked: bool) {
        let paint = if masked || self.masked > 0 {
            SOFT_MASK
        } else {
            0
        };
        self.scene.fills.push(Fill {
            contours,
            rule,
            grey,
            clip: self.clips.last().copied().flatten(),
            paint,
        });
    }

    /// A shape painted with a shading, which is not drawn.
    pub(super) fn shading(&mut self, path: &BezPath, to_display: Affine) {
        let bounds = (to_display * path.clone()).control_box();
        if bounds.x0.is_finite() && bounds.x1.is_finite() && bounds.y0.is_finite() {
            self.scene.shadings.push([
                bounds.x0 as f32,
                bounds.y0 as f32,
                bounds.x1 as f32,
                bounds.y1 as f32,
            ]);
        }
    }

    /// The outline of a stroke, filled non-zero.
    pub(super) fn stroke(
        &mut self,
        path: &BezPath,
        to_display: Affine,
        sp: &StrokeProps,
        grey: u8,
        masked: bool,
    ) {
        let width = f64::from(sp.line_width);
        if self.done() || !path.is_finite() || !(width > 0.0 && width.is_finite()) {
            return;
        }
        let size = path.control_box();
        let diagonal = size.width().hypot(size.height());
        let mut style = Stroke::new(width)
            .with_join(sp.line_join)
            .with_miter_limit(f64::from(sp.miter_limit))
            .with_caps(sp.line_cap);
        let pattern: Vec<f64> = sp.dash_array.iter().map(|&d| f64::from(d)).collect();
        let period: f64 = pattern.iter().sum();
        if !pattern.is_empty() && period > 0.0 && pattern.iter().all(|d| d.is_finite() && *d >= 0.0)
        {
            // One shape to a dash, counted before any is made.
            let accuracy = (diagonal / 1024.0).max(1e-6);
            let dashes = path.perimeter(accuracy) / period * (pattern.len() as f64 / 2.0).ceil();
            if dashes.is_nan() || dashes > self.room() as f64 {
                self.stop(Gap::Shapes);
                return;
            }
            style = style.with_dashes(f64::from(sp.dash_offset), pattern);
        }
        let tolerance = (width / 10.0).max(diagonal / 4096.0).max(1e-6);
        let outline = kurbo::stroke(
            path.elements().iter().copied(),
            &style,
            &StrokeOpts::default(),
            tolerance,
        );
        if let Some(contours) = self.add(&outline, to_display, 0.0) {
            self.push_fill(contours, FillRule::NonZero, grey, masked);
        }
    }

    /// The glyph, flattened once.
    pub(super) fn glyph_shape(
        &mut self,
        key: u128,
        glyph: &OutlineGlyph,
    ) -> Option<Rc<GlyphShape>> {
        if let Some(known) = self.glyphs.get(&key) {
            return known.clone();
        }
        let shape = GlyphShape::of(glyph).map(Rc::new);
        if self.glyphs.len() < super::pdf::MAX_REMEMBERED {
            self.glyphs.insert(key, shape.clone());
        }
        shape
    }

    /// A glyph's shape, placed by `to_display` (glyph units to device space).
    pub(super) fn fill_glyph(
        &mut self,
        shape: &GlyphShape,
        to_display: Affine,
        grey: u8,
        masked: bool,
    ) {
        if self.done() {
            return;
        }
        let contours = shape.ends.len() as u64;
        if contours == 0 || !self.count(contours) {
            return;
        }
        let (start, ends) = (self.scene.points.len(), self.scene.contour_ends.len());
        let mut bounds = Bounds::new();
        for p in &shape.points {
            let q = to_display * Point::new(f64::from(p[0]), f64::from(p[1]));
            bounds.add(q);
            self.scene.points.push([q.x as f32, q.y as f32]);
        }
        let base = u32::try_from(start).unwrap_or(u32::MAX);
        let Some(first) = u32::try_from(ends).ok() else {
            self.undo(start, ends, contours);
            return;
        };
        self.scene
            .contour_ends
            .extend(shape.ends.iter().map(|e| base.saturating_add(*e)));
        if !bounds.within(self.scene.bounds) {
            self.undo(start, ends, contours);
            return;
        }
        let range = first..first + shape.ends.len() as u32;
        self.push_fill(range, FillRule::NonZero, grey, masked);
    }

    /// An inline picture, as the reader of the file's images takes one: its
    /// dictionary with the keys and filter names spelled out, its data through
    /// this crate's bounded filters. What the page's pictures decode to is
    /// held within the buffer limit and charged to the file's total. The
    /// pixels are built by whoever reads the [`Picture`].
    pub(super) fn picture(&mut self, image: &Image<'_, '_>) {
        if self.done() {
            return;
        }
        let stream = match image {
            Image::Raster(r) => r.stream(),
            Image::Stencil(s) => s.stream(),
        };
        let pixels = u64::from(image.width()) * u64::from(image.height());
        let total = self.picture_pixels.saturating_add(pixels);
        if self
            .settings
            .max_picture_pixels
            .is_some_and(|max| total > max)
        {
            self.scene.gap(Gap::PicturePixels);
            return;
        }
        self.picture_pixels = total;
        let Some(info) = inline_dict(stream.dict(), MAX_DEPTH) else {
            self.scene.gap(Gap::PictureUndecoded);
            return;
        };
        let room = self.budget.reserve().unwrap_or(0).min(
            self.budget
                .limits()
                .max_buffer_bytes
                .saturating_sub(self.picture_bytes),
        );
        let named = match info.get("ColorSpace") {
            Some(Primitive::Name(n)) => Some(n.clone()),
            _ => None,
        };
        match inline_picture(&info, &stream.raw_data(), room) {
            Inlined::Picture(data, mut raster) => {
                // A name the picture reader does not know is a colour space of
                // the resources in force, taken as the page's when nothing
                // else the page reaches defines it differently.
                if let (Some(name), Some(r)) = (named, raster.as_mut())
                    && matches!(r.space, RasterSpace::Other(_))
                    && let Some(space) = self.page_space(&name, room)
                {
                    r.space = space;
                }
                let held = data.len() as u64;
                self.budget.commit(held);
                self.picture_bytes = self.picture_bytes.saturating_add(held);
                self.scene.pictures.push(Picture { data, raster });
            }
            Inlined::TooBig => {
                self.budget.commit(room);
                self.scene.gap(Gap::PictureBytes);
            }
            Inlined::Unread => self.scene.gap(Gap::PictureUndecoded),
        }
    }

    /// The colour space the page's resources call `name`, read as an image
    /// object's is, once for the page. A lookup string is taken up to `room`
    /// bytes. `None` when a form, pattern, Type 3 font or annotation appearance
    /// the page reaches gives the name another meaning in resources of its own,
    /// as the picture may be in one of them.
    fn page_space(&mut self, name: &str, room: u64) -> Option<RasterSpace> {
        if let Some(known) = self.spaces.get(name) {
            return known.clone();
        }
        let mut left = room;
        let defined = self
            .resources
            .as_ref()
            .and_then(|r| r.color_spaces.get::<Object<'_>>(name));
        let space = defined
            .filter(|_| self.shadowed_spaces().is_some_and(|s| !s.contains(name)))
            .and_then(|object| space_value(&object, &mut left, false))
            .and_then(|cs| colour_space(&cs));
        self.spaces.insert(name.to_string(), space.clone());
        space
    }

    /// The names of the page's colour spaces that the resources of a form,
    /// tiling pattern, Type 3 glyph or annotation appearance it reaches define
    /// differently: hayro takes a picture's colour space name from the resources
    /// in force where it is drawn, which these have of their own. `None` when a
    /// bound cut the walk. Walked once for a page, when a picture first needs
    /// it. Bounded as [`Self::hides_xobject`] is: every entry looked at counts
    /// as a shape, nesting stops at [`NESTED_FORMS`] and an object is walked
    /// once.
    fn shadowed_spaces(&mut self) -> Option<&HashSet<String>> {
        if self.shadowed.is_none() {
            let walked = self.resources.clone().and_then(|page| {
                let mut walk = Shadows {
                    page: page.color_spaces.clone(),
                    seen: HashSet::new(),
                    names: HashSet::new(),
                };
                (self.reach(&page, 0, &mut walk) && self.reach_annotations(&mut walk))
                    .then_some(walk.names)
            });
            self.shadowed = Some(walked);
        }
        self.shadowed.as_ref()?.as_ref()
    }

    /// Walks what `resources` reaches that has resources of its own. `false`: a
    /// bound cut the walk.
    fn reach(&mut self, resources: &Resources<'_>, nesting: u32, walk: &mut Shadows<'_>) -> bool {
        for name in resources.x_objects.keys() {
            if self.done() || !self.count(1) {
                return false;
            }
            let Some(form) = resources.x_objects.get::<Stream<'_>>(&*name) else {
                continue;
            };
            if !self.reach_form(&form, nesting, walk) {
                return false;
            }
        }
        for name in resources.patterns.keys() {
            if self.done() || !self.count(1) {
                return false;
            }
            // A tiling pattern is drawn with its own resources, none when it
            // has none.
            let Some(pattern) = resources.patterns.get::<Stream<'_>>(&*name) else {
                continue;
            };
            let dict = pattern.dict();
            let own = dict.get::<Dict<'_>>(b"Resources").unwrap_or_default();
            let shared = dict.get_ref(b"Resources");
            if !self.descend(own, Some(pattern.obj_id()), shared, nesting, walk) {
                return false;
            }
        }
        for name in resources.fonts.keys() {
            if self.done() || !self.count(1) {
                return false;
            }
            let Some(font) = resources.fonts.get::<Dict<'_>>(&*name) else {
                continue;
            };
            let shared = resources.fonts.get_ref(&*name);
            if !self.reach_type3(&font, shared, nesting, walk) {
                return false;
            }
        }
        true
    }

    /// A form is drawn with the resources it has, or else with those it is
    /// drawn from, which are walked already.
    fn reach_form(&mut self, form: &Stream<'_>, nesting: u32, walk: &mut Shadows<'_>) -> bool {
        let dict = form.dict();
        if !dict
            .get::<Name<'_>>(b"Subtype")
            .is_some_and(|s| &*s == b"Form")
        {
            return true;
        }
        match dict.get::<Dict<'_>>(b"Resources") {
            Some(own) => self.descend(
                own,
                Some(form.obj_id()),
                dict.get_ref(b"Resources"),
                nesting,
                walk,
            ),
            None => true,
        }
    }

    /// The glyphs of a Type 3 font are drawn with the resources of their
    /// procedure, else the font's, else those the text is drawn from. `shared`:
    /// the reference that names the font, when it is an indirect object.
    fn reach_type3(
        &mut self,
        font: &Dict<'_>,
        shared: Option<ObjRef>,
        nesting: u32,
        walk: &mut Shadows<'_>,
    ) -> bool {
        if !font
            .get::<Name<'_>>(b"Subtype")
            .is_some_and(|s| &*s == b"Type3")
            || nesting >= NESTED_FORMS
            || !walk.first(shared.map(ObjectIdentifier::from))
        {
            return true;
        }
        if let Some(own) = font.get::<Dict<'_>>(b"Resources")
            && !self.descend(own, None, font.get_ref(b"Resources"), nesting, walk)
        {
            return false;
        }
        let Some(procedures) = font.get::<Dict<'_>>(b"CharProcs") else {
            return true;
        };
        for name in procedures.keys() {
            if self.done() || !self.count(1) {
                return false;
            }
            let Some(procedure) = procedures.get::<Stream<'_>>(&*name) else {
                continue;
            };
            let dict = procedure.dict();
            if let Some(own) = dict.get::<Dict<'_>>(b"Resources")
                && !self.descend(
                    own,
                    Some(procedure.obj_id()),
                    dict.get_ref(b"Resources"),
                    nesting,
                    walk,
                )
            {
                return false;
            }
        }
        true
    }

    /// The appearances of the page's annotations, drawn as forms. Every state
    /// of one is walked, not only the one that is drawn.
    fn reach_annotations(&mut self, walk: &mut Shadows<'_>) -> bool {
        let Some(annots) = self.annots.clone() else {
            return true;
        };
        for annot in annots.iter::<Dict<'_>>() {
            if self.done() || !self.count(1) {
                return false;
            }
            let Some(normal) = annot
                .get::<Dict<'_>>(b"AP")
                .and_then(|ap| ap.get::<Object<'_>>(b"N"))
            else {
                continue;
            };
            match normal {
                Object::Stream(form) => {
                    if !self.reach_form(&form, 0, walk) {
                        return false;
                    }
                }
                Object::Dict(states) => {
                    for state in states.keys() {
                        if self.done() || !self.count(1) {
                            return false;
                        }
                        if let Some(form) = states.get::<Stream<'_>>(&*state)
                            && !self.reach_form(&form, 0, walk)
                        {
                            return false;
                        }
                    }
                }
                _ => {}
            }
        }
        true
    }

    /// The resources `own` of the stream `owner` (if it is one), drawn at
    /// `nesting`: the names they define differently from the page's are noted,
    /// and what they reach is walked. `shared`: the reference that names `own`,
    /// when it is an indirect object, which many objects may share.
    fn descend(
        &mut self,
        own: Dict<'_>,
        owner: Option<ObjectIdentifier>,
        shared: Option<ObjRef>,
        nesting: u32,
        walk: &mut Shadows<'_>,
    ) -> bool {
        if nesting >= NESTED_FORMS
            || !walk.first(owner)
            || !walk.first(shared.map(ObjectIdentifier::from))
        {
            return true;
        }
        let own = Resources::new(own);
        for name in own.color_spaces.keys() {
            if self.done() || !self.count(1) {
                return false;
            }
            if let Some(mine) = own.color_spaces.get::<Object<'_>>(&*name)
                && walk
                    .page
                    .get::<Object<'_>>(&*name)
                    .is_some_and(|page| page != mine)
            {
                walk.names.insert(name.as_str().to_string());
            }
        }
        self.reach(&own, nesting + 1, walk)
    }

    /// Counts `n` more shapes: `false` when the page may not have them.
    fn count(&mut self, n: u64) -> bool {
        self.shapes = self.shapes.saturating_add(n);
        if self
            .settings
            .max_shapes
            .is_some_and(|max| self.shapes > max)
        {
            self.stop(Gap::Shapes);
            return false;
        }
        true
    }

    fn undo(&mut self, points: usize, ends: usize, shapes: u64) {
        self.scene.points.truncate(points);
        self.scene.contour_ends.truncate(ends);
        self.shapes = self.shapes.saturating_sub(shapes);
    }

    /// The contours of `path` under `m`, flattened and added to the scene.
    /// `None` when none is kept: the page is full, the shape has no area, a
    /// coordinate is not finite, or it lies outside the page.
    fn add(&mut self, path: &BezPath, m: Affine, min_tolerance: f64) -> Option<Range<u32>> {
        let placed = m * path.clone();
        if !placed.is_finite() {
            return None;
        }
        let (start, ends) = (self.scene.points.len(), self.scene.contour_ends.len());
        flatten_into(
            &placed,
            min_tolerance,
            &mut self.scene.points,
            &mut self.scene.contour_ends,
        )?;
        let added = (self.scene.contour_ends.len() - ends) as u64;
        let mut bounds = Bounds::new();
        for p in &self.scene.points[start..] {
            bounds.add(Point::new(f64::from(p[0]), f64::from(p[1])));
        }
        if added == 0 || !bounds.within(self.scene.bounds) {
            self.undo(start, ends, 0);
            return None;
        }
        if !self.count(added) {
            self.undo(start, ends, 0);
            return None;
        }
        let first = u32::try_from(ends).ok()?;
        Some(first..first + added as u32)
    }

    /// The tiles of a pattern cell that a shape of bounds `area` needs, in
    /// the pattern's space. `None` when the pattern cannot be placed.
    pub(super) fn tiles(
        &self,
        matrix: Affine,
        cell: Rect,
        step: (f64, f64),
        area: Rect,
    ) -> Option<Tiles> {
        let (sx, sy) = (step.0.abs(), step.1.abs());
        if !(sx > 0.0 && sy > 0.0 && sx.is_finite() && sy.is_finite()) {
            return None;
        }
        let to_cell = matrix.inverse();
        if !to_cell.as_coeffs().iter().all(|c| c.is_finite()) {
            return None;
        }
        let a = to_cell.transform_rect_bbox(area.intersect(self.user));
        // The first and the last tile of a direction, and how many that is
        // (as a float: it may be more than any count holds).
        let range = |lo: f64, hi: f64, c0: f64, c1: f64, s: f64| {
            let first = ((lo - c1) / s).ceil();
            let last = ((hi - c0) / s).floor();
            (first.is_finite() && last.is_finite()).then(|| {
                let count = (last - first + 1.0).max(0.0);
                // Clamped, so that nothing overflows; the count says if it
                // is iterated.
                let (first, last) = (first.clamp(-1e12, 1e12), last.clamp(-1e12, 1e12));
                (count, first as i64..last as i64 + 1)
            })
        };
        let (nx, columns) = range(a.x0, a.x1, cell.x0, cell.x1, sx)?;
        let (ny, rows) = range(a.y0, a.y1, cell.y0, cell.y1, sy)?;
        Some(Tiles {
            cells: nx * ny,
            columns,
            rows,
        })
    }
}

/// The tiles of a pattern a shape needs.
pub(super) struct Tiles {
    /// How many.
    pub cells: f64,
    pub columns: Range<i64>,
    pub rows: Range<i64>,
}

/// A box that grows with the points added to it.
struct Bounds([f64; 4]);

impl Bounds {
    fn new() -> Self {
        Bounds([f64::MAX, f64::MAX, f64::MIN, f64::MIN])
    }

    fn add(&mut self, p: Point) {
        self.0 = [
            self.0[0].min(p.x),
            self.0[1].min(p.y),
            self.0[2].max(p.x),
            self.0[3].max(p.y),
        ];
    }

    /// Whether it meets `page`.
    fn within(&self, page: [f32; 4]) -> bool {
        self.0[2] >= f64::from(page[0])
            && self.0[0] <= f64::from(page[2])
            && self.0[3] >= f64::from(page[1])
            && self.0[1] <= f64::from(page[3])
    }
}

/// The dictionary of an inline image as an image object has it: the keys and
/// filter names the specification abbreviates spelled out, and the subtype.
/// `None` for one nested deeper than `depth` or holding a stream.
fn inline_dict(dict: &Dict<'_>, depth: usize) -> Option<HashMap<String, Primitive>> {
    let mut info = HashMap::new();
    for key in dict.keys() {
        let value = dict.get::<Object<'_>>(&*key)?;
        let key = key.as_str();
        let spelled = match key {
            "BPC" => "BitsPerComponent",
            "CS" => "ColorSpace",
            "D" => "Decode",
            "DP" => "DecodeParms",
            "F" => "Filter",
            "H" => "Height",
            "IM" => "ImageMask",
            "I" => "Interpolate",
            "W" => "Width",
            full => full,
        };
        let value = inline_value(&value, spelled == "Filter", depth)?;
        // The key as the specification spells it wins over its abbreviation.
        if spelled == key {
            info.insert(key.to_string(), value);
        } else {
            info.entry(spelled.to_string()).or_insert(value);
        }
    }
    info.insert("Subtype".to_string(), Primitive::Name("Image".to_string()));
    Some(info)
}

/// `value` as a [`Primitive`]; `filter`: its names are filters'.
fn inline_value(value: &Object<'_>, filter: bool, depth: usize) -> Option<Primitive> {
    let depth = depth.checked_sub(1)?;
    let name = |n: &str| {
        let spelled = if filter {
            match n {
                "AHx" => "ASCIIHexDecode",
                "A85" => "ASCII85Decode",
                "LZW" => "LZWDecode",
                "Fl" => "FlateDecode",
                "RL" => "RunLengthDecode",
                "CCF" => "CCITTFaxDecode",
                "DCT" => "DCTDecode",
                other => other,
            }
        } else {
            n
        };
        Primitive::Name(spelled.to_string())
    };
    Some(match value {
        Object::Null(_) => Primitive::Null,
        Object::Boolean(b) => Primitive::Boolean(*b),
        Object::Number(n) => {
            let real = n.as_f64();
            if real.fract() == 0.0 && real.abs() < 9e15 {
                Primitive::Integer(n.as_i64())
            } else {
                Primitive::Real(real)
            }
        }
        Object::String(s) => Primitive::String(s.as_bytes().to_vec()),
        Object::Name(n) => name(n.as_str()),
        Object::Array(a) => Primitive::Array(
            a.iter::<Object<'_>>()
                .map(|v| inline_value(&v, filter, depth))
                .collect::<Option<_>>()?,
        ),
        Object::Dict(d) => {
            let mut map = HashMap::new();
            for key in d.keys() {
                let v = d.get::<Object<'_>>(&*key)?;
                map.insert(key.as_str().to_string(), inline_value(&v, false, depth)?);
            }
            Primitive::Dictionary(map)
        }
        Object::Stream(_) => return None,
    })
}

/// A colour space of the page's resources as the picture reader takes one
/// ([`colour_space`]): a name, or an array of the name of its family and what
/// the reader uses of it: the `/N` and `/Alternate` of the profile of an
/// `ICCBased` one, the base, highest index and lookup string of an `Indexed`
/// one. A lookup that is a stream is not taken. The string takes `left` bytes;
/// `base`: this is the base of an `Indexed` space.
fn space_value(object: &Object<'_>, left: &mut u64, base: bool) -> Option<Primitive> {
    match object {
        Object::Name(n) => Some(Primitive::Name(n.as_str().to_string())),
        Object::Array(a) => {
            let mut parts = a.iter::<Object<'_>>();
            let Some(Object::Name(family)) = parts.next() else {
                return None;
            };
            let mut out = vec![Primitive::Name(family.as_str().to_string())];
            match family.as_str() {
                "ICCBased" => {
                    let Some(Object::Stream(profile)) = parts.next() else {
                        return None;
                    };
                    let mut info = HashMap::new();
                    if let Some(n) = profile.dict().get::<u32>(b"N") {
                        info.insert("N".to_string(), Primitive::Integer(i64::from(n)));
                    }
                    if let Some(n) = profile.dict().get::<Name<'_>>(b"Alternate") {
                        info.insert(
                            "Alternate".to_string(),
                            Primitive::Name(n.as_str().to_string()),
                        );
                    }
                    out.push(Primitive::Stream {
                        info,
                        data: Vec::new(),
                    });
                }
                "Indexed" | "I" if !base => {
                    out.push(space_value(&parts.next()?, left, true)?);
                    let Object::Number(hival) = parts.next()? else {
                        return None;
                    };
                    out.push(Primitive::Integer(hival.as_i64()));
                    let Object::String(lookup) = parts.next()? else {
                        return None;
                    };
                    *left = left.checked_sub(lookup.as_bytes().len() as u64)?;
                    out.push(Primitive::String(lookup.as_bytes().to_vec()));
                }
                _ => {}
            }
            Some(Primitive::Array(out))
        }
        _ => None,
    }
}

fn rule_of(rule: PdfRule) -> FillRule {
    match rule {
        PdfRule::NonZero => FillRule::NonZero,
        PdfRule::EvenOdd => FillRule::EvenOdd,
    }
}

/// The grey of an RGBA colour over white, `None` for a colour with no opacity.
pub(super) fn grey_of(rgba: [u8; 4]) -> Option<u8> {
    let [r, g, b, a] = rgba.map(u32::from);
    if a == 0 {
        return None;
    }
    let grey = (r * 299 + g * 587 + b * 114) / 1000;
    Some(((grey * a + 255 * (255 - a)) / 255) as u8)
}

/// The contours of `path` as polygons, each subpath closed, added after
/// `points` and `ends` (where each contour ends in `points`). A contour of
/// fewer than three vertices is left out. `None` when the vertices no longer
/// fit a `u32`.
fn flatten_into(
    path: &BezPath,
    min_tolerance: f64,
    points: &mut Vec<[f32; 2]>,
    ends: &mut Vec<u32>,
) -> Option<()> {
    let elements = path.elements();
    let mut from = 0;
    while from < elements.len() {
        // A subpath runs to the next `MoveTo`.
        let to = elements[from + 1..]
            .iter()
            .position(|e| matches!(e, PathEl::MoveTo(_)))
            .map_or(elements.len(), |n| from + 1 + n);
        let sub = &elements[from..to];
        from = to;
        let size = sub.iter().fold(Bounds::new(), |mut b, e| {
            for p in controls(e) {
                b.add(p);
            }
            b
        });
        let tolerance = ((size.0[2] - size.0[0]).hypot(size.0[3] - size.0[1]) / FLATTEN_PARTS)
            .max(min_tolerance)
            .max(1e-9);
        let start = points.len();
        kurbo::flatten(sub.iter().copied(), tolerance, |e| match e {
            PathEl::MoveTo(p) | PathEl::LineTo(p) => points.push([p.x as f32, p.y as f32]),
            _ => {}
        });
        // The last vertex repeating the first closes the contour already.
        if points.len() - start > 1 && points[start] == points[points.len() - 1] {
            points.pop();
        }
        if points.len() - start < 3 {
            points.truncate(start);
        } else {
            ends.push(u32::try_from(points.len()).ok()?);
        }
    }
    Some(())
}

/// The points an element is made from.
fn controls(e: &PathEl) -> impl Iterator<Item = Point> {
    let (a, b, c) = match *e {
        PathEl::MoveTo(p) | PathEl::LineTo(p) => (Some(p), None, None),
        PathEl::QuadTo(p, q) => (Some(p), Some(q), None),
        PathEl::CurveTo(p, q, r) => (Some(p), Some(q), Some(r)),
        PathEl::ClosePath => (None, None, None),
    };
    [a, b, c].into_iter().flatten()
}

/// Whether `p` is an optional content membership dictionary.
fn is_membership(p: &Dict<'_>) -> bool {
    p.get::<Name<'_>>(b"Type").is_some_and(|t| &*t == b"OCMD")
}

/// The optional content groups a document hides by default.
pub(super) struct Layers {
    hidden: HashSet<ObjectIdentifier>,
}

impl Layers {
    /// Read from the catalog as the interpreter does: the groups of
    /// `/OCProperties` listed `/OFF` in its default configuration, or all of
    /// them with `/BaseState /OFF` but those listed `/ON`.
    pub(super) fn of(xref: &XRef) -> Self {
        let mut hidden = HashSet::new();
        let catalog = xref.get::<Dict<'_>>(xref.root_id());
        let properties = catalog.and_then(|c| c.get::<Dict<'_>>(b"OCProperties"));
        let config = properties.as_ref().and_then(|p| p.get::<Dict<'_>>(b"D"));
        if let (Some(properties), Some(config)) = (&properties, &config) {
            let base_off = config
                .get::<hayro_syntax::object::Name<'_>>(b"BaseState")
                .is_some_and(|n| &*n == b"OFF");
            if base_off && let Some(all) = properties.get::<Array<'_>>(b"OCGs") {
                hidden.extend(
                    all.raw_iter()
                        .filter_map(|i| i.as_obj_ref())
                        .map(ObjectIdentifier::from),
                );
            }
            let mut list = |key: &[u8], on: bool| {
                if let Some(a) = config.get::<Array<'_>>(key) {
                    for id in a.raw_iter().filter_map(|i| i.as_obj_ref()) {
                        let id: ObjectIdentifier = id.into();
                        if on {
                            hidden.remove(&id);
                        } else {
                            hidden.insert(id);
                        }
                    }
                }
            };
            list(b"ON", true);
            list(b"OFF", false);
        }
        Layers { hidden }
    }

    /// Whether the catalog hides no group.
    fn is_empty(&self) -> bool {
        self.hidden.is_empty()
    }

    /// Whether the property list `p` of an `OC` marked content is a group
    /// hidden by default, or a membership of groups that, by its policy, is.
    fn hides(&self, p: &Dict<'_>) -> bool {
        if self.hidden.is_empty() {
            return false;
        }
        if !is_membership(p) {
            return p.obj_id().is_some_and(|id| self.hidden.contains(&id));
        }
        self.hides_membership(p)
    }

    /// Whether the `/OC` entry `oc` of an XObject hides it, read as the
    /// interpreter does: a reference to a group is that group, a reference to
    /// a membership dictionary or a dictionary written in place is a
    /// membership. `at` is where the entry points, when it is a reference.
    fn hides_xobject(&self, oc: &Dict<'_>, at: Option<ObjectIdentifier>) -> bool {
        match at {
            Some(id) if !is_membership(oc) => self.hidden.contains(&id),
            _ => self.hides_membership(oc),
        }
    }

    /// Whether the membership dictionary `p` hides what it governs, by its
    /// policy over its groups.
    fn hides_membership(&self, p: &Dict<'_>) -> bool {
        let mut groups: Vec<ObjectIdentifier> = Vec::new();
        if let Some(a) = p.get::<Array<'_>>(b"OCGs") {
            groups.extend(
                a.raw_iter()
                    .filter_map(|i| i.as_obj_ref())
                    .map(ObjectIdentifier::from),
            );
        } else if let Some(r) = p.get_ref(b"OCGs") {
            groups.push(r.into());
        }
        if groups.is_empty() {
            return false;
        }
        let off = |id: &ObjectIdentifier| self.hidden.contains(id);
        let policy = p.get::<hayro_syntax::object::Name<'_>>(b"P");
        // The policy says when the content is visible: it is hidden otherwise.
        let visible = match policy.as_deref() {
            Some(b"AllOn") => !groups.iter().any(off),
            Some(b"AnyOff") => groups.iter().any(off),
            Some(b"AllOff") => groups.iter().all(off),
            _ => !groups.iter().all(off),
        };
        !visible
    }
}

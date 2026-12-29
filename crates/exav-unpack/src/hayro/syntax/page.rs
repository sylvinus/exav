//! Reading the pages of a PDF document.

use crate::hayro::syntax::object::Array;
use crate::hayro::syntax::object::Dict;
use crate::hayro::syntax::object::Name;
use crate::hayro::syntax::object::ObjectIdentifier;
use crate::hayro::syntax::object::Rect;
use crate::hayro::syntax::object::Stream;
use crate::hayro::syntax::object::array::ArrayIter;
use crate::hayro::syntax::object::dict::keys::*;
use crate::hayro::syntax::object::stream::DecodeFailure;
use crate::hayro::syntax::object::{MaybeRef, Object};
use crate::hayro::syntax::reader::ReaderContext;
use crate::hayro::syntax::sync::{FxHashMap, FxHashSet};
use crate::hayro::syntax::transform::Transform;
use crate::hayro::syntax::util::FloatExt;
use crate::hayro::syntax::xref::XRef;
use alloc::borrow::Cow;
use alloc::vec;
use alloc::vec::Vec;
use core::ops::Deref;

#[derive(Debug, Clone)]
struct PagesContext<'a> {
    media_box: Option<Rect>,
    crop_box: Option<Rect>,
    rotate: Option<i32>,
    /// The nearest node above with `/Resources`. They are read when a page is
    /// drawn: every page of a file may have the same large dictionary.
    resources: Dict<'a>,
}

impl PagesContext<'_> {
    fn new() -> Self {
        Self {
            media_box: None,
            crop_box: None,
            rotate: None,
            resources: Dict::empty(),
        }
    }
}

/// The place in [`Pages`] of a page the tree lists and that cannot be read.
const LOST: u32 = u32::MAX;

/// The pages of a PDF document. As a slice they are its page objects, each
/// once. The page tree can list one several times: a reader shows it each time
/// ([`Pages::shown`]), and an index for each keeps a long list of one page
/// from taking more memory than its file. A page the tree lists and that
/// cannot be read keeps its place ([`Pages::is_lost`]).
pub struct Pages<'a> {
    pages: Vec<Page<'a>>,
    /// Which of `pages` each page shown is.
    order: Vec<u32>,
    xref: &'a XRef<'a>,
    /// The tree names a node or page that cannot be read.
    lacks_kids: bool,
}

impl<'a> Pages<'a> {
    pub(crate) fn new(
        pages_dict: &Dict<'a>,
        ctx: &ReaderContext<'a>,
        xref: &'a XRef<'a>,
    ) -> Option<Self> {
        let mut pages = vec![];
        let mut order = vec![];
        let pages_ctx = PagesContext::new();
        let mut lacks_kids = false;
        resolve_pages(
            pages_dict,
            &mut pages,
            &mut order,
            pages_ctx,
            ctx,
            &mut lacks_kids,
        )?;

        Some(Self {
            pages,
            order,
            xref,
            lacks_kids,
        })
    }

    /// How many pages the document shows.
    pub fn count(&self) -> usize {
        self.order.len()
    }

    /// The page shown as the `n`th, from 0. `None` past the end, and for a
    /// lost page.
    pub fn shown(&self, n: usize) -> Option<&Page<'a>> {
        self.pages.get(*self.order.get(n)? as usize)
    }

    /// Whether the `n`th page shown, from 0, is listed and cannot be read.
    pub fn is_lost(&self, n: usize) -> bool {
        self.order.get(n) == Some(&LOST)
    }

    /// Each page of the slice with the number, from 0, it is first shown at.
    pub fn numbered(&self) -> impl Iterator<Item = (usize, &Page<'a>)> {
        let mut next = 0;
        let order = self.order.iter().enumerate();
        order.filter_map(move |(n, &at)| {
            // The slice is in the order the pages are first listed.
            let page = self.pages.get(next).filter(|_| at as usize == next)?;
            next += 1;
            Some((n, page))
        })
    }

    pub(crate) fn new_brute_force(ctx: &ReaderContext<'a>, xref: &'a XRef<'a>) -> Option<Self> {
        let mut pages = vec![];

        for object in xref.objects() {
            if let Some(dict) = object.into_dict()
                && let Some(page) = Page::new(&dict, &PagesContext::new(), ctx, true)
            {
                pages.push(page);
            }
        }

        if pages.is_empty() {
            return None;
        }

        let order = (0..).take(pages.len()).collect();
        Some(Self {
            pages,
            order,
            xref,
            lacks_kids: false,
        })
    }

    /// Return the xref table (of the document the pages belong to).
    pub fn xref(&self) -> &'a XRef<'a> {
        self.xref
    }
}

impl<'a> Deref for Pages<'a> {
    type Target = [Page<'a>];

    fn deref(&self) -> &Self::Target {
        &self.pages
    }
}

struct PageTreeFrame<'a> {
    kids: ArrayIter<'a>,
    ctx: PagesContext<'a>,
}

impl<'a> PageTreeFrame<'a> {
    fn new(dict: &Dict<'a>, mut ctx: PagesContext<'a>) -> Option<Self> {
        ctx.media_box = dict.get::<Rect>(MEDIA_BOX).or(ctx.media_box);
        ctx.crop_box = dict.get::<Rect>(CROP_BOX).or(ctx.crop_box);
        ctx.rotate = dict.get::<i32>(ROTATE).or(ctx.rotate);
        if dict.contains_key(RESOURCES) {
            ctx.resources = dict.clone();
        }

        Some(Self {
            kids: dict.get::<Array<'a>>(KIDS)?.raw_iter(),
            ctx,
        })
    }
}

fn resolve_pages<'a>(
    pages_dict: &Dict<'a>,
    entries: &mut Vec<Page<'a>>,
    order: &mut Vec<u32>,
    ctx: PagesContext<'a>,
    reader_ctx: &ReaderContext<'a>,
    lacks_kids: &mut bool,
) -> Option<()> {
    let mut visited = FxHashSet::default();
    let mut page_at = FxHashMap::default();

    if let Some(id) = pages_dict.obj_id() {
        visited.insert(id);
    }

    let mut stack = vec![PageTreeFrame::new(pages_dict, ctx)?];

    while let Some(frame) = stack.last_mut() {
        let Some(kid) = frame.kids.next() else {
            stack.pop();

            continue;
        };

        let mut listed: Option<ObjectIdentifier> = None;
        let dict = match kid {
            MaybeRef::Ref(id) => {
                // A node of the tree is gone through once, so that a loop
                // ends; a page counts as often as it is listed.
                if !visited.insert(id.into()) {
                    order.extend(page_at.get(&id.into()));
                    continue;
                }
                listed = Some(id.into());

                reader_ctx
                    .xref()
                    .get_with::<Dict<'a>>(id.into(), reader_ctx)
            }
            MaybeRef::NotRef(object) => object.into_dict(),
        };

        // As pdf.js: the type may be missing or wrong (corpus 0083781).
        let is_node = dict.as_ref().is_some_and(|dict| {
            dict.contains_key(KIDS) && dict.get::<Name<'_>>(TYPE).as_deref() != Some(PAGE)
        });
        // A listed object that cannot be read, page or node of unknown length,
        // takes one place. A direct object that is no dictionary lists nothing.
        let lost = match &dict {
            None => listed.is_some(),
            Some(dict) if is_node => match PageTreeFrame::new(dict, frame.ctx.clone()) {
                Some(child) => {
                    stack.push(child);
                    continue;
                }
                None => true,
            },
            Some(_) => false,
        };
        if lost {
            *lacks_kids = true;
            if let Some(id) = listed {
                page_at.insert(id, LOST);
            }
            order.push(LOST);
            continue;
        }
        let Some(dict) = dict else {
            continue;
        };

        if let Some(page) = Page::new(&dict, &frame.ctx, reader_ctx, false) {
            let index = u32::try_from(entries.len()).ok()?;
            if let Some(id) = listed {
                page_at.insert(id, index);
            }
            order.push(index);
            entries.push(page);
        }
    }

    Some(())
}

/// The rotation of the page.
#[derive(Debug, Copy, Clone)]
pub enum Rotation {
    /// No rotation.
    None,
    /// A rotation of 90 degrees.
    Horizontal,
    /// A rotation of 180 degrees.
    Flipped,
    /// A rotation of 270 degrees.
    FlippedHorizontal,
}

/// A PDF page.
pub struct Page<'a> {
    inner: Dict<'a>,
    media_box: Rect,
    crop_box: Rect,
    rotation: Rotation,
    /// The node of the page tree whose `/Resources` the page has when it has
    /// none of its own.
    inherited: Dict<'a>,
    ctx: ReaderContext<'a>,
}

/// The content streams of a page, one after the other.
#[derive(Debug, Default)]
pub struct PageContent<'a> {
    /// The decoded content.
    pub data: Cow<'a, [u8]>,
    /// A content stream did not decode, and is not in `data`.
    pub is_cut: bool,
}

impl<'a> Page<'a> {
    fn new(
        dict: &Dict<'a>,
        ctx: &PagesContext<'a>,
        reader_ctx: &ReaderContext<'a>,
        brute_force: bool,
    ) -> Option<Self> {
        if brute_force && !dict.contains_key(CONTENTS) {
            return None;
        }

        // As pdf.js: a box with no area is as if absent, and a page with no
        // media box is US Letter.
        let has_area = |r: &Rect| r.width() > 0.0 && r.height() > 0.0;
        let media_box = dict
            .get::<Rect>(MEDIA_BOX)
            .or(ctx.media_box)
            .filter(has_area)
            .unwrap_or(US_LETTER);

        let crop_box = dict
            .get::<Rect>(CROP_BOX)
            .or(ctx.crop_box)
            .filter(has_area)
            .unwrap_or(media_box);

        let rotation = match dict
            .get::<i32>(ROTATE)
            .or(ctx.rotate)
            .unwrap_or(0)
            .rem_euclid(360)
        {
            0 => Rotation::None,
            90 => Rotation::Horizontal,
            180 => Rotation::Flipped,
            270 => Rotation::FlippedHorizontal,
            _ => Rotation::None,
        };

        Some(Self {
            inner: dict.clone(),
            media_box,
            crop_box,
            rotation,
            inherited: ctx.resources.clone(),
            ctx: reader_ctx.clone(),
        })
    }

    /// Decodes the content of the page, which is not kept: many pages may share
    /// one stream. In all it is held to what one stream may decode to.
    pub fn content(&self) -> PageContent<'a> {
        let mut content = PageContent::default();
        if let Some(stream) = self.inner.get::<Stream<'a>>(CONTENTS) {
            match stream.decoded_data() {
                Ok(data) => content.data = data,
                // Said by `Counters::take_cut`.
                Err(DecodeFailure::TooLarge) => {}
                Err(_) => content.is_cut = true,
            }
        } else if let Some(array) = self.inner.get::<Array<'a>>(CONTENTS) {
            let counters = self.xref().counters();
            let max = usize::try_from(counters.max_decoded()).unwrap_or(usize::MAX);
            let mut collected = vec![];
            for stream in array.filter_iter::<Stream<'a>>() {
                if counters.is_spent() {
                    content.is_cut = true;
                    break;
                }
                let data = match stream.decoded_data() {
                    Ok(data) => data,
                    Err(DecodeFailure::TooLarge) => continue,
                    Err(_) => {
                        content.is_cut = true;
                        continue;
                    }
                };
                let room = max.saturating_sub(collected.len());
                collected.extend_from_slice(&data[..data.len().min(room)]);
                if data.len() > room {
                    counters.set_cut();
                    break;
                }
                // Streams must have at least one whitespace in-between.
                collected.push(b' ');
            }
            content.data = Cow::Owned(collected);
        }
        content
    }

    /// Reads the resources of the page.
    pub fn resources(&self) -> Resources<'a> {
        Resources::new(
            self.inner
                .get::<Dict<'a>>(RESOURCES)
                .or_else(|| self.inherited.get(RESOURCES))
                .unwrap_or_default(),
        )
    }

    /// Get the media box of the page.
    pub fn media_box(&self) -> Rect {
        self.media_box
    }

    /// Get the rotation of the page.
    pub fn rotation(&self) -> Rotation {
        self.rotation
    }

    /// Get the crop box of the page.
    pub fn crop_box(&self) -> Rect {
        self.crop_box
    }

    /// The part of the crop box on the media, or the media box where the two do
    /// not overlap.
    pub fn intersected_crop_box(&self) -> Rect {
        let both = self.crop_box().intersect(self.media_box());
        if (both.width() as f32).is_nearly_zero() || (both.height() as f32).is_nearly_zero() {
            self.media_box()
        } else {
            both
        }
    }

    /// Return the dimensions of the intersected crop box.
    pub fn base_dimensions(&self) -> (f32, f32) {
        let crop_box = self.intersected_crop_box();

        (
            crop_box.width().max(1.0) as f32,
            crop_box.height().max(1.0) as f32,
        )
    }

    /// The size of one unit of the page's coordinates in units of 1/72 inch:
    /// `/UserUnit` when positive and finite, else 1. The other sizes of the
    /// page are in its own units.
    pub fn user_unit(&self) -> f32 {
        self.inner
            .get::<f32>(USER_UNIT)
            .filter(|unit| unit.is_finite() && *unit > 0.0)
            .unwrap_or(1.0)
    }

    /// Return the rotated width and height of the page.
    pub fn render_dimensions(&self) -> (f32, f32) {
        let (mut base_width, mut base_height) = self.base_dimensions();

        if matches!(
            self.rotation(),
            Rotation::Horizontal | Rotation::FlippedHorizontal
        ) {
            core::mem::swap(&mut base_width, &mut base_height);
        }

        (base_width, base_height)
    }

    /// Get the raw dictionary of the page.
    pub fn raw(&self) -> &Dict<'a> {
        &self.inner
    }

    /// Get the xref table (of the document the page belongs to).
    pub fn xref(&self) -> &'a XRef<'a> {
        self.ctx.xref()
    }

    /// Return the initial transform for rendering the page.
    pub fn initial_transform(&self, invert_y: bool) -> Transform {
        let crop_box = self.intersected_crop_box();
        let (_, base_height) = self.base_dimensions();
        let (width, height) = self.render_dimensions();

        let horizontal_t = Transform::ROTATE_CW_90 * Transform::translate((0.0, -width as f64));
        let flipped_horizontal_t =
            Transform::translate((0.0, height as f64)) * Transform::ROTATE_CCW_90;

        let rotation_transform = match self.rotation() {
            Rotation::None => Transform::IDENTITY,
            Rotation::Horizontal => {
                if invert_y {
                    horizontal_t
                } else {
                    flipped_horizontal_t
                }
            }
            Rotation::Flipped => {
                Transform::scale(-1.0) * Transform::translate((-width as f64, -height as f64))
            }
            Rotation::FlippedHorizontal => {
                if invert_y {
                    flipped_horizontal_t
                } else {
                    horizontal_t
                }
            }
        };

        let inversion_transform = if invert_y {
            Transform::new([1.0, 0.0, 0.0, -1.0, 0.0, base_height as f64])
        } else {
            Transform::IDENTITY
        };

        rotation_transform
            * inversion_transform
            * Transform::translate((-crop_box.x0, -crop_box.y0))
    }
}

/// A structure keeping track of the resources of a page.
#[derive(Clone, Debug)]
pub struct Resources<'a> {
    /// The raw dictionary of external graphics states.
    pub ext_g_states: Dict<'a>,
    /// The raw dictionary of fonts.
    pub fonts: Dict<'a>,
    /// The raw dictionary of properties.
    pub properties: Dict<'a>,
    /// The raw dictionary of color spaces.
    pub color_spaces: Dict<'a>,
    /// The raw dictionary of x objects.
    pub x_objects: Dict<'a>,
    /// The raw dictionary of patterns.
    pub patterns: Dict<'a>,
    /// The raw dictionary of shadings.
    pub shadings: Dict<'a>,
}

impl<'a> Resources<'a> {
    /// Create a new `Resources` object.
    pub fn new(resources: Dict<'a>) -> Self {
        let ext_g_states = resources.get::<Dict<'_>>(EXT_G_STATE).unwrap_or_default();
        let fonts = resources.get::<Dict<'_>>(FONT).unwrap_or_default();
        let color_spaces = resources.get::<Dict<'_>>(COLORSPACE).unwrap_or_default();
        let x_objects = resources.get::<Dict<'_>>(XOBJECT).unwrap_or_default();
        let patterns = resources.get::<Dict<'_>>(PATTERN).unwrap_or_default();
        let shadings = resources.get::<Dict<'_>>(SHADING).unwrap_or_default();
        let properties = resources.get::<Dict<'_>>(PROPERTIES).unwrap_or_default();

        Self {
            ext_g_states,
            fonts,
            color_spaces,
            properties,
            x_objects,
            patterns,
            shadings,
        }
    }

    /// Get an external graphics state by name.
    pub fn get_ext_g_state(&self, name: &Name<'_>) -> Option<Dict<'a>> {
        self.ext_g_states.get(name)
    }

    /// Get a color space by name.
    pub fn get_color_space(&self, name: &Name<'_>) -> Option<Object<'a>> {
        self.color_spaces.get(name)
    }

    /// Get a font by name.
    pub fn get_font(&self, name: &Name<'_>) -> Option<Dict<'a>> {
        // Read on its own, as a form is: a Type 3 font may name the resource
        // dictionary that led to it.
        match self.fonts.get_ref(name) {
            Some(id) => self.fonts.ctx().xref().get(id.into()),
            None => self.fonts.get(name),
        }
    }

    /// Get a pattern by name.
    pub fn get_pattern(&self, name: &Name<'_>) -> Option<Object<'a>> {
        self.patterns.get(name)
    }

    /// Get an x object by name.
    pub fn get_x_object(&self, name: &Name<'_>) -> Option<Stream<'a>> {
        // Read on its own, not under the objects that led here: a nested form
        // may name a resource dictionary one of them used. Forms that invoke
        // themselves are refused where they are drawn.
        match self.x_objects.get_ref(name) {
            Some(id) => self.x_objects.ctx().xref().get(id.into()),
            None => self.x_objects.get(name),
        }
    }

    /// Get a shading by name.
    pub fn get_shading(&self, name: &Name<'_>) -> Option<Object<'a>> {
        self.shadings.get(name)
    }
}

const POINTS_PER_INCH: f64 = 72.0;

/// The dimension of a US Letter page.
const US_LETTER: Rect = Rect {
    x0: 0.0,
    y0: 0.0,
    x1: 8.5 * POINTS_PER_INCH,
    y1: 11.0 * POINTS_PER_INCH,
};

impl<'a> Pages<'a> {
    /// An empty list of pages.
    pub(crate) fn empty(xref: &'a XRef<'a>) -> Self {
        Self {
            pages: Vec::new(),
            order: Vec::new(),
            xref,
            lacks_kids: false,
        }
    }

    /// The pages of the document `xref` reads: its page tree, or every object
    /// that is a page when the tree is damaged. `None` if there is none.
    pub(crate) fn of(xref: &'a XRef<'a>) -> Option<Self> {
        let ctx = ReaderContext::new(xref, false);
        let tree = || {
            xref.get_with(xref.trailer_data().pages_ref, &ctx)
                .and_then(|p| Self::new(&p, &ctx, xref))
        };
        let mut pages = tree();
        // A table that lacks what the tree names gets it from the objects.
        if pages.as_ref().is_none_or(|p| p.lacks_kids) && xref.complete() {
            pages = tree().or(pages);
        }
        pages
            // A tree whose every page is lost is no better than none.
            .filter(|p| !p.pages.is_empty() || !p.lacks_kids)
            // Looking at every object is reading all of a file in pieces.
            .or_else(|| match xref.sparse() {
                Some(_) => None,
                None => Self::new_brute_force(&ctx, xref),
            })
    }
}

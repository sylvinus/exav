// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Stateful display-list session handles: parse a [`DisplayList`] ONCE, then run
//! many hit-test / range-rect queries against it by handle with zero
//! re-serialization.
//!
//! Every interactive query (a click, a drag-mousemove) otherwise re-sends the
//! whole display-list JSON and Rust re-parses it. [`open_display_list`] parses
//! and stores the [`DisplayList`] behind a small monotonic handle; the by-handle
//! query entry points ([`hit_test_regions_by_handle`], [`range_rects_by_handle`])
//! source the parsed list from the handle map and reuse the exact hit/range
//! logic the JSON-arg exports call, so results are byte-identical — this is pure
//! perf. [`close_display_list`] drops a handle.
//!
//! Lifecycle / memory: the `createDisplayListQueries` facade
//! opens one handle per display-list build and closes it on dispose/replacement,
//! so at most one handle is live per editor at steady state. As a backstop
//! against a leaked handle (a facade that forgot to close, or a JS
//! FinalizationRegistry that has not run yet), the map is capped at
//! [`MAX_SESSIONS`]: opening past the cap evicts the oldest handle, so the store
//! can never grow unbounded. WASM is single-threaded, so a `thread_local`
//! doubles as the module-global store; native tests get an isolated store per
//! test thread.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::collections::{HashMap, HashSet};

use crate::docx_layout::display_list::{DisplayList, DisplayPage};
use crate::docx_layout::hit::{
    RegionScope, VerticalDirection, body_range_span, hit_test_regions, parse_region_scope,
    range_rects_in_region, range_rects_on_pages, vertical_move,
};

/// What the store knows of a page's [`body_range_span`].
#[derive(Clone, Copy)]
enum BodySpan {
    Unknown,
    Exact(Option<(i64, i64)>),
    /// Covers the span, which a position shift moved after it was read.
    Widened(i64, i64),
}

/// A stored display list and the body spans its range queries have read, one
/// per page.
struct Stored {
    list: DisplayList,
    spans: RefCell<Vec<BodySpan>>,
}

impl Stored {
}

/// The handle registry: parsed display lists keyed by handle id, plus the
/// insertion order used for oldest-first eviction.
struct Sessions {
    map: HashMap<u32, Stored>,
    /// handle ids in insertion order (front = oldest); the eviction queue
    order: VecDeque<u32>,
    /// monotonic id source; never hands out 0 (a reserved "no handle" sentinel)
    next_id: u32,
}

impl Sessions {
    fn new() -> Self {
        Sessions {
            map: HashMap::new(),
            order: VecDeque::new(),
            next_id: 1,
        }
    }

}

thread_local! {
    static SESSIONS: RefCell<Sessions> = RefCell::new(Sessions::new());
}

pub(crate) fn primitive_attrs_mut(
    primitive: &mut crate::docx_layout::display_list::Primitive,
) -> &mut crate::docx_layout::display_list::DocAttrs {
    use crate::docx_layout::display_list::Primitive;
    match primitive {
        Primitive::Text(value) => &mut value.attrs,
        Primitive::GlyphRun(value) => &mut value.attrs,
        Primitive::Rect(value) => &mut value.attrs,
        Primitive::Line(value) => &mut value.attrs,
        Primitive::Image(value) => &mut value.attrs,
        Primitive::Shape(value) => &mut value.attrs,
        Primitive::Decoration(value) => &mut value.attrs,
    }
}


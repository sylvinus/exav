// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Streaming typed-page serialization for the FrameDelta encoder.
//!
//! One `serde::Serializer` walks a typed [`DisplayPage`] directly, without
//! materializing an intermediate value tree, and in the same pass emits the
//! page's typed value stream, interning every string it references into the
//! frame's string table, and mixes the page's structural and visual
//! fingerprints from what it emits.
//!
//! The two fingerprints answer different questions, so each excludes what it
//! must not notice. The structural one ignores the root `pageIndex`, since a
//! page that only moved is still the same page. The visual one additionally
//! ignores `docStart`, `docEnd`, `fragmentDocStart`, `fragmentDocEnd`, a note
//! region note's `anchorDocStart` and `anchorDocEnd`, and an
//! `inlineSdtWidget`'s `pos`: those shift as text is edited elsewhere without
//! changing a pixel, and a page whose visual fingerprint holds can ship a
//! position patch rather than a full re-encode. Fingerprints are only ever
//! compared against others from the same session. They take a string's
//! content hash rather than its id, and a container's end rather than its
//! byte lengths, so a page fingerprints the same whichever frame emits it.
//!
//! Emission rules the browser decoder depends on:
//!
//! - object field order is declaration order — the decoder materializes
//!   fields one by one and does not care;
//! - a duplicate key, which a named field colliding with a `serde(flatten)`
//!   member produces, is compacted to its LAST write, because the decoder
//!   rejects duplicate object keys outright;
//! - an unsigned value that fits in `i64` emits `VALUE_I64`, so a number has
//!   one canonical encoding;
//! - a non-finite float emits `VALUE_NULL`, JSON having no spelling for it;
//! - an array under `"glyphs"` whose entries all carry the expected numeric
//!   fields emits the compact `VALUE_GLYPH_ARRAY` payload instead of a
//!   generic array.

use std::fmt;

use crate::docx_layout::display_list::DisplayPage;
use serde::Serialize;
use serde::ser::{self, Serializer};

// ---------------------------------------------------------------------------
// shared plumbing
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// wire emission and fingerprints
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// compact glyph probe
// ---------------------------------------------------------------------------


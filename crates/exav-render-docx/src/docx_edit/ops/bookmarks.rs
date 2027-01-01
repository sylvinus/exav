// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Bookmark offsets on paragraph marks, carried through the edits that move the text around
//! them.
//!
//! A mark's `bookmarks` entries hold offsets into its paragraph's inline content. An edit
//! captures the entries of the paragraphs it touches as story positions, maps them through the
//! units it inserted and removed, and writes each entry back to the paragraph that now holds it.
//! As in Word, text typed at a range's start or inside it extends it, text typed at its end
//! stays outside, a collapsed bookmark keeps the text after it, removed text collapses what it
//! covered, and a paragraph split at a range's start moves the start into the new paragraph.

use std::collections::HashMap;
use std::sync::Arc;

use exav_render_ooxml::shim::yrs::types::text::YChange;
use exav_render_ooxml::shim::yrs::{Any, Map, MapRef, Out, ReadTxn, Text, TextRef, TransactionMut};

use crate::docx_edit::{KIND_KEY, is_pilcrow, map_string, out_len};

pub(crate) const BOOKMARKS: &str = "bookmarks";

/// One unit-level change, in story positions at the time it applies.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Change {
    Insert {
        at: u32,
        len: u32,
    },
    /// A paragraph mark inserted at `at`.
    Split {
        at: u32,
    },
    Remove {
        from: u32,
        to: u32,
    },
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Start,
    End,
    /// An entry without a kind spans its whole paragraph and follows the mark.
    Paragraph,
}

struct Entry {
    at: u32,
    kind: Kind,
    id: Option<Any>,
    value: Arc<HashMap<String, Any>>,
}

struct Paragraph {
    pilcrow: Option<u32>,
    lead: u32,
    map: MapRef,
    added: bool,
}

fn entries<T: ReadTxn>(map: &MapRef, txn: &T) -> Option<Arc<[Any]>> {
    match map.get(txn, BOOKMARKS) {
        Some(Out::Any(Any::Array(entries))) if !entries.is_empty() => Some(entries),
        _ => None,
    }
}

fn paragraph_start(base: u32, paragraphs: &[Paragraph], index: usize) -> u32 {
    match index {
        0 => base,
        _ => paragraphs[index - 1]
            .pilcrow
            .map_or(base, |pilcrow| pilcrow + 1),
    }
}

fn content_start(base: u32, paragraphs: &[Paragraph], index: usize) -> u32 {
    paragraph_start(base, paragraphs, index) + paragraphs[index].lead
}

fn kind(value: &HashMap<String, Any>) -> Kind {
    match value.get("kind") {
        Some(Any::String(kind)) if kind.as_ref() == "start" => Kind::Start,
        Some(Any::String(kind)) if kind.as_ref() == "end" => Kind::End,
        _ => Kind::Paragraph,
    }
}


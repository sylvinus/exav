// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Paragraph structure and properties: split, merge, attribute deltas, tab
//! stops, indent steps, style application, and paraId maintenance.
//!
//! A paragraph is not a container here. Its text is a plain run of story
//! units, and its identity and properties live on the pilcrow embed that
//! TERMINATES it — so splitting a paragraph is inserting one pilcrow, merging
//! two is removing one, and every property op writes to a pilcrow's map.
//!
//! Two consequences follow. First, splitting has to decide which half keeps
//! the original paraId: the new pilcrow takes it and terminates the FIRST
//! half, while the original pilcrow — now ending the second half — is
//! re-minted. Second, merging has to decide whose properties survive; a plain
//! merge lets the deleted mark's properties and paraId win, so the earlier
//! paragraph's identity carries over. Tracked-change resolution uses the
//! opposite rule, for the reasons its own module docs give.
//!
//! Style resolution stays outside the CRDT. Ops that apply a style take a
//! host-supplied [`ResolvedStyleProjection`] rather than reading `styles.xml`,
//! and reject an unknown style before touching the document.
//!
//! Spacing, indent and tab values are authored OOXML units — twips and
//! line-spacing units — never pixels.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use exav_render_ooxml::shim::yrs::types::text::YChange;
use exav_render_ooxml::shim::yrs::types::{Attrs, Delta};
use exav_render_ooxml::shim::yrs::{Any, Assoc, ID, In, IndexedSequence, Map, MapPrelim, MapRef, Out, ReadTxn, StickyIndex, Text, TextRef, Transact, TransactionMut};

use crate::docx_edit::format::{PROTECTED_ATTRS};
use crate::docx_edit::identity::{self, OOXML_PARA_ID, PARA_ORIGIN, PARAGRAPH_IDS, SOURCE_PARA_ID};
use crate::docx_edit::op::{OpError, OpResult, ParaBounds, Receipt, para_bounds};
use crate::docx_edit::ops::bookmarks::{Change};
use crate::docx_edit::ops::{Chunk, ChunkKind};
use crate::docx_edit::{DEL, EditCtx, EditingDoc, KIND_KEY, PARA_ID, PPR_CHANGE, PPR_DEL, PPR_INS, ParagraphId, ParagraphIdOrigin, Position, StoryRange, insertion_attrs, story_ref};

impl EditingDoc {
}

impl EditingDoc {
}


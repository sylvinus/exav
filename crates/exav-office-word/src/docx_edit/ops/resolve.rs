// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! Tracked-change resolution: `accept_change` and `reject_change`.
//!
//! Each stamp class resolves two ways:
//!
//! | stamp    | accept                           | reject                           |
//! |----------|----------------------------------|----------------------------------|
//! | `ins`    | drop the stamp, text stays       | remove the text                  |
//! | `del`    | remove the text                  | drop the stamp, text stays       |
//! | `pPrIns` | clear the marker, split stays    | remove the pilcrow, paragraphs join |
//! | `pPrDel` | remove the pilcrow, paragraphs join | clear the marker, split stays |
//!
//! A unit carrying BOTH `ins` and `del` — one author suggesting over another's
//! suggestion — is removed either way: the remove class wins over the keep
//! class on the same content.
//!
//! Removing a boundary pilcrow joins two paragraphs, and it is the FOLLOWING
//! paragraph's mark that survives, so the merged paragraph keeps the SECOND
//! paragraph's properties and paraId. That is the OOXML rule — the surviving
//! `w:p` owns the properties — and it deliberately differs from a plain
//! delete, which models a user removing a paragraph mark rather than a
//! revision being applied. A story's FINAL pilcrow is never removed, because a
//! document always keeps its last paragraph mark; a join that would remove it
//! clears the markers instead. A mark before a surviving block embed stays when
//! paragraph content would otherwise interrupt the block, inheriting any pending
//! revision that could remove that block.
//!
//! Resolving authors no new revision id; the context's suggesting mode is ignored.
//!
//! Structural table-row revisions (`trIns`/`trDel`) live in each row's `trPr`
//! bag and resolve in the same transaction as story-unit revisions; removing a
//! row also removes the cell stories it made unreachable. Paragraph-property
//! revisions (`pPrChange`) resolve alongside them: accepting drops the record,
//! rejecting restores the properties it captured.

use std::collections::BTreeMap;
use std::sync::Arc;

use exav_office_base::shim::yrs::types::Attrs;
use exav_office_base::shim::yrs::updates::decoder::Decode;
use exav_office_base::shim::yrs::{Any, Map, MapRef, Out, ReadTxn, StickyIndex, Text, TextRef, TransactionMut};

use crate::docx_edit::op::{OpError, OpResult, Receipt, loc_range_in_txn};
use crate::docx_edit::ops::bookmarks::{Carry, Change};
use crate::docx_edit::ops::{After, Chunk, ChunkKind, is_move_pair, remove_units, snapshot};
use crate::docx_edit::queries::revision_parts;
use crate::docx_edit::{DEL, EditCtx, EditingDoc, INS, PPR_CHANGE, PPR_DEL, PPR_INS, RevisionId, StoryRange, check_range, story_ref};

impl EditingDoc {
}

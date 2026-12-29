// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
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

use exav_office_base::shim::yrs::types::text::YChange;
use exav_office_base::shim::yrs::types::{Attrs, Delta};
use exav_office_base::shim::yrs::{Any, Assoc, ID, In, IndexedSequence, Map, MapPrelim, MapRef, Out, ReadTxn, StickyIndex, Text, TextRef, Transact, TransactionMut};

use crate::docx_edit::format::{PROTECTED_ATTRS};
use crate::docx_edit::identity::{self, IdAllocator, OOXML_PARA_ID, PARA_ORIGIN, PARAGRAPH_IDS, SOURCE_PARA_ID};
use crate::docx_edit::op::{OpError, OpResult, ParaBounds, Receipt, SplitReceipt, para_bounds};
use crate::docx_edit::ops::bookmarks::{Carry, Change};
use crate::docx_edit::ops::{Chunk, ChunkKind, adjacent_paragraph_change_revision_id, adjacent_revision_id, adopt_pilcrow, block_embed_at, capture_pilcrow, paragraph_content_before, position_chunks, snapshot_range};
use crate::docx_edit::{DEL, EditCtx, EditingDoc, KIND_KEY, PARA_ID, PPR_CHANGE, PPR_DEL, PPR_INS, ParagraphId, ParagraphIdOrigin, Position, StoryRange, check_position, insertion_attrs, next_pilcrow, revision_value, story_ref};

/// The paragraph attributes a style definition owns. Applying a style resets
/// every one of them to the style's value, or clears it when the style has
/// none — an attribute here is never left over from the previous style.
pub const STYLE_CONTROLLED_PARA_ATTRS: [&str; 20] = [
    "alignment",
    "spaceBefore",
    "spaceBeforeLines",
    "spaceAfterLines",
    "beforeAutospacing",
    "afterAutospacing",
    "spaceAfter",
    "lineSpacing",
    "lineSpacingRule",
    "indentLeft",
    "indentRight",
    "indentFirstLine",
    "hangingIndent",
    "contextualSpacing",
    "keepNext",
    "keepLines",
    "widowControl",
    "pageBreakBefore",
    "outlineLevel",
    "defaultTextFormatting",
];

/// The only paragraph properties an EMPTY second half inherits on split —
/// pressing Enter at the end of a paragraph starts a clean one that keeps the
/// style and vertical rhythm but nothing else, with run defaults rebuilt from
/// the formatting at the caret.
const INHERITED_PARA_ATTRS: [&str; 11] = [
    "defaultTextFormatting",
    "pStyle",
    "lineSpacing",
    "lineSpacingRule",
    "spaceAfter",
    "spaceBefore",
    "spaceBeforeLines",
    "spaceAfterLines",
    "beforeAutospacing",
    "afterAutospacing",
    "contextualSpacing",
];

const BORDERS: &str = "borders";
const DEFAULT_TEXT_FORMATTING: &str = "defaultTextFormatting";

/// A style definition already resolved by the host, injected because the
/// `styles.xml` cascade lives outside the CRDT.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ResolvedStyleProjection {
    pub style_id: String,
    /// Host-verified existence. `false` yields [`OpError::UnknownStyle`]
    /// before any mutation.
    pub known: bool,
    /// Values for the [`STYLE_CONTROLLED_PARA_ATTRS`] keys — a missing or null
    /// entry clears that attribute — plus any list attributes when the style
    /// defines numbering.
    pub paragraph_attrs: BTreeMap<String, Any>,
    /// The style's run formatting as story attribute values (`bold`,
    /// `fontSize`, …), applied after the [`STYLE_CONTROLLED_MARKS`] sweep.
    pub run_marks: BTreeMap<String, Any>,
}

fn set_or_remove(txn: &mut TransactionMut<'_>, map: &MapRef, key: &str, value: Option<Any>) {
    match value {
        Some(value) if value != Any::Null => {
            map.insert(txn, key.to_owned(), value);
        }
        _ => {
            map.remove(txn, key);
        }
    }
}

/// Writes a style's paragraph-attribute projection: each
/// [`STYLE_CONTROLLED_PARA_ATTRS`] key is reset to the projection's value or
/// cleared when it has none, and any extra key (list attributes) is applied as
/// given. Errors on a schema-managed identity key.
fn apply_paragraph_attr_projection(
    txn: &mut TransactionMut<'_>,
    map: &MapRef,
    attrs: &BTreeMap<String, Any>,
) -> OpResult<()> {
    for key in STYLE_CONTROLLED_PARA_ATTRS {
        set_or_remove(txn, map, key, attrs.get(key).cloned());
    }
    for (key, value) in attrs {
        if STYLE_CONTROLLED_PARA_ATTRS.contains(&key.as_str()) {
            continue;
        }
        if crate::docx_edit::is_identity_key(key) {
            return Err(OpError::ReservedKey(key.clone()));
        }
        set_or_remove(txn, map, key, Some(value.clone()));
    }
    if let Some(Out::Any(Any::Map(original))) = map.get(txn, "_originalFormatting") {
        let mut original = (*original).clone();
        for key in [
            "spaceBefore",
            "spaceAfter",
            "spaceBeforeLines",
            "spaceAfterLines",
            "beforeAutospacing",
            "afterAutospacing",
        ] {
            match attrs.get(key) {
                Some(value) if *value != Any::Null => {
                    original.insert(key.to_owned(), value.clone());
                }
                _ => {
                    original.remove(key);
                }
            }
        }
        map.insert(txn, "_originalFormatting", Any::Map(Arc::new(original)));
    }
    sync_original_formatting(
        txn,
        map,
        &[],
        &[
            "lineSpacing",
            "lineSpacingRule",
            "indentLeft",
            "indentLeftChars",
            "indentRight",
            "indentRightChars",
            "indentFirstLine",
            "indentFirstLineChars",
            "hangingIndent",
            "hangingIndentChars",
        ],
    );
    Ok(())
}

/// The run defaults a paragraph started at `at` carries, as Word carries the insertion point's
/// formatting: the unit before the caret's, or the mark's own when the paragraph is empty.
fn caret_run_formatting<T: ReadTxn>(
    chunks: &[Chunk],
    at: u32,
    txn: &T,
    props: &[(String, Any)],
) -> Option<Any> {
    let before = chunks
        .iter()
        .find(|chunk| chunk.start < at && at <= chunk.end())
        .filter(|chunk| match &chunk.kind {
            ChunkKind::Pilcrow(_) => false,
            ChunkKind::Embed(Some(map)) => !crate::docx_edit::map_string(map, txn, KIND_KEY)
                .is_some_and(|kind| crate::docx_edit::segments::is_block_embed(&kind)),
            _ => true,
        });
    match before {
        Some(chunk) => crate::docx_edit::seed::mark_run_formatting(&chunk.attrs),
        None => {
            let defaults = props
                .iter()
                .find(|(key, _)| key == DEFAULT_TEXT_FORMATTING)
                .map(|(_, defaults)| crate::docx_edit::seed::mark_run_attrs(defaults))?;
            crate::docx_edit::seed::mark_run_formatting(defaults.iter().map(|(key, value)| (key, value)))
        }
    }
}

impl EditingDoc {
    /// Splits a paragraph by inserting exactly ONE pilcrow at `at`.
    ///
    /// The new pilcrow terminates the FIRST half, carrying the source
    /// paragraph's full properties, its ORIGINAL paraId and its Word
    /// paragraph ID; the original pilcrow is re-minted with a fresh paraId and
    /// a freshly allocated Word paragraph ID and becomes the second half's
    /// mark. What the second half then keeps depends on where the split fell:
    ///
    /// - mid-paragraph: it keeps its own properties;
    /// - at the paragraph end, so the second half is empty: only
    ///   the `INHERITED_PARA_ATTRS` subset survives, with `defaultTextFormatting`
    ///   rebuilt from the run formatting at the caret, so typing continues in it;
    /// - at the end WITH a `next_style`: it switches to that style's
    ///   projection outright instead.
    ///
    /// Paragraph borders are cleared in every case, because Word never
    /// propagates `w:pBdr` across a split. Suggesting mode stamps the inserted
    /// pilcrow `ins` and `pPrIns`, reusing an adjacent revision by the same
    /// author when there is one.
    ///
    /// Errors when `next_style` is not known, before any mutation, and when
    /// `at` does not address a position inside a story.
    pub fn split_paragraph(
        &self,
        ctx: &EditCtx,
        at: Position,
        next_style: Option<&ResolvedStyleProjection>,
    ) -> OpResult<SplitReceipt> {
        let mut txn = self.transact_for(ctx);
        self.split_paragraph_in_transaction(ctx, &mut txn, at, next_style, None)
    }

    pub(crate) fn split_paragraph_in_transaction(
        &self,
        ctx: &EditCtx,
        txn: &mut TransactionMut<'_>,
        mut at: Position,
        next_style: Option<&ResolvedStyleProjection>,
        revision_id: Option<String>,
    ) -> OpResult<SplitReceipt> {
        if let Some(projection) = next_style
            && !projection.known
        {
            return Err(OpError::UnknownStyle(projection.style_id.clone()));
        }
        let story = story_ref(txn, &at.story)?;
        check_position(&story, txn, at.index)?;
        identity::promote_at(self, txn, &at.story, &story, at.index);
        let mut ids = IdAllocator::new(self, txn);
        let second_para_id = ids.session_key(self, txn);
        let chunks = position_chunks(&story, txn, &mut at.index);
        let revision_id = ctx.is_suggesting().then(|| {
            revision_id.unwrap_or_else(|| {
                adjacent_revision_id(&chunks, at.index, crate::docx_edit::INS, &ctx.author)
                    .or_else(|| {
                        adjacent_paragraph_change_revision_id(&chunks, at.index, txn, &ctx.author)
                    })
                    .unwrap_or_else(|| self.next_id(txn))
            })
        });
        let (orig_index, orig_map) =
            next_pilcrow(&story, txn, at.index).ok_or(OpError::ExpectedPilcrow {
                story: at.story.clone(),
                index: at.index,
            })?;
        let (first_para_id, mut props) = capture_pilcrow(&orig_map, txn);
        self.mark_provenance_key(txn, &first_para_id);
        self.mark_provenance_key(txn, &second_para_id);
        // A mark kept before a pending block carries that block's revision; the new mark does not.
        let block_revisions = snapshot_range(&story, txn, orig_index + 1, orig_index + 2)
            .first()
            .and_then(|chunk| chunk.block_revisions(txn))
            .unwrap_or_default();
        props.retain(|(key, value)| match key.as_str() {
            PPR_INS => block_revisions[0].as_ref() != Some(value),
            PPR_DEL => block_revisions[1].as_ref() != Some(value),
            _ => true,
        });
        let second_half_empty = orig_index == at.index;

        let ins = revision_id
            .as_ref()
            .map(|id| revision_value(id, &ctx.revision_author()));
        let carry = Carry::capture(&story, txn, at.index, at.index, None);
        let new_pilcrow = story.insert_embed_with_attributes(
            txn,
            at.index,
            MapPrelim::default(),
            insertion_attrs(ins, None),
        );
        new_pilcrow.insert(txn, KIND_KEY, crate::docx_edit::PILCROW_KIND);
        new_pilcrow.insert(txn, PARA_ID, first_para_id.as_str());
        for (key, value) in &props {
            new_pilcrow.insert(txn, key.clone(), value.clone());
        }
        if let Some(id) = revision_id.as_ref() {
            new_pilcrow.insert(txn, PPR_INS, revision_value(id, &ctx.revision_author()));
        }

        // The original pilcrow now terminates the second half: re-mint its identity, then apply
        // post-split inheritance.
        orig_map.insert(txn, PARA_ID, second_para_id.as_str());
        if second_half_empty {
            if let Some(next) = next_style {
                // A `w:next` switch starts from nothing: drop the source
                // properties before writing the projection.
                for (key, _) in &props {
                    orig_map.remove(txn, key);
                }
                orig_map.insert(txn, "pStyle", next.style_id.as_str());
                apply_paragraph_attr_projection(txn, &orig_map, &next.paragraph_attrs)?;
                orig_map.remove(txn, BORDERS);
            } else {
                // Blank-attr inheritance: keep only the inherited subset; borders fall out of it.
                for (key, _) in &props {
                    if !INHERITED_PARA_ATTRS.contains(&key.as_str()) {
                        orig_map.remove(txn, key);
                    }
                }
                let carried = caret_run_formatting(&chunks, at.index, &*txn, &props);
                set_or_remove(txn, &orig_map, DEFAULT_TEXT_FORMATTING, carried);
            }
        } else {
            // Mid-paragraph split keeps the second half's pPr; Word never propagates w:pBdr.
            orig_map.remove(txn, BORDERS);
        }
        orig_map.remove(txn, SOURCE_PARA_ID);
        orig_map.remove(txn, PARA_ORIGIN);
        ids.bind(txn, &orig_map, &second_para_id, ParagraphIdOrigin::Authored);
        if let Some(carry) = carry {
            carry.apply(
                txn,
                &[Change::Split { at: at.index }],
                &[(at.index, new_pilcrow)],
            );
        }
        Ok(SplitReceipt {
            first_para_id,
            second_para_id,
            revision_ids: revision_id.into_iter().collect(),
        })
    }

}

impl EditingDoc {
}

/// Mirrors the current values of `keys` into the pilcrow's `_originalFormatting`, the direct
/// formatting a save writes, and drops `dropped` from it.
fn sync_original_formatting(
    txn: &mut TransactionMut<'_>,
    map: &MapRef,
    keys: &[&str],
    dropped: &[&str],
) {
    let Some(Out::Any(Any::Map(original))) = map.get(txn, "_originalFormatting") else {
        return;
    };
    let mut original = (*original).clone();
    for key in keys {
        match map.get(txn, key) {
            Some(Out::Any(value)) if value != Any::Null => {
                original.insert((*key).to_owned(), value);
            }
            _ => {
                original.remove(*key);
            }
        }
    }
    for key in dropped {
        original.remove(*key);
    }
    map.insert(txn, "_originalFormatting", Any::Map(Arc::new(original)));
}


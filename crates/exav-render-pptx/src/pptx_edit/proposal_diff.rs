// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::{BTreeSet, HashSet};

use exav_render_ooxml::ooxml_diff::{DiffKind, DiffLimits, LimitFallback};
use crate::pptx_parse::PptxPackage;
use serde::{Deserialize, Serialize};
use exav_render_ooxml::shim::yrs::{ArrayRef, Map, MapRef, ReadTxn, Transact};

use crate::pptx_edit::comments::{snapshot_comments, snapshot_flavor};
use crate::pptx_edit::deck::{
    live_shape_order, live_slide_ids, map_string, map_string_array, required_map, slide_notes,
    slide_ref, slide_shape_order, snapshot_shape,
};
use crate::pptx_edit::inherit::{SlideContext, record_inherited};
use crate::pptx_edit::proposals::shape_text;
use crate::pptx_edit::{
    DeckSession, DeckSnapshot, EditError, EditResult, ParagraphSnapshot, Proposal, ProposalChange,
    ProposalChangeKind, ProposalEdit, ProposalResult, SHAPES, SLIDES, ShapeSnapshot, SlideScope,
    StorySnapshot, TextRunSnapshot, TextStyle,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ProposalTextChangeKind {
    Insertion,
    Deletion,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ProposalShapeChangeKind {
    Inserted,
    Deleted,
    Moved,
    Resized,
    Changed,
    Reordered,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProposalShapeChange {
    pub shape_id: String,
    pub kind: ProposalShapeChangeKind,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProposalTextChange {
    pub story_id: String,
    pub start: u32,
    pub end: u32,
    pub kind: ProposalTextChangeKind,
}

impl DeckSession {
}

#[derive(Clone, Debug, PartialEq)]
struct Token {
    text: String,
    style: TextStyle,
}

fn tokens(runs: &[TextRunSnapshot]) -> Vec<Token> {
    let mut result: Vec<Token> = Vec::new();
    for run in runs {
        for ch in run.text.chars() {
            if let Some(last) = result.last_mut()
                && last.style == run.style
                && last.text.ends_with(char::is_whitespace) == ch.is_whitespace()
            {
                last.text.push(ch);
            } else {
                result.push(Token {
                    text: ch.to_string(),
                    style: run.style.clone(),
                });
            }
        }
    }
    result
}

#[derive(PartialEq)]
struct ParagraphKey {
    text: String,
    alignment: Option<String>,
    level: u32,
    bullet_json: Option<String>,
    bigrams: BTreeSet<(char, char)>,
}

impl ParagraphKey {
    fn new(paragraph: &ParagraphSnapshot) -> Self {
        let text: String = paragraph.runs.iter().map(|run| run.text.as_str()).collect();
        let bigrams = text
            .chars()
            .zip(text.chars().skip(1))
            .filter(|(a, b)| !a.is_whitespace() || !b.is_whitespace())
            .collect();
        Self {
            text,
            alignment: paragraph.alignment.clone(),
            level: paragraph.level,
            bullet_json: paragraph.bullet_json.clone(),
            bigrams,
        }
    }

}

/// Proposal previews coarsen a middle whose LCS table would exceed this many cells.
const PREVIEW_LCS_CELLS: usize = 250_000;

fn bounded_diff<T: PartialEq>(old: &[T], new: &[T]) -> exav_render_ooxml::ooxml_diff::TokenDiff {
    let limits = DiffLimits::new(usize::MAX, PREVIEW_LCS_CELLS, LimitFallback::ReplaceMiddle);
    exav_render_ooxml::ooxml_diff::diff_tokens(old, new, limits).expect("the replace-middle fallback never refuses")
}

fn diff_tokens<'a, T: PartialEq>(
    old: &'a [T],
    new: &'a [T],
) -> Vec<(&'a T, Option<ProposalTextChangeKind>)> {
    use ProposalTextChangeKind::{Deletion, Insertion};
    let diff = bounded_diff(old, new);
    let mut result = Vec::with_capacity(old.len().max(new.len()));
    for hunk in diff.hunks {
        match hunk.kind {
            DiffKind::Equal => result.extend(new[hunk.new].iter().map(|token| (token, None))),
            DiffKind::Delete => {
                result.extend(old[hunk.old].iter().map(|token| (token, Some(Deletion))))
            }
            DiffKind::Insert => {
                result.extend(new[hunk.new].iter().map(|token| (token, Some(Insertion))))
            }
        }
    }
    result
}


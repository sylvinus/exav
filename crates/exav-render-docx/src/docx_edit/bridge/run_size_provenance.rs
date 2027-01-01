// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::HashMap;
use std::sync::{Arc, OnceLock, Weak};

use crate::docx_parse::xml::XmlElement;
use exav_render_ooxml::shim::yrs::ReadTxn;
use exav_render_ooxml::shim::yrs::types::text::{Diff, YChange};

use crate::docx_edit::{EditingDoc, StorySegment};

#[derive(Clone, Debug)]
pub(crate) struct ParagraphSizes {
    fingerprint: [u8; 32],
    direct_cs: bool,
}

#[derive(Clone, Default)]
pub(super) struct Sources {
    index: Weak<crate::docx_edit::identity::SourceIndex>,
    seeded: bool,
    keys: Arc<OnceLock<HashMap<String, usize>>>,
}

impl std::fmt::Debug for Sources {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Sources").finish_non_exhaustive()
    }
}

impl Sources {
    pub(super) fn new(doc: &EditingDoc) -> Self {
        let index = doc.source_index();
        Self {
            seeded: index
                .as_ref()
                .is_some_and(|index| index.reads_as_seeded(doc)),
            index: index.as_ref().map(Arc::downgrade).unwrap_or_default(),
            keys: Arc::default(),
        }
    }

    pub(super) fn unchanged<'a, T: ReadTxn>(
        &self,
        key: &str,
        story: &str,
        unit_start: bool,
        txn: &T,
        chunks: &[Diff<YChange>],
        markers: impl Iterator<Item = (u32, &'a str, bool)>,
    ) -> Option<Arc<ParagraphSizes>> {
        let index = self.index.upgrade()?;
        let fingerprint = |markers| {
            crate::docx_edit::identity::run_size_fingerprint(
                chunks.iter().map(|diff| StorySegment {
                    content: crate::docx_edit::segment_content(diff.insert.clone(), txn),
                    attributes: crate::docx_edit::ordered_attrs(diff.attributes.as_deref()),
                }),
                markers,
            )
        };
        if self.seeded && unit_start {
            let fingerprint = fingerprint(markers)?;
            let keys = self
                .keys
                .get_or_init(|| crate::docx_edit::identity::paragraph_key_counts(txn));
            if keys.get(key) == Some(&1) {
                index.note_seeded_run_size(key, story, fingerprint);
            }
            let proof = index.run_size_source(key, story)?;
            return (fingerprint == proof.fingerprint).then_some(proof);
        }
        let proof = index.run_size_source(key, story)?;
        let fingerprint = fingerprint(markers)?;
        (fingerprint == proof.fingerprint).then_some(proof)
    }
}

impl ParagraphSizes {
    pub(super) fn inherited(&self, rtl: bool) -> bool {
        !(rtl && self.direct_cs)
    }
}

pub(crate) fn paragraph_sizes(
    paragraph: &XmlElement,
    fingerprint: [u8; 32],
) -> Option<ParagraphSizes> {
    use crate::docx_parse::xml::XmlNode;

    enum Run {
        Entry { direct: bool, direct_cs: bool },
        Tab,
        Empty,
        Begin,
        Separate,
        End,
        Instruction(String),
    }

    #[derive(Default)]
    struct Entries {
        found: bool,
        direct_cs: bool,
    }

    fn elements(node: &XmlElement) -> Option<Vec<&XmlElement>> {
        let mut elements = Vec::new();
        for child in &node.children {
            match child {
                XmlNode::Element(element) => elements.push(element),
                XmlNode::Text(text) | XmlNode::CData(text) if text.trim().is_empty() => {}
                _ => return None,
            }
        }
        Some(elements)
    }

    fn properties(node: &XmlElement) -> bool {
        node.namespace_prefix() == Some("w")
            && node.children.iter().all(|child| match child {
                XmlNode::Element(element) => properties(element),
                XmlNode::Text(text) | XmlNode::CData(text) => text.trim().is_empty(),
            })
    }

    fn text(node: &XmlElement) -> Option<String> {
        let mut text = String::new();
        for child in &node.children {
            match child {
                XmlNode::Text(part) | XmlNode::CData(part) => text.push_str(part),
                XmlNode::Element(_) => return None,
            }
        }
        Some(text)
    }

    fn run(node: &XmlElement) -> Option<Run> {
        if node.name != "w:r" {
            return None;
        }
        let children = elements(node)?;
        let (formatting, content) = match children.split_first() {
            Some((first, rest)) if first.name == "w:rPr" && properties(first) => {
                (Some(*first), rest)
            }
            _ => (None, children.as_slice()),
        };
        if content.is_empty() {
            return Some(Run::Empty);
        }
        if content.len() == 1 && content[0].name == "w:fldChar" {
            if !content[0].children.is_empty() {
                return None;
            }
            return match content[0].attributes.get("w:fldCharType")?.as_str() {
                "begin" => Some(Run::Begin),
                "separate" => Some(Run::Separate),
                "end" => Some(Run::End),
                _ => None,
            };
        }
        if content.iter().all(|child| child.name == "w:instrText") {
            let mut instruction = String::new();
            for child in content {
                instruction.push_str(&text(child)?);
            }
            return Some(Run::Instruction(instruction));
        }
        let mut entry = false;
        let mut tab = false;
        let mut positioned_tab = false;
        for child in content {
            match child.name.as_str() {
                "w:t" => entry |= !text(child)?.is_empty(),
                "w:sym" | "w:softHyphen" | "w:noBreakHyphen" if child.children.is_empty() => {
                    entry = true;
                }
                "w:tab" if child.children.is_empty() => tab = true,
                "w:ptab" if child.children.is_empty() => positioned_tab = true,
                "w:lastRenderedPageBreak" if child.children.is_empty() => {}
                _ => return None,
            }
        }
        if entry && !positioned_tab {
            Some(Run::Entry {
                direct: formatting.is_some_and(|formatting| {
                    formatting
                        .child_elements()
                        .any(|child| child.name == "w:sz")
                }),
                direct_cs: formatting.is_some_and(|formatting| {
                    formatting
                        .child_elements()
                        .any(|child| child.name == "w:szCs")
                }),
            })
        } else if !entry
            && (tab || positioned_tab)
            && !content.iter().any(|child| child.name == "w:t")
        {
            Some(Run::Tab)
        } else {
            None
        }
    }

    fn marker(node: &XmlElement) -> bool {
        matches!(
            node.name.as_str(),
            "w:bookmarkStart"
                | "w:bookmarkEnd"
                | "w:proofErr"
                | "w:permStart"
                | "w:permEnd"
                | "w:commentRangeStart"
                | "w:commentRangeEnd"
        ) && node.children.is_empty()
    }

    fn kind(instruction: &str, expected: &str) -> bool {
        instruction
            .split_whitespace()
            .next()
            .is_some_and(|kind| kind.eq_ignore_ascii_case(expected))
    }

    fn opening(nodes: &[&XmlElement], start: usize) -> Option<(String, usize)> {
        if !matches!(run(nodes.get(start)?), Some(Run::Begin)) {
            return None;
        }
        let mut cursor = start + 1;
        let mut instruction = String::new();
        let mut instructed = false;
        loop {
            match nodes.get(cursor).and_then(|node| run(node)) {
                Some(Run::Instruction(part)) => {
                    instruction.push_str(&part);
                    instructed = true;
                }
                Some(Run::Empty) => {}
                _ => break,
            }
            cursor += 1;
        }
        if !instructed || !matches!(run(nodes.get(cursor)?), Some(Run::Separate)) {
            return None;
        }
        Some((instruction, cursor + 1))
    }

    fn complex_page(nodes: &[&XmlElement], start: usize) -> Option<usize> {
        let (instruction, mut cursor) = opening(nodes, start)?;
        if !kind(&instruction, "PAGEREF") {
            return None;
        }
        while matches!(
            nodes.get(cursor).and_then(|node| run(node)),
            Some(Run::Entry { .. } | Run::Empty)
        ) {
            cursor += 1;
        }
        matches!(run(nodes.get(cursor)?), Some(Run::End)).then_some(cursor + 1)
    }

    fn item(
        nodes: &[&XmlElement],
        cursor: usize,
        links: bool,
        entries: &mut Entries,
    ) -> Option<usize> {
        let node = nodes.get(cursor)?;
        if marker(node) {
            return Some(cursor + 1);
        }
        if links && node.name == "w:hyperlink" {
            let children = elements(node)?;
            let mut child = 0;
            while child < children.len() {
                child = item(&children, child, false, entries)?;
            }
            return Some(cursor + 1);
        }
        if node.name == "w:fldSimple" {
            if !kind(node.attributes.get("w:instr")?, "PAGEREF") {
                return None;
            }
            return elements(node)?
                .iter()
                .all(|child| matches!(run(child), Some(Run::Entry { .. } | Run::Empty)))
                .then_some(cursor + 1);
        }
        match run(node)? {
            Run::Entry {
                direct: false,
                direct_cs,
            } => {
                entries.found = true;
                entries.direct_cs |= direct_cs;
                Some(cursor + 1)
            }
            Run::Tab | Run::Empty => Some(cursor + 1),
            Run::Begin => complex_page(nodes, cursor),
            _ => None,
        }
    }

    if paragraph.name != "w:p" {
        return None;
    }
    let nodes = elements(paragraph)?;
    let mut cursor = 0;
    if let Some(first) = nodes.first()
        && first.name == "w:pPr"
    {
        if !properties(first) {
            return None;
        }
        cursor += 1;
    }
    while nodes.get(cursor).is_some_and(|node| marker(node)) {
        cursor += 1;
    }
    if matches!(
        nodes.get(cursor).and_then(|node| run(node)),
        Some(Run::Begin)
    ) {
        let (instruction, after) = opening(&nodes, cursor)?;
        if kind(&instruction, "TOC") {
            cursor = after;
        }
    }
    let mut entries = Entries::default();
    while cursor < nodes.len() {
        if matches!(run(nodes[cursor]), Some(Run::End)) {
            cursor += 1;
            while nodes.get(cursor).is_some_and(|node| marker(node)) {
                cursor += 1;
            }
            if cursor != nodes.len() {
                return None;
            }
            break;
        }
        cursor = item(&nodes, cursor, true, &mut entries)?;
    }
    entries.found.then_some(ParagraphSizes {
        fingerprint,
        direct_cs: entries.direct_cs,
    })
}


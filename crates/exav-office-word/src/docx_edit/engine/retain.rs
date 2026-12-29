// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use std::rc::Rc;

use crate::docx_layout::regions::DocumentRegions;
use crate::docx_layout::types::{LayoutBlock, ParagraphBlock};
use serde::{Serialize, Serializer};

#[derive(Clone, Debug, Default)]
pub(super) struct SharedBlocks {
    blocks: Vec<Rc<LayoutBlock>>,
    revision: u64,
}

impl From<Vec<LayoutBlock>> for SharedBlocks {
    fn from(blocks: Vec<LayoutBlock>) -> Self {
        Self {
            blocks: blocks.into_iter().map(Rc::new).collect(),
            revision: 0,
        }
    }
}

impl SharedBlocks {
    pub(super) fn iter(&self) -> impl Iterator<Item = &LayoutBlock> {
        self.blocks.iter().map(Rc::as_ref)
    }

    pub(super) fn shared(&self) -> &[Rc<LayoutBlock>] {
        &self.blocks
    }

    pub(super) fn shared_mut(&mut self) -> &mut Vec<Rc<LayoutBlock>> {
        self.revision = self.revision.wrapping_add(1);
        &mut self.blocks
    }

    pub(super) fn restore_revision(&mut self, revision: u64) {
        self.revision = revision;
    }

    pub(super) fn to_vec(&self) -> Vec<LayoutBlock> {
        self.iter().cloned().collect()
    }
}

impl Serialize for SharedBlocks {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}

pub(super) trait BlockSource {
    fn len(&self) -> usize;
    fn get(&self, index: usize) -> Option<&LayoutBlock>;
    fn identity(&self, index: usize) -> Option<&Rc<LayoutBlock>>;

    fn version(&self) -> Option<(usize, u64)> {
        None
    }
}

impl BlockSource for [LayoutBlock] {
    fn len(&self) -> usize {
        <[LayoutBlock]>::len(self)
    }

    fn get(&self, index: usize) -> Option<&LayoutBlock> {
        <[LayoutBlock]>::get(self, index)
    }

    fn identity(&self, _: usize) -> Option<&Rc<LayoutBlock>> {
        None
    }
}

impl BlockSource for Vec<LayoutBlock> {
    fn len(&self) -> usize {
        self.as_slice().len()
    }

    fn get(&self, index: usize) -> Option<&LayoutBlock> {
        self.as_slice().get(index)
    }

    fn identity(&self, _: usize) -> Option<&Rc<LayoutBlock>> {
        None
    }
}

impl BlockSource for SharedBlocks {
    fn version(&self) -> Option<(usize, u64)> {
        Some((std::ptr::from_ref(self) as usize, self.revision))
    }

    fn len(&self) -> usize {
        self.blocks.len()
    }

    fn get(&self, index: usize) -> Option<&LayoutBlock> {
        self.blocks.get(index).map(Rc::as_ref)
    }

    fn identity(&self, index: usize) -> Option<&Rc<LayoutBlock>> {
        self.blocks.get(index)
    }
}

#[derive(Clone, Debug)]
pub(super) struct BlockCertificate {
    source: Rc<LayoutBlock>,
    previous: Option<Rc<LayoutBlock>>,
    next: Option<Rc<LayoutBlock>>,
    context: Rc<Vec<u8>>,
    section: usize,
    pub(super) reflexive: bool,
    pub(super) raw: bool,
}

fn same_identity(left: Option<&Rc<LayoutBlock>>, right: Option<&Rc<LayoutBlock>>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => Rc::ptr_eq(left, right),
        (None, None) => true,
        _ => false,
    }
}

impl BlockCertificate {
    pub(super) fn new(
        blocks: &SharedBlocks,
        index: usize,
        context: Rc<Vec<u8>>,
        section: usize,
        raw: bool,
    ) -> Self {
        let source = Rc::clone(blocks.identity(index).expect("block identity"));
        let reflexive = source.as_ref().eq(source.as_ref());
        Self {
            source,
            previous: index
                .checked_sub(1)
                .and_then(|i| blocks.identity(i))
                .cloned(),
            next: blocks.identity(index + 1).cloned(),
            context,
            section,
            reflexive,
            raw,
        }
    }

    pub(super) fn matches_source(
        &self,
        blocks: &(impl BlockSource + ?Sized),
        index: usize,
    ) -> bool {
        same_identity(Some(&self.source), blocks.identity(index))
    }

    pub(super) fn matches_neighbors(
        &self,
        blocks: &(impl BlockSource + ?Sized),
        index: usize,
    ) -> bool {
        self.matches_source(blocks, index)
            && same_identity(
                self.previous.as_ref(),
                index.checked_sub(1).and_then(|i| blocks.identity(i)),
            )
            && same_identity(self.next.as_ref(), blocks.identity(index + 1))
    }

    pub(super) fn matches(
        &self,
        blocks: &(impl BlockSource + ?Sized),
        index: usize,
        context: &Rc<Vec<u8>>,
    ) -> bool {
        self.matches_neighbors(blocks, index) && Rc::ptr_eq(&self.context, context)
    }
}

pub(super) fn normalization_contexts(
    regions: &DocumentRegions,
    measurement: &crate::docx_layout::measure_blocks::MeasurementConfig,
    retained: &[Option<BlockCertificate>],
) -> Result<Vec<Rc<Vec<u8>>>, String> {
    let (store, fonts) = crate::docx_layout::measure_fonts_generation();
    let mut missing: Vec<_> = measurement
        .font_chains
        .values()
        .flatten()
        .copied()
        .filter(|&id| {
            exav_office_base::ooxml_text::FontId::from_u32(id)
                .base_latin_style()
                .is_none()
                && id as usize >= fonts
        })
        .collect();
    missing.sort_unstable();
    missing.dedup();
    let mut contexts = (0..regions.sections.len() + 1)
        .map(|index| {
            let section = regions.sections.get(index);
            serde_json::to_vec(&(
                regions.paragraph_spacing_line_px(index),
                regions.doc_grid_snap_pitch_px(index),
                section.and_then(|section| section.page_size.as_ref()),
                section.and_then(|section| section.margins.as_ref()),
                section.and_then(|section| section.columns.as_ref()),
                &measurement.defaults,
                &measurement.compat,
                measurement.authoritative_shaping,
                store,
                fonts == 0,
                &missing,
            ))
            .map(Rc::new)
            .map_err(|error| format!("retain normalization context: {error}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut checked = vec![false; contexts.len()];
    for certificate in retained.iter().flatten() {
        if let Some(context) = contexts.get_mut(certificate.section)
            && !checked[certificate.section]
        {
            if context.as_ref() == certificate.context.as_ref() {
                *context = Rc::clone(&certificate.context);
            }
            checked[certificate.section] = true;
        }
    }
    Ok(contexts)
}

/// Only identity and start position survive until pagination consumes the old arena.
pub(super) fn take_block(block: &mut LayoutBlock) -> LayoutBlock {
    let metadata = super::fragment_identity(block).map_or(LayoutBlock::Unsupported, |id| {
        LayoutBlock::Paragraph(ParagraphBlock {
            sdt_groups: None,
            id: id.clone(),
            para_id: None,
            runs: Vec::new(),
            attrs: None,
            pm_start: block.pm_start(),
            pm_end: None,
        })
    });
    std::mem::replace(block, metadata)
}


// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use crate::ooxml_metafile::{ReplayBudget, is_metafile, to_svg_with_limits};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SvgSession {
    source_bytes: usize,
    svg_bytes: usize,
    replay: ReplayBudget,
}

impl Default for SvgSession {
    fn default() -> Self {
        let picture = ReplayBudget::default();
        Self {
            source_bytes: 64 * 1024 * 1024,
            svg_bytes: 64 * 1024 * 1024,
            replay: ReplayBudget {
                work: 4 * picture.work,
                pixels: 4 * picture.pixels,
            },
        }
    }
}

impl SvgSession {
    pub fn convert(&mut self, bytes: &[u8]) -> Option<Vec<u8>> {
        if !is_metafile(bytes)
            || bytes.len() > 16 * 1024 * 1024
            || bytes.len() > self.source_bytes
            || self.svg_bytes == 0
            || self.replay.work == 0
        {
            return None;
        }
        self.source_bytes -= bytes.len();
        to_svg_with_limits(bytes, &mut self.replay, &mut self.svg_bytes)
            .ok()
            .map(|svg| svg.markup.into_bytes())
    }
}


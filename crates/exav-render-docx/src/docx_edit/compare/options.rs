// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Comparison options and the limits a caller may tighten below their defaults.

use serde::{Deserialize, Serialize};

/// Whether inspection stops at the first blocking condition or keeps collecting diagnostics.
/// Neither returns a redline while a blocking condition exists.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum UnsupportedPolicy {
    #[default]
    Fail,
    Report,
}

/// Every bound a comparison enforces. The defaults are the largest values allowed; callers may
/// tighten them.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CompareLimits {
    /// Bytes of each input package.
    pub max_input_bytes: usize,
    /// Inflated bytes of each input package.
    pub max_expanded_bytes: usize,
    /// Paragraphs of each input, every story counted.
    pub max_paragraphs: usize,
    /// UTF-16 units of text in every story of both inputs combined.
    pub max_text_units: usize,
    /// Paragraph-alignment table cells, cumulative.
    pub max_alignment_cells: usize,
    /// Text-diff table cells, cumulative, similarity checks included.
    pub max_diff_cells: usize,
    /// Changes, which is also the number of batch steps.
    pub max_changes: usize,
    /// Diagnostics; one more ends inspection with `diagnostics-truncated`.
    pub max_diagnostics: usize,
    /// Bytes of the encoded editing state staged for the batch.
    pub max_staged_bytes: usize,
    /// Bytes of the result as JSON, without the output package; at least 1,024.
    pub max_result_bytes: usize,
    /// Bytes of the output package, the unchanged original included.
    pub max_output_bytes: usize,
}

impl Default for CompareLimits {
    fn default() -> Self {
        CEILINGS
    }
}

const MIB: usize = 1024 * 1024;

/// The default limits, which a caller may only tighten.
pub(crate) const CEILINGS: CompareLimits = CompareLimits {
    max_input_bytes: 32 * MIB,
    max_expanded_bytes: 128 * MIB,
    max_paragraphs: 10_000,
    max_text_units: 1_048_576,
    max_alignment_cells: 250_000,
    max_diff_cells: 4_000_000,
    max_changes: 128,
    max_diagnostics: 256,
    max_staged_bytes: 64 * MIB,
    max_result_bytes: 8 * MIB,
    max_output_bytes: 64 * MIB,
};


// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::{BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use crate::xlsx_model::{ChartAnchor, ChartEdit, SheetId};
use crate::xlsx_ops::Op;
use crate::xlsx_parse::ChartMetadata;

use super::{
    CalculationScope, CommitHistory, StagedApply, SyncOrigin, Workbook, validate_model_sheets,
    validate_shared_drawings,
};
use crate::xlsx::{CalculationOptions, Error, MutationResult, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChartMutation {
    pub sheet: SheetId,
    pub chart: usize,
    #[serde(flatten)]
    pub edit: ChartEdit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChartInfo {
    pub id: String,
    pub index: usize,
    pub part: String,
    pub anchor_range: Option<String>,
    /// false when the chart part cannot be read; `error` then says why and
    /// the metadata is empty.
    pub editable: bool,
    pub error: Option<String>,
    #[serde(flatten)]
    pub metadata: ChartMetadata,
}

impl std::ops::Deref for ChartInfo {
    type Target = ChartMetadata;
    fn deref(&self) -> &Self::Target {
        &self.metadata
    }
}

impl Workbook {
    pub fn charts(&self, sheet: SheetId) -> Result<Vec<ChartInfo>> {
        let owner = self
            .model
            .sheet(sheet)
            .ok_or(Error::SheetOutOfRange(sheet))?;
        Ok(owner
            .charts
            .iter()
            .enumerate()
            .map(|(index, chart)| {
                let metadata =
                    self.chart_bytes(chart, &self.model, &owner.name)
                        .and_then(|bytes| {
                            Ok(crate::xlsx_parse::chart_metadata(
                                &bytes,
                                &self.model,
                                &owner.name,
                            )?)
                        });
                let anchor_range = match chart.anchor {
                    ChartAnchor::TwoCell { from, to, .. } => Some(
                        crate::xlsx_model::CellRange::new(
                            crate::xlsx_model::CellRef::new(from.row, from.col),
                            crate::xlsx_model::CellRef::new(to.row, to.col),
                        )
                        .to_a1(),
                    ),
                    ChartAnchor::OneCell { from, .. } => {
                        Some(crate::xlsx_model::CellRef::new(from.row, from.col).to_a1())
                    }
                    ChartAnchor::Absolute { .. } => None,
                };
                let (metadata, error) = match metadata {
                    Ok(metadata) => (metadata, None),
                    Err(error) => (
                        ChartMetadata {
                            chart_type: String::new(),
                            title: None,
                            auto_title: false,
                            rich_title: false,
                            series: Vec::new(),
                        },
                        Some(error.to_string()),
                    ),
                };
                ChartInfo {
                    id: chart.frame_id(),
                    index,
                    part: chart.part.clone(),
                    anchor_range,
                    editable: error.is_none(),
                    error,
                    metadata,
                }
            })
            .collect::<Vec<_>>())
    }

    pub(super) fn chart_bytes(
        &self,
        chart: &crate::xlsx_model::SheetChart,
        model: &crate::xlsx_model::Workbook,
        owner: &str,
    ) -> Result<Vec<u8>> {
        let missing =
            || Error::InvalidOperation(format!("chart part {} has no source", chart.part));
        let package = self.source_package.as_ref().ok_or_else(missing)?;
        let bytes = package
            .facts()
            .chart_part_bytes(&chart.part)
            .ok_or_else(missing)?;
        Ok(crate::xlsx_parse::chart_bytes(bytes, chart, model, owner)?)
    }

    pub(super) fn ensure_charts_follow(
        &self,
        preview: &crate::xlsx_model::Workbook,
        inverse: &[Op],
    ) -> Result<()> {
        let Some(package) = self.source_package.as_ref() else {
            return Ok(());
        };
        if !inverse.iter().any(|op| matches!(op, Op::SetCharts { .. })) {
            return Ok(());
        }
        #[cfg(any())]
        CHART_CHECKS.set(CHART_CHECKS.get() + 1);
        let changed = changed_chart_parts(&self.model, preview);
        let mut claims: HashMap<&str, Vec<(&crate::xlsx_model::SheetChart, &str)>> = HashMap::new();
        for sheet in &preview.sheets {
            for chart in &sheet.charts {
                if changed.contains(chart.part.as_str()) {
                    claims
                        .entry(chart.part.as_str())
                        .or_default()
                        .push((chart, sheet.name.as_str()));
                }
            }
        }
        for part in changed {
            let outcome = package.facts().chart_part_bytes(part).map(|bytes| {
                crate::xlsx_parse::agreed_chart_bytes(
                    bytes,
                    part,
                    claims.get(part).map_or(&[][..], Vec::as_slice),
                    preview,
                )
            });
            match outcome {
                Some(Ok(_)) => {}
                Some(Err(error)) if crate::xlsx_parse::is_unwritable_chart_reference(&error) => {
                    return Err(Error::InvalidOperation(
                        "chart reference contains a character xml cannot carry".to_string(),
                    ));
                }
                _ => {
                    return Err(Error::InvalidOperation(format!(
                        "{part} references cells this edit would move, and it cannot be rewritten"
                    )));
                }
            }
        }
        Ok(())
    }

}

/// The chart parts of `after` some chart of which reads references, or holds
/// an edit, that no chart of the same part in `before` does: the parts a save
/// would patch differently. Linear in the charts of both.
pub(super) fn changed_chart_parts<'a>(
    before: &crate::xlsx_model::Workbook,
    after: &'a crate::xlsx_model::Workbook,
) -> BTreeSet<&'a str> {
    let mut held: HashMap<&str, Vec<&crate::xlsx_model::SheetChart>> = HashMap::new();
    for chart in before.sheets.iter().flat_map(|sheet| &sheet.charts) {
        held.entry(chart.part.as_str()).or_default().push(chart);
    }
    after
        .sheets
        .iter()
        .flat_map(|sheet| &sheet.charts)
        .filter(|chart| {
            !held.get(chart.part.as_str()).is_some_and(|charts| {
                charts
                    .iter()
                    .any(|kept| kept.refs == chart.refs && kept.raw_xml == chart.raw_xml)
            })
        })
        .map(|chart| chart.part.as_str())
        .collect()
}

#[cfg(any())]
thread_local! {
    static CHART_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Whether every character is one xml 1.0 can carry in element content.
fn xml_writable(value: &str) -> bool {
    value.chars().all(|character| {
        matches!(character, '\t' | '\n' | '\r')
            || (character >= ' ' && character != '\u{fffe}' && character != '\u{ffff}')
    })
}


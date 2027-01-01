// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! The guard that keeps a sheet rename or deletion from leaving preserved
//! formulas behind: data validations and extension formulas the workbook keeps
//! as the file wrote them, which the save rewrites by sheet identity. An edit
//! they cannot follow is refused before anything changes.

use crate::xlsx_parse::{FragmentFailureReason, FragmentKind};

use crate::xlsx::{SaveWarning, SaveWarningCode};

use super::Workbook;
use crate::xlsx::{Error, Result};

fn described(kind: FragmentKind) -> &'static str {
    match kind {
        FragmentKind::DataValidation => "data validation",
        FragmentKind::X14DataValidation => "extension data validation",
        FragmentKind::X14ConditionalFormat => "extension conditional format",
        FragmentKind::Sparkline => "sparkline",
        FragmentKind::Extension => "extension",
    }
}

impl Workbook {
    /// Refuses `preview` when a sheet it renamed, removed, moved or added
    /// leaves a preserved formula the save cannot rewrite: the new name holds
    /// a character xml cannot carry, refused as cell formulas are, the
    /// fragment does not read as formulas the rename can follow, or a span a
    /// deleted sheet ended can no longer narrow against the file's order.
    pub(super) fn ensure_preserved_fragments_follow(
        &self,
        preview: &crate::xlsx_model::Workbook,
        origins: &[Option<usize>],
    ) -> Result<()> {
        let Some(package) = self.source_package.as_ref() else {
            return Ok(());
        };
        let current = self
            .preserved
            .origins
            .iter()
            .zip(&self.model.sheets)
            .filter_map(|(origin, sheet)| Some(((*origin)?, sheet.name.as_str())))
            .collect::<std::collections::HashMap<_, _>>();
        let renamed = preview.sheets.iter().zip(origins).any(|(sheet, origin)| {
            origin.is_some_and(|origin| current.get(&origin) != Some(&sheet.name.as_str()))
        });
        let removed = current
            .keys()
            .any(|origin| !origins.contains(&Some(*origin)));
        let reordered_after_removal = origins != self.preserved.origins.as_slice()
            && current.len() < package.facts().source_sheet_count();
        if !renamed && !removed && !reordered_after_removal {
            return Ok(());
        }
        let package = package.materialize()?;
        let Some(failure) = package
            .fragments_not_following_renames(preview, origins)
            .into_iter()
            .next()
        else {
            return Ok(());
        };
        Err(match failure.failure.reason {
            FragmentFailureReason::UnwritableName => crate::xlsx_ops::OpError::SheetNameNotWritable.into(),
            FragmentFailureReason::Unreadable | FragmentFailureReason::OrderChanged => {
                Error::InvalidOperation(format!(
                    "the {} formulas on sheet '{}' cannot follow the sheet {}",
                    described(failure.failure.kind),
                    failure.sheet,
                    if renamed { "rename" } else { "removal" }
                ))
            }
        })
    }
}


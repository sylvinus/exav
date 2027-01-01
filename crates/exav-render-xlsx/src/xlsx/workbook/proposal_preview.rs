// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! A pending proposal's outcome, computed on a copy of the model.

#[cfg(all())]
use std::borrow::Cow;
use std::collections::HashSet;
#[cfg(all())]
use std::sync::Arc;

#[cfg(all())]
use exav_render_ooxml::ooxml_drawingml::chart::ChartSpace;
#[cfg(all())]
use crate::xlsx_model::SheetChart;
#[cfg(all())]
use crate::xlsx_parse::ChartRefreshPlan;
#[cfg(all())]
use crate::xlsx_render::{
    GridGeometry, RenderError, build_display_list_with_geometry_and_formats, scaled,
};

use crate::xlsx_calc::RecalcResult;
use crate::xlsx_ops::Proposal;
use crate::xlsx_parse::DefinedFunctionNames;

use super::proposals::proposal_targets;
use super::{
    CellRef, CellValue, SheetId, Workbook, WorkbookModel, models_semantically_equal,
    recalculate_committed_cell_inputs, shown_input, with_shared_model,
};
#[cfg(all())]
use super::{png_viewport, validate_range};
use crate::xlsx::Error;
#[cfg(all())]
use crate::xlsx::conditional::Budget;
use crate::xlsx::{
    CalculationOptions, CellAddress, ProposalPreview, ProposedCellChange, RecalculatedCell, Result,
};
#[cfg(all())]
use crate::xlsx::{RenderOptions, RenderedPng};

impl Workbook {
}


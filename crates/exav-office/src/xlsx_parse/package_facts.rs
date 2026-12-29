// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use std::collections::HashSet;

use crate::xlsx_model::CellRef;

use crate::xlsx_parse::chart::{chart_user_shapes_path, relationship_part_path};
use crate::xlsx_parse::{PreservedPackage, SheetVisibility, SourceSheetKind};

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct PackageFacts {
    pub(crate) sheets: Vec<SheetFacts>,
    pub(crate) references: Vec<ReferenceFacts>,
    pub(crate) charts: Vec<(String, Vec<u8>)>,
    pub(crate) any_uncached_formula: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SheetFacts {
    pub(crate) header_footer: Option<Option<Vec<u8>>>,
    pub(crate) saved_scroll_cell: Option<CellRef>,
    pub(crate) path: String,
    pub(crate) kind: SourceSheetKind,
    pub(crate) visibility: SheetVisibility,
    pub(crate) worksheet: bool,
    pub(crate) protected: bool,
    pub(crate) format_cells: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReferenceFacts {
    pub(crate) part: String,
    pub(crate) areas: Option<Vec<ReferenceAreaFacts>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReferenceAreaFacts {
    pub(crate) sheet: String,
    pub(crate) end: CellRef,
}

impl PackageFacts {
    #[doc(hidden)]
    pub fn from_package(package: &PreservedPackage) -> Self {
        Self {
            sheets: (0..package.source_sheet_count())
                .map(|index| sheet_facts(package, index))
                .collect(),
            references: package
                .unpatchable_references()
                .iter()
                .map(|reference| reference.package_facts())
                .collect(),
            charts: chart_part_indices(package)
                .into_iter()
                .map(|index| package.parts[index].clone())
                .collect(),
            any_uncached_formula: any_uncached_formula(package),
        }
    }
}

pub(crate) fn sheet_facts(package: &PreservedPackage, index: usize) -> SheetFacts {
    SheetFacts {
        header_footer: package
            .source_sheet_header_footer(index)
            .map(|bytes| bytes.map(<[u8]>::to_vec)),
        saved_scroll_cell: source_saved_scroll_cell(package, index),
        path: package
            .source_sheet_part(index)
            .unwrap_or_default()
            .to_owned(),
        kind: package
            .source_sheet_kind(index)
            .unwrap_or(SourceSheetKind::Worksheet),
        visibility: package
            .source_sheet_visibility(index)
            .unwrap_or(SheetVisibility::Visible),
        worksheet: package.source_sheet_is_worksheet(index),
        protected: package.source_sheet_is_protected(index),
        format_cells: package.source_sheet_allows_format_cells(index),
    }
}

fn source_saved_scroll_cell(package: &PreservedPackage, index: usize) -> Option<CellRef> {
    package.sheets.get(index)?.cell_facts.saved_scroll_cell
}

pub(crate) fn any_uncached_formula(package: &PreservedPackage) -> bool {
    (0..package.source_sheet_count()).any(|index| {
        package
            .source_cell_facts(index)
            .is_some_and(|facts| !facts.uncached_formulas.is_empty())
    })
}

/// The chart parts, plus the relationship part and `c:userShapes` part of each
/// chart that has user shapes, which drawing it also reads.
pub(crate) fn chart_part_indices(package: &PreservedPackage) -> Vec<usize> {
    let mut paths: HashSet<&str> = package
        .original_workbook
        .sheets
        .iter()
        .flat_map(|sheet| &sheet.charts)
        .map(|chart| chart.part.trim_start_matches('/'))
        .collect();
    paths.extend(package.content_types.iter().filter_map(|entry| {
        entry
            .attribute("ContentType")
            .filter(|kind| {
                crate::xlsx_parse::chart::CHART_CONTENT_TYPES
                    .iter()
                    .any(|known| kind.eq_ignore_ascii_case(known))
            })
            .and_then(|_| entry.attribute("PartName"))
            .map(|path| path.trim_start_matches('/'))
    }));
    let mut indices: Vec<usize> = package
        .parts
        .iter()
        .enumerate()
        .filter_map(|(index, (path, _))| {
            let path = path.trim_start_matches('/');
            let conventional = path.to_ascii_lowercase();
            (paths.contains(path)
                || (conventional.starts_with("xl/charts/")
                    && conventional.ends_with(".xml")
                    && !conventional.contains("/_rels/")))
            .then_some(index)
        })
        .collect();
    let mut related = HashSet::new();
    for &index in &indices {
        let (path, chart) = &package.parts[index];
        let rels = relationship_part_path(path.trim_start_matches('/'));
        if let Some(shapes) = package
            .part_bytes(&rels)
            .and_then(|bytes| chart_user_shapes_path(path, chart, bytes))
        {
            related.insert(shapes);
            related.insert(rels);
        }
    }
    let reads: Vec<usize> = package
        .parts
        .iter()
        .enumerate()
        .filter(|(index, (path, _))| {
            related.contains(path.trim_start_matches('/')) && !indices.contains(index)
        })
        .map(|(index, _)| index)
        .collect();
    indices.extend(reads);
    indices
}

#[derive(Clone, Copy)]
#[doc(hidden)]
pub struct PackageFactsView<'a>(FactsSource<'a>);

#[derive(Clone, Copy)]
enum FactsSource<'a> {
    Package(&'a PreservedPackage),
    Facts(&'a PackageFacts),
}

impl<'a> PackageFactsView<'a> {
    pub fn from_package(package: &'a PreservedPackage) -> Self {
        Self(FactsSource::Package(package))
    }

    pub fn from_facts(facts: &'a PackageFacts) -> Self {
        Self(FactsSource::Facts(facts))
    }

    pub fn source_present(&self) -> bool {
        true
    }

    pub fn source_sheet_count(&self) -> usize {
        match self.0 {
            FactsSource::Package(package) => package.source_sheet_count(),
            FactsSource::Facts(facts) => facts.sheets.len(),
        }
    }

    pub fn has_uncached_source_formulas(&self) -> bool {
        match self.0 {
            FactsSource::Package(package) => any_uncached_formula(package),
            FactsSource::Facts(facts) => facts.any_uncached_formula,
        }
    }

    pub fn source_sheet_part(&self, index: usize) -> Option<&'a str> {
        match self.0 {
            FactsSource::Package(package) => package.source_sheet_part(index),
            FactsSource::Facts(facts) => facts.sheets.get(index).map(|sheet| sheet.path.as_str()),
        }
    }

    pub fn source_sheet_kind(&self, index: usize) -> Option<SourceSheetKind> {
        match self.0 {
            FactsSource::Package(package) => package.source_sheet_kind(index),
            FactsSource::Facts(facts) => facts.sheets.get(index).map(|sheet| sheet.kind),
        }
    }

    pub fn source_sheet_header_footer(&self, index: usize) -> Option<Option<&'a [u8]>> {
        match self.0 {
            FactsSource::Package(package) => package.source_sheet_header_footer(index),
            FactsSource::Facts(facts) => facts
                .sheets
                .get(index)
                .and_then(|sheet| sheet.header_footer.as_ref().map(|bytes| bytes.as_deref())),
        }
    }

    #[doc(hidden)]
    pub fn source_sheet_saved_scroll_cell(&self, index: usize) -> Option<CellRef> {
        match self.0 {
            FactsSource::Package(package) => source_saved_scroll_cell(package, index),
            FactsSource::Facts(facts) => facts.sheets.get(index)?.saved_scroll_cell,
        }
    }

    pub fn source_sheet_visibility(&self, index: usize) -> Option<SheetVisibility> {
        match self.0 {
            FactsSource::Package(package) => package.source_sheet_visibility(index),
            FactsSource::Facts(facts) => facts.sheets.get(index).map(|sheet| sheet.visibility),
        }
    }

    pub fn source_sheet_is_worksheet(&self, index: usize) -> bool {
        match self.0 {
            FactsSource::Package(package) => package.source_sheet_is_worksheet(index),
            FactsSource::Facts(facts) => {
                facts.sheets.get(index).is_none_or(|sheet| sheet.worksheet)
            }
        }
    }

    pub fn source_sheet_is_protected(&self, index: usize) -> bool {
        match self.0 {
            FactsSource::Package(package) => package.source_sheet_is_protected(index),
            FactsSource::Facts(facts) => {
                facts.sheets.get(index).is_some_and(|sheet| sheet.protected)
            }
        }
    }

    pub fn source_sheet_allows_format_cells(&self, index: usize) -> bool {
        match self.0 {
            FactsSource::Package(package) => package.source_sheet_allows_format_cells(index),
            FactsSource::Facts(facts) => facts
                .sheets
                .get(index)
                .is_some_and(|sheet| sheet.format_cells),
        }
    }

    pub fn unpatchable_reference_part(&self) -> Option<&'a str> {
        match self.0 {
            FactsSource::Package(package) => package.unpatchable_reference_part(),
            FactsSource::Facts(facts) => facts
                .references
                .first()
                .map(|reference| reference.part.as_str()),
        }
    }

    pub fn reference_naming_sheet(&self, sheet: &str) -> Option<&'a str> {
        match self.0 {
            FactsSource::Package(package) => package.reference_naming_sheet(sheet),
            FactsSource::Facts(facts) => {
                stranded(facts, |area| area.sheet.eq_ignore_ascii_case(sheet))
            }
        }
    }

    pub fn reference_moved_by_rows(&self, sheet: &str, at: u32) -> Option<&'a str> {
        match self.0 {
            FactsSource::Package(package) => package.reference_moved_by_rows(sheet, at),
            FactsSource::Facts(facts) => stranded(facts, |area| {
                area.sheet.eq_ignore_ascii_case(sheet) && area.end.row >= at
            }),
        }
    }

    pub fn reference_moved_by_cols(&self, sheet: &str, at: u32) -> Option<&'a str> {
        match self.0 {
            FactsSource::Package(package) => package.reference_moved_by_cols(sheet, at),
            FactsSource::Facts(facts) => stranded(facts, |area| {
                area.sheet.eq_ignore_ascii_case(sheet) && area.end.col >= at
            }),
        }
    }

    /// The `c:userShapes` part the chart part `path` relates to.
    pub fn chart_user_shapes_bytes(&self, path: &str) -> Option<&'a [u8]> {
        let chart = self.chart_part_bytes(path)?;
        let rels = self.chart_part_bytes(&relationship_part_path(path.trim_start_matches('/')))?;
        self.chart_part_bytes(&chart_user_shapes_path(path, chart, rels)?)
    }

    pub fn chart_part_bytes(&self, path: &str) -> Option<&'a [u8]> {
        match self.0 {
            FactsSource::Package(package) => package.part_bytes(path),
            FactsSource::Facts(facts) => facts
                .charts
                .iter()
                .find(|(part, _)| part.trim_start_matches('/') == path.trim_start_matches('/'))
                .map(|(_, bytes)| bytes.as_slice()),
        }
    }
}

fn stranded(facts: &PackageFacts, disturbed: impl Fn(&ReferenceAreaFacts) -> bool) -> Option<&str> {
    facts
        .references
        .iter()
        .find(|reference| match &reference.areas {
            None => true,
            Some(areas) => areas.iter().any(&disturbed),
        })
        .map(|reference| reference.part.as_str())
}


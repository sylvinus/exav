// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use std::collections::HashSet;
use std::sync::OnceLock;

use exav_office_base::ooxml_opc::SourceContainer;
use crate::xlsx_model::{SheetPicture, Stylesheet, Workbook as WorkbookModel, Xf};
use crate::xlsx_parse::{
    AlternateContentSources, PackageFacts, PackageFactsEncoder, PackageFactsView, PreservedPackage,
    SheetAxes,
};

use super::{SnapshotError, SnapshotResult};
use crate::xlsx::{CellAddress, Error, Result};

const PACKAGE_DEFERRED: bool = true;

type SheetAlternates = OnceLock<std::result::Result<Option<Box<AlternateContentSources>>, String>>;

pub(crate) enum PackageSlot {
    Present(PreservedPackage),
    Deferred {
        source: SourceContainer,
        facts: PackageFacts,
        rebuilt: OnceLock<std::result::Result<PreservedPackage, String>>,
        sheet_alternates: Vec<SheetAlternates>,
        unchecked_calculation_origins: HashSet<usize>,
        implicit_default_style: bool,
        annotations: OnceLock<bool>,
    },
}

impl PackageSlot {
    pub(crate) fn deferred(
        source: SourceContainer,
        facts: PackageFacts,
        styles: &Stylesheet,
    ) -> Self {
        let sheet_alternates = (0..PackageFactsView::from_facts(&facts).source_sheet_count())
            .map(|_| OnceLock::new())
            .collect();
        Self::Deferred {
            source,
            facts,
            rebuilt: OnceLock::new(),
            sheet_alternates,
            unchecked_calculation_origins: HashSet::new(),
            implicit_default_style: styles.cell_xfs.first() == Some(&Xf::default()),
            annotations: OnceLock::new(),
        }
    }

    pub(crate) fn from_snapshot(
        source: SourceContainer,
        facts: PackageFacts,
        styles: &Stylesheet,
    ) -> SnapshotResult<Self> {
        if PACKAGE_DEFERRED {
            Ok(Self::deferred(source, facts, styles))
        } else {
            rebuild(&source)
                .map(Self::Present)
                .map_err(SnapshotError::new)
        }
    }

    pub(crate) fn facts(&self) -> PackageFactsView<'_> {
        match self {
            Self::Present(package) => PackageFactsView::from_package(package),
            Self::Deferred { facts, .. } => PackageFactsView::from_facts(facts),
        }
    }

    pub(crate) fn next_facts(
        &self,
        encoder: &mut PackageFactsEncoder,
        max_bytes: usize,
        retained: bool,
    ) -> SnapshotResult<Option<Vec<u8>>> {
        match self {
            Self::Present(package) => encoder.next(package, max_bytes),
            Self::Deferred { facts, .. } if retained => encoder.next_from_facts(facts, max_bytes),
            Self::Deferred { .. } => encoder.next(
                self.materialize()
                    .map_err(|failure| SnapshotError::new(failure.to_string()))?,
                max_bytes,
            ),
        }
        .map_err(|failure| SnapshotError::new(failure.to_string()))
    }

    /// Whether a row or column edit on the source sheet `sheet` may have to move or refuse a
    /// picture or shape. A deferred package answers without being rebuilt: it inflates only the
    /// sheet's relationship part and the drawing parts it names, and reads them with the parsers
    /// a save uses, so a drawing holding only charts leaves it deferred. Anything those parts
    /// cannot settle answers yes, which rebuilds the package and lets the full check decide.
    pub(crate) fn sheet_may_hold_drawing(&self, sheet: usize) -> bool {
        let Self::Deferred {
            source,
            facts,
            rebuilt,
            ..
        } = self
        else {
            return true;
        };
        if rebuilt.get().is_some() {
            return true;
        }
        let Some(path) = PackageFactsView::from_facts(facts).source_sheet_part(sheet) else {
            return true;
        };
        let rels = crate::xlsx_parse::relationship_part_of(path);
        let rels = rels.trim_start_matches('/');
        let inflate = |keep: &dyn Fn(&str) -> bool| {
            exav_office_base::ooxml_opc::unzip_parts_where(source.as_bytes(), u64::MAX, keep)
        };
        let Ok(mut parts) = inflate(&|name| name.trim_start_matches('/') == rels) else {
            return true;
        };
        let Some((_, rels_bytes)) = parts.first() else {
            return false;
        };
        let Some(targets) = crate::xlsx_parse::sheet_drawing_targets(rels_bytes, path) else {
            return true;
        };
        if targets.is_empty() {
            return false;
        }
        match inflate(&|name| {
            let name = name.trim_start_matches('/');
            targets
                .iter()
                .any(|target| target.trim_start_matches('/') == name)
        }) {
            Ok(drawings) => parts.extend(drawings),
            Err(_) => return true,
        }
        crate::xlsx_parse::sheet_drawings_may_move(&parts, path)
    }

    /// Whether a row or column edit may have to move or refuse a comment or data validation. A
    /// deferred package answers once without being rebuilt, from its worksheets and their
    /// relationship parts, since a validation on any sheet may read the edited one. Anything it
    /// cannot inflate answers yes, which rebuilds the package and lets the full check decide.
    pub(crate) fn may_hold_annotations(&self) -> bool {
        let Self::Deferred {
            source,
            facts,
            rebuilt,
            annotations,
            ..
        } = self
        else {
            return true;
        };
        if rebuilt.get().is_some() {
            return true;
        }
        *annotations.get_or_init(|| {
            let facts = PackageFactsView::from_facts(facts);
            let wanted = (0..facts.source_sheet_count())
                .filter_map(|sheet| facts.source_sheet_part(sheet))
                .flat_map(|path| [path.to_owned(), crate::xlsx_parse::relationship_part_of(path)])
                .map(|path| path.trim_start_matches('/').to_owned())
                .collect::<HashSet<_>>();
            let Ok(parts) = exav_office_base::ooxml_opc::unzip_parts_where(source.as_bytes(), u64::MAX, |name| {
                wanted.contains(name.trim_start_matches('/'))
            }) else {
                return true;
            };
            let holds = |bytes: &[u8], needle: &[u8]| {
                bytes.windows(needle.len()).any(|window| window == needle)
            };
            parts.iter().any(|(_, bytes)| {
                holds(bytes, b"dataValidation")
                    || holds(bytes, b"comments")
                    || holds(bytes, b"threadedComment")
                    || holds(bytes, b"vmlDrawing")
            })
        })
    }

    /// The pictures source sheet `sheet` draws. A deferred package inflates only the sheet's
    /// relationship part, its drawings and theirs.
    pub(crate) fn source_sheet_pictures(&self, sheet: usize) -> Vec<SheetPicture> {
        let (source, facts) = match self {
            Self::Present(package) => return package.source_sheet_pictures(sheet),
            Self::Deferred {
                source,
                facts,
                rebuilt,
                ..
            } => match rebuilt.get() {
                Some(Ok(package)) => return package.source_sheet_pictures(sheet),
                _ => (source, facts),
            },
        };
        let Some(path) = PackageFactsView::from_facts(facts).source_sheet_part(sheet) else {
            return Vec::new();
        };
        let inflate = |names: &[String]| {
            exav_office_base::ooxml_opc::unzip_parts_where(source.as_bytes(), u64::MAX, |name| {
                let name = name.trim_start_matches('/');
                names
                    .iter()
                    .any(|wanted| wanted.trim_start_matches('/') == name)
            })
            .unwrap_or_default()
        };
        let mut parts = inflate(&[crate::xlsx_parse::relationship_part_of(path)]);
        let Some(drawings) = parts
            .first()
            .and_then(|(_, rels)| crate::xlsx_parse::sheet_drawing_targets(rels, path))
            .filter(|drawings| !drawings.is_empty())
        else {
            return Vec::new();
        };
        let drawing_rels = drawings
            .iter()
            .map(|drawing| crate::xlsx_parse::relationship_part_of(drawing));
        parts.extend(inflate(
            &drawings
                .iter()
                .cloned()
                .chain(drawing_rels)
                .collect::<Vec<_>>(),
        ));
        crate::xlsx_parse::sheet_pictures(&parts, path)
    }

    /// The bytes of source part `path`.
    pub(crate) fn part_bytes(&self, path: &str) -> Option<Vec<u8>> {
        match self {
            Self::Present(package) => package.part_bytes(path).map(<[u8]>::to_vec),
            Self::Deferred {
                source, rebuilt, ..
            } => match rebuilt.get() {
                Some(Ok(package)) => package.part_bytes(path).map(<[u8]>::to_vec),
                _ => {
                    let path = path.trim_start_matches('/');
                    exav_office_base::ooxml_opc::unzip_parts_where(source.as_bytes(), u64::MAX, |name| {
                        name.trim_start_matches('/') == path
                    })
                    .ok()?
                    .pop()
                    .map(|(_, bytes)| bytes)
                }
            },
        }
    }

    pub(crate) fn materialize(&self) -> Result<&PreservedPackage> {
        match self {
            Self::Present(package) => Ok(package),
            Self::Deferred {
                source, rebuilt, ..
            } => rebuilt
                .get_or_init(|| rebuild(source))
                .as_ref()
                .map_err(|message| Error::Package(message.clone())),
        }
    }

    pub(crate) fn validate_defined_name_edits(
        &self,
        workbook: &WorkbookModel,
        origins: &[Option<usize>],
    ) -> Result<()> {
        if let Some(package) = self.materialized() {
            crate::xlsx_parse::validate_defined_name_edits(workbook, package, origins)?;
        } else {
            let path = "xl/workbook.xml";
            let source = self
                .part_bytes(path)
                .ok_or_else(|| crate::xlsx_parse::ParseError::MissingPart(path.into()))?;
            crate::xlsx_parse::validate_defined_name_edits_from_workbook_xml(workbook, &source, origins)?;
        }
        Ok(())
    }

    pub(crate) fn sheet_may_have_alternate_content(&self, sheet: usize) -> bool {
        if let Some(package) = self.materialized() {
            return package
                .source_cell_facts(sheet)
                .is_some_and(|facts| facts.has_sheet_data_alternates());
        }
        let Self::Deferred {
            sheet_alternates, ..
        } = self
        else {
            unreachable!("a present package is materialized");
        };
        self.facts().source_sheet_is_worksheet(sheet)
            && sheet_alternates
                .get(sheet)
                .is_some_and(|cached| !matches!(cached.get(), Some(Ok(None))))
    }

    pub(crate) fn sheet_has_alternate_content(&self, sheet: usize) -> Result<bool> {
        if self.materialized().is_some() {
            return Ok(self.sheet_may_have_alternate_content(sheet));
        }
        Ok(self.sheet_alternate_source(sheet)?.is_some())
    }

    pub(crate) fn record_unchecked_calculation(
        &mut self,
        origins: &[Option<usize>],
        changed: &[CellAddress],
    ) {
        if let Self::Deferred {
            unchecked_calculation_origins,
            ..
        } = self
        {
            unchecked_calculation_origins.extend(
                changed
                    .iter()
                    .filter_map(|address| origins.get(address.sheet.0 as usize).copied().flatten()),
            );
        }
    }

    pub(crate) fn sheet_needs_alternate_validation(
        &self,
        sheet: usize,
        styles_changed: bool,
    ) -> bool {
        let Self::Deferred {
            unchecked_calculation_origins,
            sheet_alternates,
            ..
        } = self
        else {
            return false;
        };
        unchecked_calculation_origins.contains(&sheet)
            || (styles_changed
                && sheet_alternates
                    .get(sheet)
                    .is_some_and(|cached| matches!(cached.get(), Some(Ok(Some(_))))))
    }

    fn sheet_alternate_source(&self, sheet: usize) -> Result<Option<&AlternateContentSources>> {
        let Self::Deferred {
            source,
            facts,
            sheet_alternates,
            implicit_default_style,
            ..
        } = self
        else {
            unreachable!("a present package is materialized");
        };
        let facts = PackageFactsView::from_facts(facts);
        let Some((cached, path)) = sheet_alternates
            .get(sheet)
            .zip(facts.source_sheet_part(sheet))
            .filter(|_| facts.source_sheet_is_worksheet(sheet))
        else {
            return Ok(None);
        };
        cached
            .get_or_init(|| {
                load_sheet_alternates(source, sheet, path, *implicit_default_style)
                    .map_err(|error| error.to_string())
            })
            .as_ref()
            .map(|source| source.as_deref())
            .map_err(|error| Error::Package(error.clone()))
    }

    pub(crate) fn validate_alternate_content(
        &self,
        workbook: &WorkbookModel,
        origins: &[Option<usize>],
        axes: &[Option<SheetAxes>],
        changed_origins: impl Iterator<Item = usize>,
    ) -> Result<()> {
        if let Some(package) = self.materialized() {
            return Ok(crate::xlsx_parse::validate_alternate_content(
                workbook, package, origins, axes, false,
            )?);
        }
        for origin in changed_origins {
            if let Some(sources) = self.sheet_alternate_source(origin)? {
                sources.validate(workbook, origins, axes, false)?;
            }
        }
        Ok(())
    }

    /// The parsed package, without parsing a deferred one.
    pub(crate) fn materialized(&self) -> Option<&PreservedPackage> {
        match self {
            Self::Present(package) => Some(package),
            Self::Deferred { rebuilt, .. } => rebuilt.get()?.as_ref().ok(),
        }
    }
}

fn load_sheet_alternates(
    source: &SourceContainer,
    sheet: usize,
    path: &str,
    implicit_default_style: bool,
) -> std::result::Result<Option<Box<AlternateContentSources>>, crate::xlsx_parse::ParseError> {
    let path = path.trim_start_matches('/');
    let mut worksheet = exav_office_base::ooxml_opc::unzip_parts_where(source.as_bytes(), u64::MAX, |name| {
        name.trim_start_matches('/') == path
    })
    .map_err(crate::xlsx_parse::ParseError::Malformed)?
    .pop();
    let (_, bytes) = worksheet
        .as_ref()
        .ok_or_else(|| crate::xlsx_parse::ParseError::MissingPart(path.to_owned()))?;
    if !crate::xlsx_parse::worksheet_has_alternate_content(bytes)? {
        return Ok(None);
    }
    let mut loaded = HashSet::from([path.to_owned()]);
    let mut remaining = exav_office_base::ooxml_opc::MAX_TOTAL_UNCOMPRESSED_BYTES - bytes.len() as u64;
    let sources =
        AlternateContentSources::from_source(&[(sheet, path)], implicit_default_style, |paths| {
            let paths = paths
                .into_iter()
                .map(|path| path.trim_start_matches('/').to_owned())
                .filter(|path| loaded.insert(path.clone()))
                .collect::<HashSet<_>>();
            let mut parts = if paths.is_empty() {
                Vec::new()
            } else {
                exav_office_base::ooxml_opc::unzip_parts_where(source.as_bytes(), remaining, |name| {
                    paths.contains(name.trim_start_matches('/'))
                })
                .map_err(crate::xlsx_parse::ParseError::Malformed)?
            };
            remaining -= parts
                .iter()
                .map(|(_, bytes)| bytes.len() as u64)
                .sum::<u64>();
            parts.extend(worksheet.take());
            Ok(parts)
        })?;
    Ok(Some(Box::new(sources)))
}

fn rebuild(source: &SourceContainer) -> std::result::Result<PreservedPackage, String> {
    #[cfg(any())]
    REBUILDS.set(REBUILDS.get() + 1);
    let parts = exav_office_base::ooxml_opc::unzip_parts(source.as_bytes())?;
    crate::xlsx_parse::parse_workbook_with_owned_package(parts)
        .map(|parsed| parsed.package)
        .map_err(|error| error.to_string())
}

#[cfg(any())]
thread_local! {
    static REBUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}


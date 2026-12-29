// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! dependency graph: which formula cells read which cells, answering "when this
//! cell changes, which formulas must re-evaluate?".

mod builder;
mod snapshot;
mod snapshot_growth;

#[doc(hidden)]
pub use builder::DepGraphBuilder;
#[doc(hidden)]
pub use snapshot::SnapshotGraphBuilder;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use crate::xlsx_model::{
    CellRange, CellRef, CellValue, ColId, DefinedName, RowId, SheetId, Table, Workbook,
};

use crate::xlsx_calc::TableSpec;
use crate::xlsx_calc::deps::{offset_target, positional_argument, range_join_span, references};
use crate::xlsx_calc::eval::{ParseCache, parse_cached, parse_definition_cached};
use crate::xlsx_calc::functions::Func;
use crate::xlsx_calc::parser::Expr;
use crate::xlsx_calc::reference::table_rect;

/// a formula cell, normalized so `$`-anchoring never splits a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct NodeKey {
    sheet: SheetId,
    row: RowId,
    col: ColId,
}

impl NodeKey {
    fn new(sheet: SheetId, cell: CellRef) -> Self {
        Self {
            sheet,
            row: cell.row,
            col: cell.col,
        }
    }

    fn cell(&self) -> CellRef {
        CellRef::new(self.row, self.col)
    }
}

/// case-insensitive names of functions whose value can change with no input
/// edit; cells calling them re-evaluate on every recalc. OFFSET joins them per
/// call site, but only where its target is not statically resolvable; INDIRECT
/// always does, since its target is a string the graph cannot read.
const VOLATILE_FNS: [&str; 6] = [
    "TODAY",
    "NOW",
    "RAND",
    "RANDBETWEEN",
    "RANDARRAY",
    "INDIRECT",
];

pub struct DepGraph {
    pub(crate) currency_coercion: std::sync::Mutex<Option<crate::xlsx_calc::coercion::CurrencyCoercion>>,
    /// sheet name -> id, snapshot at build time.
    names: HashMap<String, SheetId>,
    defined_names: Vec<DefinedName>,
    defined_name_indices: HashMap<(Option<SheetId>, String), usize>,
    /// table definitions keyed by lowercased name, snapshot at build time.
    tables: HashMap<String, Table>,
    /// forward edges: formula node -> the cells/ranges it reads (sheets resolved).
    deps: HashMap<NodeKey, NodeEntry>,
    /// reverse index by sheet: `(range, dependent)` pairs read into that sheet.
    by_sheet: HashMap<SheetId, Vec<(CellRange, NodeKey)>>,
    /// formula cells that must re-evaluate every recalc regardless of edits.
    volatile: HashSet<NodeKey>,
    /// array anchors whose result fills more than their own cell: a formula
    /// reading anywhere in that rectangle depends on the anchor.
    spills: HashMap<NodeKey, CellRange>,
    /// the same rectangles grouped by sheet, for scanning them per read range.
    spills_by_sheet: HashMap<SheetId, Vec<(NodeKey, CellRange)>>,
    /// parsed formula text -> ast, shared with recalc eval so each formula
    /// parses once across graph construction and every subsequent recalc.
    asts: ParseCache,
    /// formula cells the recalcs over this graph left unevaluated, with the
    /// uncomputable functions behind each, sorted; a recalc replaces the entry
    /// of every cell it evaluates.
    unevaluated: std::sync::Mutex<BTreeMap<NodeKey, Gap>>,
    /// the listed cells with no value of excel's to keep, with what a recalc
    /// wrote for them, so the next one writes them again. a cell holding
    /// anything else came from elsewhere, an undo or an op writing its value,
    /// and keeps it, unless it reads an answer: that computes like any
    /// formula. an entry outlives a value typed over the formula, so undoing
    /// that brings the answer back.
    answered: std::sync::Mutex<HashMap<NodeKey, Answer>>,
}

/// what a recalc wrote for a formula with no value of excel's to keep.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Answer {
    pub(crate) formula: String,
    pub(crate) value: CellValue,
}

#[derive(Clone, Debug)]
pub(crate) struct Gap {
    pub(crate) functions: Vec<String>,
    pub(crate) iterative: bool,
}

/// a formula cell whose result an engine gap reached, or that reads a cell an
/// uncomputable or unknown function left so. an uncomputable function's cell
/// is never written, keeping excel's cached value or a blank. an unknown
/// function's keeps excel's cached value too, but with none the engine's
/// answer stands: `#NAME?`, or what a handler made of it. iterative cycle
/// members keep their values. other gaps keep the cached value or
/// show the computed error when the file stored none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnevaluatedCell {
    pub sheet: SheetId,
    pub cell: CellRef,
    /// the uncomputable and unknown functions involved, sorted; empty when
    /// no uncomputable or unknown function was involved.
    pub functions: Vec<String>,
}

/// rows per band of a [`ReaderIndex`]. a range is filed under the band its
/// first row falls in when it spans at most `MAX_RANGE_BANDS` bands, and in
/// one list per sheet otherwise.
const BAND_ROWS: u32 = 16;
const MAX_RANGE_BANDS: u32 = 16;
/// columns per block of a [`ReaderIndex`]'s tall ranges. a tall range is
/// filed under each of its columns when it spans at most `BLOCK_COLUMNS`,
/// under each block its columns touch when it touches at most
/// `MAX_TALL_BLOCKS`, and in one list per sheet otherwise.
const BLOCK_COLUMNS: u32 = 16;
const MAX_TALL_BLOCKS: u32 = 64;

/// the reverse edges into one sheet by cell: single-cell reads by address,
/// short ranges by the band they start in, tall ones in a list, indexed by
/// the columns or column blocks of all but the widest.
pub(crate) struct ReaderIndex<'g> {
    graph: &'g DepGraph,
    sheet: SheetId,
    cells: HashMap<(RowId, ColId), Vec<NodeKey>>,
    bands: HashMap<u32, Vec<(CellRange, NodeKey)>>,
    tall: Vec<(CellRange, NodeKey)>,
    tall_columns: HashMap<ColId, Vec<usize>>,
    tall_blocks: HashMap<u32, Vec<usize>>,
    wide: Vec<usize>,
}

impl ReaderIndex<'_> {
    /// the readers [`DepGraph::dependents_of`] yields for a cell of the
    /// indexed sheet.
    pub(crate) fn dependents_of(&self, cell: CellRef, out: &mut Vec<(SheetId, CellRef)>) {
        let at = NodeKey::new(self.sheet, cell);
        if self.graph.spills.contains_key(&at) {
            out.extend(self.graph.dependents_of(self.sheet, cell));
            return;
        }
        let target = at.cell();
        let band = cell.row / BAND_ROWS;
        let first = band.saturating_sub(MAX_RANGE_BANDS - 1);
        let readers = self.cells.get(&(cell.row, cell.col)).into_iter().flatten();
        let banded = (first..=band)
            .filter_map(|band| self.bands.get(&band))
            .flatten();
        let mut candidates: Vec<usize> = [
            self.tall_columns.get(&cell.col),
            self.tall_blocks.get(&(cell.col / BLOCK_COLUMNS)),
            Some(&self.wide),
        ]
        .into_iter()
        .flatten()
        .flatten()
        .copied()
        .collect();
        candidates.sort_unstable();
        let tall = candidates.into_iter().map(|at| &self.tall[at]);
        let ranged = banded
            .chain(tall)
            .filter(|(range, _)| range.contains(target));
        let nodes = readers.copied().chain(ranged.map(|&(_, node)| node));
        out.extend(nodes.map(|node| (node.sheet, node.cell())));
    }
}

/// one formula node: its parsed ast and the cells/ranges it reads.
struct NodeEntry {
    ast: Arc<Expr>,
    edges: Vec<(SheetId, CellRange)>,
}

/// what evaluating a formula resolves by sheet name.
#[derive(Default)]
struct SheetResolution {
    /// in walk order: the sheet each qualifier names, positional ones and
    /// those of defined names too, and the definition each defined name binds
    /// to, through their bodies.
    bindings: Vec<SheetBinding>,
    /// whether it shows a cell's formula text, which names sheets.
    shows_formula_text: bool,
}

#[derive(PartialEq, Eq)]
enum SheetBinding {
    Sheet(Option<SheetId>),
    Name(Option<(SheetId, usize)>),
}

/// a defined name's formula without the `=` some producers store.
fn definition_source(defined: &DefinedName) -> &str {
    formula_source(&defined.formula)
}

/// stored formula text without the `=` some producers keep, which Excel
/// leaves out of the file; the stored text itself stays as it was read.
pub(crate) fn formula_source(formula: &str) -> &str {
    formula.strip_prefix('=').unwrap_or(formula)
}

impl DepGraph {
    /// record that the values this graph will recalculate were computed with
    /// `wb`'s currency evidence, for a graph built over an already edited copy.
    #[doc(hidden)]
    pub fn computed_with_currency_of(&self, wb: &Workbook) {
        *self
            .currency_coercion
            .lock()
            .unwrap_or_else(|err| err.into_inner()) =
            Some(crate::xlsx_calc::coercion::CurrencyCoercion::from_workbook(wb));
    }

    /// build the whole graph from a workbook's stored formulas; unparseable
    /// formulas are skipped.
    pub fn build(wb: &Workbook) -> Self {
        Self::build_with(wb, ParseCache::default())
    }

    /// [`Self::build`], moving in the asts `previous` holds for `wb`'s formulas.
    pub(crate) fn build_reusing(wb: &Workbook, previous: &DepGraph) -> Self {
        let mut pool = std::mem::take(&mut *previous.asts.lock().expect("parse cache poisoned"));
        if pool.is_empty() {
            return Self::build(wb);
        }
        let mut asts = HashMap::new();
        let cells = wb.sheets.iter().flat_map(|sheet| sheet.iter_cells());
        for formula in cells.filter_map(|(_, cell)| cell.formula.as_deref()) {
            if let Some((source, ast)) = pool.remove_entry(formula_source(formula)) {
                asts.insert(source, ast);
            }
        }
        Self::build_with(wb, std::sync::Mutex::new(asts))
    }

    fn build_with(wb: &Workbook, asts: ParseCache) -> Self {
        let names = wb
            .sheets
            .iter()
            .enumerate()
            .map(|(i, s)| (s.name.to_lowercase(), SheetId(i as u32)))
            .collect();
        let defined_names = wb.defined_names.clone();
        let mut defined_name_indices = HashMap::with_capacity(defined_names.len());
        for (index, defined) in defined_names.iter().enumerate() {
            defined_name_indices
                .entry((defined.local_sheet, defined.name.to_ascii_lowercase()))
                .or_insert(index);
        }
        let tables = wb
            .tables
            .iter()
            .map(|table| (table.name.to_lowercase(), table.clone()))
            .collect();
        let mut g = DepGraph {
            // the values a graph is built over were computed with this
            // evidence, so only a later change recomputes every formula
            currency_coercion: std::sync::Mutex::new(Some(
                crate::xlsx_calc::coercion::CurrencyCoercion::from_workbook(wb),
            )),
            names,
            defined_names,
            defined_name_indices,
            tables,
            deps: HashMap::new(),
            by_sheet: HashMap::new(),
            volatile: HashSet::new(),
            spills: HashMap::new(),
            spills_by_sheet: HashMap::new(),
            asts,
            unevaluated: std::sync::Mutex::default(),
            answered: std::sync::Mutex::default(),
        };
        for (i, sheet) in wb.sheets.iter().enumerate() {
            let sid = SheetId(i as u32);
            for (cell, c) in sheet.iter_cells() {
                if let Some(src) = &c.formula {
                    g.install(NodeKey::new(sid, cell), src);
                    crate::xlsx_model::progress::tick();
                }
            }
        }
        g.refresh_spills(wb);
        g
    }

    /// re-resolve every reference after sheets were renamed, reusing the asts of
    /// formula text the rename left alone. `rewritten` are the cells whose
    /// formula text the rename rewrote, whether or not it parses. returns, in
    /// address order, the formula cells whose result the rename can change:
    /// those whose references or defined names now resolve elsewhere, and
    /// those showing the text of a rewritten formula.
    pub fn rename_sheets(
        &mut self,
        wb: &Workbook,
        rewritten: &[(SheetId, CellRef)],
    ) -> Vec<(SheetId, CellRef)> {
        let asts = std::mem::take(&mut self.asts);
        let previous = std::mem::replace(self, Self::build_with(wb, asts));
        let mut seeds = BTreeSet::new();
        let mut text_readers = HashSet::new();
        for (key, node) in &self.deps {
            let resolution = self.sheet_resolution(&self.asts, key.sheet, &node.ast);
            if resolution.shows_formula_text {
                text_readers.insert(*key);
            }
            let Some(old) = previous.deps.get(key) else {
                seeds.insert(*key);
                continue;
            };
            let resolved = previous.sheet_resolution(&self.asts, key.sheet, &old.ast);
            if old.edges != node.edges || resolved.bindings != resolution.bindings {
                seeds.insert(*key);
            }
        }
        let carried = std::mem::take(
            &mut *previous
                .unevaluated
                .lock()
                .unwrap_or_else(|err| err.into_inner()),
        );
        *self
            .unevaluated
            .lock()
            .unwrap_or_else(|err| err.into_inner()) = carried;
        self.adopt_answered(&previous);
        drop(previous);
        for &(sheet, cell) in rewritten {
            let readers = self
                .dependents_of(sheet, cell)
                .map(|(sheet, cell)| NodeKey::new(sheet, cell))
                .filter(|reader| text_readers.contains(reader));
            seeds.extend(readers);
        }
        self.retain_live_asts(wb);
        seeds
            .into_iter()
            .map(|key| (key.sheet, key.cell()))
            .collect()
    }

    /// drop the asts of formula text no cell or defined name holds any more.
    fn retain_live_asts(&self, wb: &Workbook) {
        let live: HashSet<&str> = wb
            .sheets
            .iter()
            .flat_map(|sheet| sheet.iter_cells())
            .filter_map(|(_, cell)| cell.formula.as_deref().map(formula_source))
            .chain(wb.defined_names.iter().map(definition_source))
            .collect();
        self.asts
            .lock()
            .expect("parse cache poisoned")
            .retain(|source, _| live.contains(source.as_str()));
    }

    /// what evaluating `ast` from `owner` resolves by sheet name, through the
    /// bodies of the defined names it reaches, which `asts` parses.
    fn sheet_resolution(
        &self,
        asts: &ParseCache,
        owner: SheetId,
        ast: &Arc<Expr>,
    ) -> SheetResolution {
        let mut resolution = SheetResolution::default();
        let mut expanded = HashSet::new();
        let mut bodies = vec![(owner, Arc::clone(ast))];
        while let Some((owner, body)) = bodies.pop() {
            let mut expressions = vec![&*body];
            while let Some(expression) = expressions.pop() {
                match expression {
                    Expr::Ref { sheet, .. }
                    | Expr::Range { sheet, .. }
                    | Expr::ColumnRange { sheet, .. }
                    | Expr::RowRange { sheet, .. } => {
                        if let Some(name) = sheet {
                            let id = self.names.get(&name.to_lowercase()).copied();
                            resolution.bindings.push(SheetBinding::Sheet(id));
                        }
                    }
                    Expr::Name { scope, name } => {
                        if let Some(scope) = scope {
                            let id = self.names.get(&scope.to_lowercase()).copied();
                            resolution.bindings.push(SheetBinding::Sheet(id));
                        }
                        let bound = self.defined_name_index(owner, scope, name);
                        resolution.bindings.push(SheetBinding::Name(bound));
                        let Some((sheet, index)) = bound else {
                            continue;
                        };
                        let defined = &self.defined_names[index];
                        let owner = defined.local_sheet.unwrap_or(sheet);
                        if expanded.insert((sheet, index))
                            && let Some(parsed) = self.parse_definition(asts, owner, defined)
                        {
                            bodies.push((owner, parsed));
                        }
                    }
                    Expr::FuncCall { func, args, .. } => {
                        resolution.shows_formula_text |= *func == Some(Func::FormulaText);
                        expressions.extend(args.iter().rev());
                    }
                    Expr::ArrayLiteral { values, .. } => expressions.extend(values.iter().rev()),
                    Expr::RangeJoin { start, end } => {
                        expressions.push(end);
                        expressions.push(start);
                    }
                    Expr::Unary { expr, .. } | Expr::Percent(expr) => expressions.push(expr),
                    Expr::Binary { lhs, rhs, .. } => {
                        expressions.push(rhs);
                        expressions.push(lhs);
                    }
                    Expr::Number(_)
                    | Expr::Literal(_)
                    | Expr::Text(_)
                    | Expr::Bool(_)
                    | Expr::Error(_)
                    | Expr::TableRef { .. } => {}
                }
            }
        }
        resolution
    }

    /// re-derive one node's edges after its formula changed, without touching
    /// the rest of the graph. `None` clears the node (cell no longer a formula).
    pub fn set_formula(&mut self, sheet: SheetId, cell: CellRef, formula: Option<&str>) {
        let key = NodeKey::new(sheet, cell);
        self.uninstall(key);
        if let Some(src) = formula {
            self.install(key, src);
        }
    }

    /// re-index the spill rectangles from the workbook's current extents, which
    /// recalc moves as results grow and shrink.
    pub fn refresh_spills(&mut self, wb: &Workbook) {
        self.spills.clear();
        self.spills_by_sheet.clear();
        for (index, sheet) in wb.sheets.iter().enumerate() {
            let sid = SheetId(index as u32);
            for (anchor, range) in sheet.array_formulas() {
                self.install_spill(NodeKey::new(sid, anchor), range);
            }
        }
    }

    fn empty() -> Self {
        Self {
            currency_coercion: std::sync::Mutex::new(None),
            names: HashMap::new(),
            defined_names: Vec::new(),
            defined_name_indices: HashMap::new(),
            tables: HashMap::new(),
            deps: HashMap::new(),
            by_sheet: HashMap::new(),
            volatile: HashSet::new(),
            spills: HashMap::new(),
            spills_by_sheet: HashMap::new(),
            asts: ParseCache::default(),
            unevaluated: std::sync::Mutex::default(),
            answered: std::sync::Mutex::default(),
        }
    }

    fn install_spill(&mut self, key: NodeKey, range: CellRange) {
        if range.start != range.end && self.deps.contains_key(&key) {
            self.spills.insert(key, range);
            self.spills_by_sheet
                .entry(key.sheet)
                .or_default()
                .push((key, range));
        }
    }

    /// array anchors on `sheet` whose rectangle a read of `range` touches, so
    /// the reader is ordered after the anchor that fills those cells.
    pub(crate) fn spill_sources(
        &self,
        sheet: SheetId,
        range: CellRange,
    ) -> impl Iterator<Item = (SheetId, CellRef)> + '_ {
        self.spills_by_sheet
            .get(&sheet)
            .into_iter()
            .flatten()
            .filter(move |(_, spill)| spill.overlaps(&range))
            .map(|(anchor, _)| (anchor.sheet, anchor.cell()))
    }

    /// the rectangle the graph knows an anchor to spill over, if it spans more
    /// than its own cell.
    pub(crate) fn spill_of(&self, sheet: SheetId, anchor: CellRef) -> Option<CellRange> {
        self.spills.get(&NodeKey::new(sheet, anchor)).copied()
    }

    /// formula cells that read any cell of `range` on `sheet`; may contain
    /// duplicates.
    pub(crate) fn readers_of_range(
        &self,
        sheet: SheetId,
        range: CellRange,
    ) -> impl Iterator<Item = (SheetId, CellRef)> + '_ {
        self.by_sheet
            .get(&sheet)
            .into_iter()
            .flatten()
            .filter(move |(read, _)| read.overlaps(&range))
            .map(|(_, node)| (node.sheet, node.cell()))
    }

    pub(crate) fn has_spilled_cells(&self, sheet: SheetId, range: CellRange) -> bool {
        self.spills_by_sheet
            .get(&sheet)
            .into_iter()
            .flatten()
            .any(|(_, spill)| spill.start != spill.end && spill.overlaps(&range))
    }

    pub(crate) fn is_volatile_cell(&self, sheet: SheetId, cell: CellRef) -> bool {
        self.volatile.contains(&NodeKey::new(sheet, cell))
    }

    /// coarse invalidation for a sheet insert: ids shift, so rebuild wholesale.
    pub fn add_sheet(&mut self, wb: &Workbook) {
        *self = Self::build(wb);
    }

    /// coarse invalidation for a sheet removal: ids shift, so rebuild wholesale.
    pub fn remove_sheet(&mut self, wb: &Workbook) {
        *self = Self::build(wb);
    }

    /// every stored edge as `(range's sheet, range, dependent cell)`.
    pub(crate) fn edges(
        &self,
    ) -> impl Iterator<Item = (SheetId, CellRange, SheetId, CellRef)> + '_ {
        self.by_sheet.iter().flat_map(|(&sheet, edges)| {
            edges
                .iter()
                .map(move |(range, node)| (sheet, *range, node.sheet, node.cell()))
        })
    }

    /// formula cells that directly read `cell` on `sheet`; may contain
    /// duplicates, callers dedup.
    pub fn dependents_of(
        &self,
        sheet: SheetId,
        cell: CellRef,
    ) -> impl Iterator<Item = (SheetId, CellRef)> + '_ {
        let target = CellRef::new(cell.row, cell.col);
        let anchor = NodeKey::new(sheet, cell);
        let spill = self.spills.get(&anchor).copied();
        self.by_sheet
            .get(&sheet)
            .into_iter()
            .flatten()
            .filter(move |(range, node)| {
                range.contains(target)
                    || (*node != anchor && spill.is_some_and(|spill| range.overlaps(&spill)))
            })
            .map(|(_, node)| (node.sheet, node.cell()))
    }

    /// an index over the reverse edges into `sheet` that answers
    /// [`Self::dependents_of`] without scanning every edge of the sheet.
    pub(crate) fn reader_index(&self, sheet: SheetId) -> ReaderIndex<'_> {
        let mut index = ReaderIndex {
            graph: self,
            sheet,
            cells: HashMap::new(),
            bands: HashMap::new(),
            tall: Vec::new(),
            tall_columns: HashMap::new(),
            tall_blocks: HashMap::new(),
            wide: Vec::new(),
        };
        for &(range, node) in self.by_sheet.get(&sheet).into_iter().flatten() {
            let (first, last) = (range.start.row / BAND_ROWS, range.end.row / BAND_ROWS);
            if range.start.row == range.end.row && range.start.col == range.end.col {
                let at = (range.start.row, range.start.col);
                index.cells.entry(at).or_default().push(node);
            } else if last - first < MAX_RANGE_BANDS {
                index.bands.entry(first).or_default().push((range, node));
            } else {
                let at = index.tall.len();
                index.tall.push((range, node));
                let (first, last) = (
                    range.start.col / BLOCK_COLUMNS,
                    range.end.col / BLOCK_COLUMNS,
                );
                if range.end.col - range.start.col < BLOCK_COLUMNS {
                    for col in range.start.col..=range.end.col {
                        index.tall_columns.entry(col).or_default().push(at);
                    }
                } else if last - first < MAX_TALL_BLOCKS {
                    for block in first..=last {
                        index.tall_blocks.entry(block).or_default().push(at);
                    }
                } else {
                    index.wide.push(at);
                }
            }
        }
        index
    }

    /// whether a cell is a (parseable) formula node.
    pub fn is_formula(&self, sheet: SheetId, cell: CellRef) -> bool {
        self.deps.contains_key(&NodeKey::new(sheet, cell))
    }

    /// every formula cell, in unspecified order.
    pub fn formula_cells(&self) -> impl Iterator<Item = (SheetId, CellRef)> + '_ {
        self.deps.keys().map(|k| (k.sheet, k.cell()))
    }

    /// the formula cells left unevaluated, in address order.
    pub fn unevaluated_cells(&self) -> Vec<UnevaluatedCell> {
        self.unevaluated
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .iter()
            .filter(|(key, _)| self.deps.contains_key(key))
            .map(|(key, gap)| UnevaluatedCell {
                sheet: key.sheet,
                cell: key.cell(),
                functions: gap.functions.clone(),
            })
            .collect()
    }

    /// forgets every cell marked unevaluated, as a build starts.
    pub fn clear_unevaluated(&self) {
        self.unevaluated
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clear();
    }

    /// marks cells unevaluated, for a graph built over values earlier recalcs
    /// left so.
    pub fn assume_unevaluated(&self, cells: impl IntoIterator<Item = UnevaluatedCell>) {
        let mut unevaluated = self
            .unevaluated
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        for cell in cells {
            unevaluated.insert(
                NodeKey::new(cell.sheet, cell.cell),
                Gap {
                    functions: cell.functions,
                    iterative: false,
                },
            );
        }
    }

    /// takes over what `other`, a graph over the same cells, holds as
    /// unevaluated.
    pub fn adopt_unevaluated(&self, other: &DepGraph) {
        let adopted = other
            .unevaluated
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        self.unevaluated
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .extend(adopted);
        self.adopt_answered(other);
    }

    pub(crate) fn adopt_answered(&self, other: &DepGraph) {
        let adopted = other
            .answered
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        self.answered
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .extend(adopted);
    }

    /// what a recalc wrote for `cell` when an unknown function reached it and
    /// it held no value of excel's, if it did.
    pub(crate) fn answered(&self, sheet: SheetId, cell: CellRef) -> Option<Answer> {
        self.answered
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .get(&NodeKey::new(sheet, cell))
            .cloned()
    }

    /// records what a recalc wrote for such a cell, or that it wrote nothing
    /// of the kind.
    pub(crate) fn set_answered(&self, sheet: SheetId, cell: CellRef, answer: Option<Answer>) {
        let mut answered = self.answered.lock().unwrap_or_else(|err| err.into_inner());
        let key = NodeKey::new(sheet, cell);
        match answer {
            Some(answer) => {
                answered.insert(key, answer);
            }
            None => {
                answered.remove(&key);
            }
        }
    }

    /// moves every answer as an edit moved its cell and rewrote its formula:
    /// `map` says where each goes and what its formula now reads, or `None`
    /// when the edit took it away.
    pub fn rebase_answered(
        &self,
        mut map: impl FnMut(SheetId, CellRef, &str) -> Option<(SheetId, CellRef, String)>,
    ) {
        let mut answered = self.answered.lock().unwrap_or_else(|err| err.into_inner());
        *answered = std::mem::take(&mut *answered)
            .into_iter()
            .filter_map(|(key, answer)| {
                let (sheet, cell, formula) = map(key.sheet, key.cell(), &answer.formula)?;
                let value = answer.value;
                Some((NodeKey::new(sheet, cell), Answer { formula, value }))
            })
            .collect();
    }

    /// a move wrote each `(sheet, from, to, formula)`: `to` holds `from`'s
    /// formula as `formula` now, and answers as `from` did or not at all. `from`
    /// keeps its answer, so undoing the move finds it. every answer is read
    /// before any is written, as a move's source and target may overlap.
    pub fn carry_answers(&self, moves: &[(SheetId, CellRef, CellRef, String)]) {
        let mut answered = self.answered.lock().unwrap_or_else(|err| err.into_inner());
        let carried: Vec<_> = moves
            .iter()
            .map(|(sheet, from, to, formula)| {
                let value = answered
                    .get(&NodeKey::new(*sheet, *from))
                    .map(|answer| answer.value.clone());
                (NodeKey::new(*sheet, *to), formula, value)
            })
            .collect();
        for (to, formula, value) in carried {
            match value {
                Some(value) => {
                    let formula = formula.clone();
                    answered.insert(to, Answer { formula, value });
                }
                None => {
                    answered.remove(&to);
                }
            }
        }
    }

    pub(crate) fn is_iterative_gap(&self, sheet: SheetId, cell: CellRef) -> bool {
        self.unevaluated
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .get(&NodeKey::new(sheet, cell))
            .is_some_and(|gap| gap.iterative)
    }

    /// the functions `cell` is held unevaluated with, if it is.
    pub(crate) fn unevaluated_functions(
        &self,
        sheet: SheetId,
        cell: CellRef,
    ) -> Option<Vec<String>> {
        self.unevaluated
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .get(&NodeKey::new(sheet, cell))
            .map(|gap| gap.functions.clone())
    }

    pub(crate) fn set_unevaluated(&self, sheet: SheetId, cell: CellRef, gap: Option<Gap>) {
        let mut unevaluated = self
            .unevaluated
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let key = NodeKey::new(sheet, cell);
        match gap {
            Some(gap) => {
                unevaluated.insert(key, gap);
            }
            None => {
                unevaluated.remove(&key);
            }
        }
    }

    /// every volatile formula cell, in unspecified order.
    pub fn volatile_cells(&self) -> impl Iterator<Item = (SheetId, CellRef)> + '_ {
        self.volatile.iter().map(|k| (k.sheet, k.cell()))
    }

    /// parsed asts shared with `engine::run_recalc` evaluation.
    pub(crate) fn asts(&self) -> &ParseCache {
        &self.asts
    }

    fn is_sheet_span(&self, owner: SheetId, first: &str, last: &str) -> bool {
        self.names.contains_key(&first.to_lowercase())
            && self.names.contains_key(&last.to_lowercase())
            && self.defined_name(owner, first).is_none()
    }

    fn parse_formula(&self, owner: SheetId, source: &str) -> Option<Arc<Expr>> {
        parse_cached(&self.asts, source, &|first, last| {
            self.is_sheet_span(owner, first, last)
        })
    }

    fn parse_definition(
        &self,
        asts: &ParseCache,
        owner: SheetId,
        defined: &DefinedName,
    ) -> Option<Arc<Expr>> {
        parse_definition_cached(asts, definition_source(defined), &|first, last| {
            self.is_sheet_span(owner, first, last)
        })
    }

    /// the node's parsed ast; `None` when the cell carries no (parseable)
    /// formula.
    pub(crate) fn ast(&self, sheet: SheetId, cell: CellRef) -> Option<Arc<Expr>> {
        self.deps
            .get(&NodeKey::new(sheet, cell))
            .map(|n| Arc::clone(&n.ast))
    }

    /// parse a formula and register its edges + volatility. no-op on parse error.
    fn install(&mut self, key: NodeKey, src: &str) {
        let Some(expr) = self.parse_formula(key.sheet, formula_source(src)) else {
            return;
        };
        let edges = self.resolve_edges(key, &expr);
        for (sid, range) in &edges {
            self.by_sheet.entry(*sid).or_default().push((*range, key));
        }
        if self.is_volatile(key.sheet, &expr) {
            self.volatile.insert(key);
        }
        self.deps.insert(key, NodeEntry { ast: expr, edges });
    }

    /// drop a node's edges from every index it appears in.
    fn uninstall(&mut self, key: NodeKey) {
        if let Some(entry) = self.deps.remove(&key) {
            for (sid, _) in &entry.edges {
                if let Some(list) = self.by_sheet.get_mut(sid) {
                    list.retain(|(_, node)| *node != key);
                }
            }
        }
        self.volatile.remove(&key);
        self.spills.remove(&key);
        if let Some(anchors) = self.spills_by_sheet.get_mut(&key.sheet) {
            anchors.retain(|(anchor, _)| *anchor != key);
        }
    }

    /// resolve refs to concrete sheet ids; unqualified refs bind to the owning
    /// sheet, unknown sheet names drop the edge.
    fn resolve_edges(&self, owner: NodeKey, expr: &Expr) -> Vec<(SheetId, CellRange)> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        self.add_references(owner.sheet, expr, &mut out, &mut seen);
        self.add_defined_name_references(owner, expr, &mut out, &mut seen);
        self.add_table_references(owner, expr, &mut out, &mut seen);
        out
    }

    /// edges for the structured references a formula reads, resolved against
    /// the workbook's tables; `#This Row` binds to the owning cell's row.
    fn add_table_references(
        &self,
        owner: NodeKey,
        expr: &Expr,
        out: &mut Vec<(SheetId, CellRange)>,
        seen: &mut HashSet<(SheetId, u32, u32, u32, u32)>,
    ) {
        let mut uses = Vec::new();
        push_table_uses(expr, &mut uses);
        for (name, spec) in uses {
            let Some(table) = self.tables.get(&name.to_lowercase()) else {
                continue;
            };
            let Ok(range) = table_rect(table, spec, Some(owner.cell())) else {
                continue;
            };
            let key = (
                table.sheet,
                range.start.row,
                range.start.col,
                range.end.row,
                range.end.col,
            );
            if seen.insert(key) {
                out.push((table.sheet, range));
            }
        }
    }

    fn add_references(
        &self,
        owner: SheetId,
        expr: &Expr,
        out: &mut Vec<(SheetId, CellRange)>,
        seen: &mut HashSet<(SheetId, u32, u32, u32, u32)>,
    ) {
        for (sheet, range) in references(expr) {
            let sid = match sheet {
                None => owner,
                Some(name) => match self.names.get(&name.to_lowercase()) {
                    Some(id) => *id,
                    None => continue,
                },
            };
            let key = (
                sid,
                range.start.row,
                range.start.col,
                range.end.row,
                range.end.col,
            );
            if seen.insert(key) {
                out.push((sid, range));
            }
        }
    }

    fn add_defined_name_references(
        &self,
        node: NodeKey,
        expr: &Expr,
        out: &mut Vec<(SheetId, CellRange)>,
        seen: &mut HashSet<(SheetId, u32, u32, u32, u32)>,
    ) {
        let mut pending = Vec::new();
        push_defined_name_uses(node.sheet, expr, &mut pending);
        let mut expanded = HashSet::new();
        while let Some((owner, scope, name)) = pending.pop() {
            let Some((lookup_sheet, defined)) = self.resolve_defined_name(owner, &scope, &name)
            else {
                continue;
            };
            let key = (lookup_sheet, name.to_ascii_lowercase());
            if !expanded.insert(key) {
                continue;
            }
            let definition_sheet = defined.local_sheet.unwrap_or(lookup_sheet);
            let Some(expression) = self.parse_definition(&self.asts, definition_sheet, defined)
            else {
                continue;
            };
            self.add_references(definition_sheet, &expression, out, seen);
            // a name's body reads structured references of its own
            self.add_table_references(node, &expression, out, seen);
            push_defined_name_uses(definition_sheet, &expression, &mut pending);
        }
    }

    fn resolve_defined_name<'a>(
        &'a self,
        owner: SheetId,
        scope: &Option<String>,
        name: &str,
    ) -> Option<(SheetId, &'a DefinedName)> {
        let (lookup_sheet, index) = self.defined_name_index(owner, scope, name)?;
        Some((lookup_sheet, &self.defined_names[index]))
    }

    /// what `Workbook::defined_name` finds among the names snapshot at build,
    /// through the index instead of a scan.
    pub(crate) fn defined_name(&self, sheet: SheetId, name: &str) -> Option<&DefinedName> {
        let normalized = name.to_ascii_lowercase();
        let index = self
            .defined_name_indices
            .get(&(Some(sheet), normalized.clone()))
            .or_else(|| self.defined_name_indices.get(&(None, normalized)))?;
        self.defined_names.get(*index)
    }

    /// whether the names snapshot at build are still `names`.
    pub(crate) fn names_match(&self, names: &[DefinedName]) -> bool {
        self.defined_names == names
    }

    /// the sheet a name's lookup resolves against, and the definition it binds.
    fn defined_name_index(
        &self,
        owner: SheetId,
        scope: &Option<String>,
        name: &str,
    ) -> Option<(SheetId, usize)> {
        let lookup_sheet = match scope {
            Some(scope) => *self.names.get(&scope.to_lowercase())?,
            None => owner,
        };
        let normalized = name.to_ascii_lowercase();
        let index = self
            .defined_name_indices
            .get(&(Some(lookup_sheet), normalized.clone()))
            .or_else(|| self.defined_name_indices.get(&(None, normalized)))?;
        Some((lookup_sheet, *index))
    }

    /// the uncomputable functions the formula at `cell` may call, directly or
    /// through a defined name, in any branch, sorted.
    pub(crate) fn uncomputable_calls_at(&self, sheet: SheetId, cell: CellRef) -> Vec<String> {
        self.deps
            .get(&NodeKey::new(sheet, cell))
            .map_or_else(Vec::new, |entry| self.uncomputable_calls(sheet, &entry.ast))
    }

    fn uncomputable_calls(&self, owner: SheetId, expr: &Expr) -> Vec<String> {
        let mut found = BTreeSet::new();
        let mut pending = Vec::new();
        push_uncomputable_calls(owner, expr, &mut found, &mut pending);
        let mut expanded = HashSet::new();
        while let Some((owner, scope, name)) = pending.pop() {
            let Some((lookup_sheet, defined)) = self.resolve_defined_name(owner, &scope, &name)
            else {
                continue;
            };
            if !expanded.insert((lookup_sheet, name.to_ascii_lowercase())) {
                continue;
            }
            let definition_sheet = defined.local_sheet.unwrap_or(lookup_sheet);
            let Some(expression) = self.parse_definition(&self.asts, definition_sheet, defined)
            else {
                continue;
            };
            push_uncomputable_calls(definition_sheet, &expression, &mut found, &mut pending);
        }
        found.into_iter().collect()
    }

    fn is_volatile(&self, owner: SheetId, expr: &Expr) -> bool {
        let mut pending = Vec::new();
        if push_volatile_name_uses(owner, expr, &mut pending) {
            return true;
        }
        let mut expanded = HashSet::new();
        while let Some((owner, scope, name)) = pending.pop() {
            let Some((lookup_sheet, defined)) = self.resolve_defined_name(owner, &scope, &name)
            else {
                continue;
            };
            let key = (lookup_sheet, name.to_ascii_lowercase());
            if !expanded.insert(key) {
                continue;
            }
            let definition_sheet = defined.local_sheet.unwrap_or(lookup_sheet);
            let Some(expression) = self.parse_definition(&self.asts, definition_sheet, defined)
            else {
                continue;
            };
            if push_volatile_name_uses(definition_sheet, &expression, &mut pending) {
                return true;
            }
        }
        false
    }
}

fn push_table_uses<'a>(expr: &'a Expr, uses: &mut Vec<(&'a str, &'a TableSpec)>) {
    let mut expressions = vec![expr];
    while let Some(expression) = expressions.pop() {
        match expression {
            Expr::TableRef { table, spec } => uses.push((table.as_str(), spec)),
            Expr::ArrayLiteral { values, .. } => expressions.extend(values),
            Expr::RangeJoin { start, end } => {
                expressions.push(end);
                expressions.push(start);
            }
            Expr::Unary { expr, .. } | Expr::Percent(expr) => expressions.push(expr),
            Expr::Binary { lhs, rhs, .. } => {
                expressions.push(rhs);
                expressions.push(lhs);
            }
            Expr::FuncCall { name, args, .. } => expressions.extend(
                args.iter()
                    .enumerate()
                    .rev()
                    .filter(|(index, arg)| !positional_argument(name, *index, arg))
                    .map(|(_, arg)| arg),
            ),
            _ => {}
        }
    }
}

type DefinedNameUse = (SheetId, Option<String>, String);

fn push_defined_name_uses(owner: SheetId, expr: &Expr, pending: &mut Vec<DefinedNameUse>) {
    let mut expressions = vec![expr];
    let mut uses = Vec::new();
    while let Some(expression) = expressions.pop() {
        match expression {
            Expr::Name { scope, name } => uses.push((owner, scope.clone(), name.clone())),
            Expr::Literal(_) => {}
            Expr::ArrayLiteral { values, .. } => expressions.extend(values),
            Expr::RangeJoin { start, end } => {
                expressions.push(end);
                expressions.push(start);
            }
            Expr::Unary { expr, .. } | Expr::Percent(expr) => expressions.push(expr),
            Expr::Binary { lhs, rhs, .. } => {
                expressions.push(rhs);
                expressions.push(lhs);
            }
            Expr::FuncCall { name, args, .. } => expressions.extend(
                args.iter()
                    .enumerate()
                    .rev()
                    .filter(|(index, arg)| !positional_argument(name, *index, arg))
                    .map(|(_, arg)| arg),
            ),
            Expr::Number(_)
            | Expr::Text(_)
            | Expr::Bool(_)
            | Expr::Error(_)
            | Expr::Ref { .. }
            | Expr::Range { .. }
            | Expr::TableRef { .. }
            | Expr::ColumnRange { .. }
            | Expr::RowRange { .. } => {}
        }
    }
    pending.extend(uses.into_iter().rev());
}

fn push_uncomputable_calls(
    owner: SheetId,
    expr: &Expr,
    found: &mut BTreeSet<String>,
    pending: &mut Vec<DefinedNameUse>,
) {
    let mut expressions = vec![expr];
    while let Some(expression) = expressions.pop() {
        match expression {
            Expr::FuncCall { name, func, args } => {
                if func.is_none()
                    && let Some(name) = crate::xlsx_calc::functions::unanswerable(name)
                {
                    found.insert(name);
                }
                expressions.extend(args);
            }
            Expr::Name { scope, name } => pending.push((owner, scope.clone(), name.clone())),
            Expr::ArrayLiteral { values, .. } => expressions.extend(values),
            Expr::RangeJoin { start, end } => {
                expressions.push(end);
                expressions.push(start);
            }
            Expr::Unary { expr, .. } | Expr::Percent(expr) => expressions.push(expr),
            Expr::Binary { lhs, rhs, .. } => {
                expressions.push(rhs);
                expressions.push(lhs);
            }
            Expr::Literal(_)
            | Expr::Number(_)
            | Expr::Text(_)
            | Expr::Bool(_)
            | Expr::Error(_)
            | Expr::Ref { .. }
            | Expr::Range { .. }
            | Expr::TableRef { .. }
            | Expr::ColumnRange { .. }
            | Expr::RowRange { .. } => {}
        }
    }
}

fn push_volatile_name_uses(owner: SheetId, expr: &Expr, pending: &mut Vec<DefinedNameUse>) -> bool {
    let mut expressions = vec![expr];
    let mut uses = Vec::new();
    while let Some(expression) = expressions.pop() {
        match expression {
            Expr::FuncCall { name, args, .. } => {
                let upper = crate::xlsx_calc::functions::bare_name(name).to_ascii_uppercase();
                if VOLATILE_FNS.contains(&upper.as_str())
                    || (upper == "OFFSET" && offset_target(args).is_none())
                {
                    return true;
                }
                expressions.extend(args.iter().rev());
            }
            Expr::Name { scope, name } => uses.push((owner, scope.clone(), name.clone())),
            Expr::Literal(_) => {}
            Expr::ArrayLiteral { values, .. } => expressions.extend(values),
            Expr::RangeJoin { start, end } => {
                // a span the source cannot bound would under-report, so the
                // formula recomputes every pass instead
                if range_join_span(start, end).is_none() {
                    return true;
                }
                expressions.push(end);
                expressions.push(start);
            }
            Expr::Unary { expr, .. } | Expr::Percent(expr) => expressions.push(expr),
            Expr::Binary { lhs, rhs, .. } => {
                expressions.push(rhs);
                expressions.push(lhs);
            }
            Expr::Number(_)
            | Expr::Text(_)
            | Expr::Bool(_)
            | Expr::Error(_)
            | Expr::Ref { .. }
            | Expr::Range { .. }
            | Expr::TableRef { .. }
            | Expr::ColumnRange { .. }
            | Expr::RowRange { .. } => {}
        }
    }
    pending.extend(uses.into_iter().rev());
    false
}


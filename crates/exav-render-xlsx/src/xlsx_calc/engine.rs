// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! recalc driver: given edited cells, re-evaluate exactly the formulas that
//! could have changed, in dependency order, and report what moved.

mod order;

use order::{Step, topo_order};

use std::borrow::Cow;
use std::cell::{Cell as Flag, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::xlsx_model::progress::tick as progress;
use crate::xlsx_model::{
    CellProvider, CellRange, CellRef, CellValue, ColId, DefinedName, ErrorValue, RowId, SheetId,
    Table, Workbook,
};

use crate::xlsx_calc::array::{Spill, charged_spill, evaluate_spill};
use crate::xlsx_calc::deps::reads_other_workbook;
use crate::xlsx_calc::eval::{
    EvalContext, EvaluationBudget, HeldCells, MAX_RECALCULATION_CELL_VISITS, evaluate_cell_formula,
};
use crate::xlsx_calc::graph::{Answer, DepGraph, Gap, ReaderIndex, UnevaluatedCell};

#[cfg(any())]
thread_local! {
    static EVALUATED_FORMULAS: std::cell::RefCell<Option<Vec<(SheetId, CellRef)>>> =
        const { std::cell::RefCell::new(None) };
}

/// the outcome of a recalc: cells whose displayed value changed, and cells
/// settled by cycle participation rather than by their own formula.
pub struct RecalcResult {
    pub changed: Vec<(SheetId, CellRef)>,
    pub cycle_cells: Vec<(SheetId, CellRef)>,
    pub limited_cells: Vec<(SheetId, CellRef)>,
    /// the recalculation's shared budget ran out, so formulas it refused kept
    /// their cached values or show `#NUM!` without one.
    pub budget_exhausted: bool,
    /// every formula cell the graph holds as unevaluated after this recalc,
    /// not only those it evaluated, in address order.
    pub unevaluated_cells: Vec<UnevaluatedCell>,
}

#[derive(Clone, Copy)]
struct RecalcContext {
    now_serial: Option<f64>,
    rand_seed: Option<u32>,
}

/// what every evaluation of one recalc or derivation shares besides its
/// budget.
#[derive(Clone, Copy)]
struct Scope<'g> {
    graph: &'g DepGraph,
    /// the graph again when its names are the workbook's, so evaluation looks
    /// names up there rather than scanning the workbook's table.
    name_index: Option<&'g DepGraph>,
    context: RecalcContext,
}

/// registers a function that parsing, building a workbook's authority and
/// recalculation call every few thousand units of work, so a host blocked on
/// a long one can report that it is alive.
pub use crate::xlsx_model::progress::set_hook as set_progress_hook;

/// normalized cell identity (avoids `$`-anchor `Hash`/`Eq` mismatches).
type Key = (SheetId, RowId, ColId);

fn key(sheet: SheetId, cell: CellRef) -> Key {
    (sheet, cell.row, cell.col)
}

fn cell_of(k: Key) -> CellRef {
    CellRef::new(k.1, k.2)
}

/// incremental recalc after `dirty_seeds` were edited: re-evaluates their
/// transitive dependents plus volatile cells, returns what moved.
pub fn recalc_after(
    wb: &mut Workbook,
    graph: &mut DepGraph,
    dirty_seeds: &[(SheetId, CellRef)],
    now_serial: Option<f64>,
) -> RecalcResult {
    recalc_after_with_seed(wb, graph, dirty_seeds, now_serial, None)
}

pub fn recalc_after_with_seed(
    wb: &mut Workbook,
    graph: &mut DepGraph,
    dirty_seeds: &[(SheetId, CellRef)],
    now_serial: Option<f64>,
    rand_seed: Option<u32>,
) -> RecalcResult {
    let context = RecalcContext {
        now_serial,
        rand_seed,
    };
    recalc_seeded(wb, graph, dirty_seeds, context, None)
}

/// [`recalc_after_with_seed`], also returning every formula cell it
/// re-evaluated, in address order: the cells its cycle and limited lists
/// speak for.
pub fn recalc_after_with_recomputed(
    wb: &mut Workbook,
    graph: &mut DepGraph,
    dirty_seeds: &[(SheetId, CellRef)],
    now_serial: Option<f64>,
    rand_seed: Option<u32>,
) -> (RecalcResult, Vec<(SheetId, CellRef)>) {
    let context = RecalcContext {
        now_serial,
        rand_seed,
    };
    let mut recomputed = HashSet::new();
    let result = recalc_seeded(wb, graph, dirty_seeds, context, Some(&mut recomputed));
    let mut recomputed: Vec<Key> = recomputed.into_iter().collect();
    recomputed.sort_unstable();
    let cells = recomputed.iter().map(|&k| (k.0, cell_of(k)));
    (result, cells.collect())
}

fn recalc_seeded(
    wb: &mut Workbook,
    graph: &mut DepGraph,
    dirty_seeds: &[(SheetId, CellRef)],
    context: RecalcContext,
    recomputed: Option<&mut HashSet<Key>>,
) -> RecalcResult {
    let recompute = collect_recompute(graph, dirty_seeds);
    let result = run_recalc(wb, graph, recompute, context, recomputed);
    graph.refresh_spills(wb);
    result
}

/// rebuild the graph from scratch and recalc every formula in dependency order.
pub fn rebuild_and_recalc_all(
    wb: &mut Workbook,
    now_serial: Option<f64>,
) -> (DepGraph, RecalcResult) {
    rebuild_and_recalc_all_with_seed(wb, now_serial, None)
}

pub fn rebuild_and_recalc_all_with_seed(
    wb: &mut Workbook,
    now_serial: Option<f64>,
    rand_seed: Option<u32>,
) -> (DepGraph, RecalcResult) {
    rebuild_and_recalc_all_after(wb, None, now_serial, rand_seed)
}

/// [`rebuild_and_recalc_all_with_seed`] for a workbook `previous` was the
/// graph of: a cell holding the engine's answer goes on answering.
pub fn rebuild_and_recalc_all_after(
    wb: &mut Workbook,
    previous: Option<&DepGraph>,
    now_serial: Option<f64>,
    rand_seed: Option<u32>,
) -> (DepGraph, RecalcResult) {
    let mut graph = match previous {
        Some(previous) => DepGraph::build_reusing(wb, previous),
        None => DepGraph::build(wb),
    };
    if let Some(previous) = previous {
        graph.adopt_answered(previous);
    }
    let recompute: HashSet<Key> = graph.formula_cells().map(|(s, c)| key(s, c)).collect();
    let context = RecalcContext {
        now_serial,
        rand_seed,
    };
    let result = run_recalc(wb, &graph, recompute, context, None);
    crate::xlsx_model::progress::pulse();
    graph.refresh_spills(wb);
    crate::xlsx_model::progress::pulse();
    (graph, result)
}

/// [`rebuild_and_recalc_all_after`] over `graph`, still current for `wb`, without rebuilding it.
pub fn recalc_all_kept(
    wb: &mut Workbook,
    graph: &mut DepGraph,
    now_serial: Option<f64>,
    rand_seed: Option<u32>,
) -> RecalcResult {
    graph.clear_unevaluated();
    graph.computed_with_currency_of(wb);
    graph.refresh_spills(wb);
    let recompute: HashSet<Key> = graph.formula_cells().map(|(s, c)| key(s, c)).collect();
    let context = RecalcContext {
        now_serial,
        rand_seed,
    };
    let result = run_recalc(wb, graph, recompute, context, None);
    crate::xlsx_model::progress::pulse();
    graph.refresh_spills(wb);
    crate::xlsx_model::progress::pulse();
    result
}

/// marks what a recalculation would leave unevaluated on a graph built over
/// values no recalculation over it produced, writing nothing: each formula
/// whose evaluation over the current values reaches an uncomputable or
/// unknown function, and every formula reading one or a cell its array result
/// would fill, through formulas the file stored no value for too, or reading
/// one through a reference it computes. other gaps of the engine show only
/// when a recalculation meets them. without a clock, a volatile formula counts
/// every uncomputable call it holds, since what it reaches may depend on the
/// date.
pub fn derive_unevaluated(
    wb: &Workbook,
    graph: &DepGraph,
    now_serial: Option<f64>,
    rand_seed: Option<u32>,
) {
    let mut derivation = Derivation::new(now_serial, rand_seed);
    while !derivation.advance(wb, graph, usize::MAX).done {}
}

/// [`derive_unevaluated`] in steps a host bounds, over a workbook and graph
/// that stay the same between them. however the work is sliced, it marks the
/// same cells: the slices spend the one budget of cell visits a one-shot
/// derivation would, in the same order.
pub struct Derivation {
    context: RecalcContext,
    /// what the budget of cell visits and text bytes has left, and whether it
    /// turned work away.
    budget: (u64, u64, bool),
    currency: Option<crate::xlsx_calc::coercion::CurrencyCoercion>,
    /// whether the graph's names are the workbook's, and whether one of them
    /// may call an uncomputable function; known once the first step runs.
    names: Option<(bool, bool)>,
    phase: Phase,
    found: HashMap<Key, Vec<String>>,
    reaches: HashMap<Key, Option<CellRange>>,
    worklist: Vec<Key>,
    expanded: HashSet<Key>,
    spill_readers: HashMap<Key, Vec<(SheetId, CellRef)>>,
    /// the volatile formulas, in address order: the ones that may read cells
    /// through references they compute.
    dynamic: Vec<Key>,
}

enum Phase {
    /// scanning each sheet's formulas after the last one scanned for those
    /// whose own evaluation reaches an uncomputable call.
    Sources {
        sheet: usize,
        after: Option<CellRef>,
    },
    /// passing what is found on to the readers the graph knows.
    Spread,
    /// evaluating the volatile formulas not found yet against what is; one
    /// that reads a found cell is found and spreads in turn.
    Dynamic {
        next: usize,
        added: bool,
    },
    Done,
}

/// what one [`Derivation::advance`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DerivationStep {
    /// the derivation finished and marked the graph.
    pub done: bool,
    /// the steps it took: each looks at one cell, evaluates one formula or
    /// passes one found cell on to its readers, within the per-formula and
    /// per-derivation budgets of cell visits a recalculation has.
    pub work: usize,
}

impl Derivation {
    pub fn new(now_serial: Option<f64>, rand_seed: Option<u32>) -> Self {
        Self {
            context: RecalcContext {
                now_serial,
                rand_seed,
            },
            budget: EvaluationBudget::new(MAX_RECALCULATION_CELL_VISITS).left(),
            currency: None,
            names: None,
            phase: Phase::Sources {
                sheet: 0,
                after: None,
            },
            found: HashMap::new(),
            reaches: HashMap::new(),
            worklist: Vec::new(),
            expanded: HashSet::new(),
            spill_readers: HashMap::new(),
            dynamic: Vec::new(),
        }
    }

    /// runs up to `max_work` steps, at least one, or until the derivation is
    /// done.
    pub fn advance(&mut self, wb: &Workbook, graph: &DepGraph, max_work: usize) -> DerivationStep {
        let (matches, _) = *self.names.get_or_insert_with(|| {
            (
                graph.names_match(&wb.defined_names),
                wb.defined_names
                    .iter()
                    .any(|defined| crate::xlsx_calc::functions::may_call_uncomputable(&defined.formula)),
            )
        });
        let scope = Scope {
            graph,
            name_index: matches.then_some(graph),
            context: self.context,
        };
        let (cells, text, refused) = self.budget;
        let mut budget = EvaluationBudget::resumed(cells, text, refused);
        budget.currency_coercion = self
            .currency
            .get_or_insert_with(|| crate::xlsx_calc::coercion::CurrencyCoercion::from_workbook(wb))
            .clone();
        let budget = Rc::new(budget);
        let mut readers = Readers::new(graph);
        let mut work = 0usize;
        while !matches!(self.phase, Phase::Done) && (work == 0 || work < max_work) {
            self.step(wb, scope, &budget, &mut readers);
            work += 1;
        }
        self.budget = budget.left();
        let done = matches!(self.phase, Phase::Done);
        if done {
            graph.assume_unevaluated(
                std::mem::take(&mut self.found)
                    .into_iter()
                    .filter(|&(at, _)| graph.is_formula(at.0, cell_of(at)))
                    .map(|(at, functions)| UnevaluatedCell {
                        sheet: at.0,
                        cell: cell_of(at),
                        functions,
                    }),
            );
        }
        DerivationStep { done, work }
    }

    /// one step of the derivation.
    fn step(
        &mut self,
        wb: &Workbook,
        scope: Scope<'_>,
        budget: &Rc<EvaluationBudget>,
        readers: &mut Readers<'_>,
    ) {
        match self.phase {
            Phase::Sources { sheet, after } => self.scan(wb, scope, budget, sheet, after),
            Phase::Spread => self.spread(wb, scope, budget, readers),
            Phase::Dynamic { next, added } => self.revisit(wb, scope, budget, next, added),
            Phase::Done => {}
        }
    }

    /// looks at the cell on `sheet` after `after`: a volatile formula joins
    /// [`Derivation::dynamic`], and one that may call an uncomputable function
    /// is evaluated.
    fn scan(
        &mut self,
        wb: &Workbook,
        scope: Scope<'_>,
        budget: &Rc<EvaluationBudget>,
        sheet: usize,
        after: Option<CellRef>,
    ) {
        let graph = scope.graph;
        let Some(cells) = wb.sheets.get(sheet) else {
            self.phase = Phase::Spread;
            return;
        };
        let start = after.map_or(CellRef::new(0, 0), |at| {
            CellRef::new(at.row, at.col.saturating_add(1))
        });
        let row = cells.cells_in_range(CellRange::new(start, CellRef::new(start.row, ColId::MAX)));
        let later = cells.cells_in_range(CellRange::new(
            CellRef::new(start.row.saturating_add(1), 0),
            CellRef::new(RowId::MAX, ColId::MAX),
        ));
        let Some((at, cell)) = row.chain(later).find(|&(at, _)| Some(at) != after) else {
            self.phase = Phase::Sources {
                sheet: sheet + 1,
                after: None,
            };
            return;
        };
        self.phase = Phase::Sources {
            sheet,
            after: Some(at),
        };
        let id = SheetId(sheet as u32);
        if cell.formula.is_none() || !graph.is_formula(id, at) {
            return;
        }
        let u = key(id, at);
        if graph.is_volatile_cell(id, at) {
            self.dynamic.push(u);
        }
        let names_may_call = self.names.is_some_and(|(_, may_call)| may_call);
        let may_call = cell
            .formula
            .as_deref()
            .is_some_and(crate::xlsx_calc::functions::may_call_uncomputable);
        if !(may_call || names_may_call) || graph.uncomputable_calls_at(id, at).is_empty() {
            return;
        }
        budget.begin_spill_round();
        let evaluated = eval_node(wb, u, scope, Rc::clone(budget), None);
        if let Some(functions) = evaluated.gap.filter(|functions| !functions.is_empty()) {
            self.reaches.insert(u, evaluated.reach);
            self.found.insert(u, functions);
            self.worklist.push(u);
        }
    }

    /// passes one found cell's functions on to its readers, and to the
    /// readers of the cells its array result would fill.
    fn spread(
        &mut self,
        wb: &Workbook,
        scope: Scope<'_>,
        budget: &Rc<EvaluationBudget>,
        readers: &mut Readers<'_>,
    ) {
        let graph = scope.graph;
        let Some(at) = self.worklist.pop() else {
            self.phase = if self.found.is_empty() || self.dynamic.is_empty() {
                Phase::Done
            } else {
                Phase::Dynamic {
                    next: 0,
                    added: false,
                }
            };
            return;
        };
        if !self.expanded.insert(at) && !budget.consume(1) {
            return;
        }
        progress();
        let functions = self.found.get(&at).cloned().unwrap_or_default();
        let mut dependents = Vec::new();
        readers.dependents_of(at, &mut dependents);
        let reaches = &mut self.reaches;
        let filled = self.spill_readers.entry(at).or_insert_with(|| {
            budget.begin_spill_round();
            reaches
                .remove(&at)
                .unwrap_or_else(|| would_fill(wb, at, scope, budget))
                .filter(|range| {
                    range.start != range.end && graph.spill_of(at.0, cell_of(at)) != Some(*range)
                })
                .map(|range| {
                    graph
                        .readers_of_range(at.0, range)
                        .filter(|&(sheet, cell)| key(sheet, cell) != at)
                        .collect()
                })
                .unwrap_or_default()
        });
        dependents.extend(filled.iter().copied());
        for (sheet, cell) in dependents {
            let reader = key(sheet, cell);
            let inherited = self.found.entry(reader).or_default();
            let known = inherited.len();
            inherited.extend(functions.iter().cloned());
            inherited.sort_unstable();
            inherited.dedup();
            if inherited.len() != known {
                self.worklist.push(reader);
            }
        }
    }

    /// evaluates the next volatile formula not found yet, watching what it
    /// reads; after the last, spreads what this pass found and starts another
    /// pass, until one finds nothing or the budget runs out.
    fn revisit(
        &mut self,
        wb: &Workbook,
        scope: Scope<'_>,
        budget: &Rc<EvaluationBudget>,
        next: usize,
        added: bool,
    ) {
        let Some(&u) = self.dynamic.get(next) else {
            self.phase = if added { Phase::Spread } else { Phase::Done };
            return;
        };
        self.phase = Phase::Dynamic {
            next: next + 1,
            added,
        };
        if self.found.contains_key(&u) {
            return;
        }
        if !budget.consume(1) {
            self.phase = Phase::Done;
            return;
        }
        budget.begin_spill_round();
        let watch = DerivedWatch {
            graph: scope.graph,
            found: &self.found,
        };
        let evaluated = eval_node(wb, u, scope, Rc::clone(budget), Some(&watch));
        if let Some(functions) = evaluated.gap.filter(|functions| !functions.is_empty()) {
            self.reaches.insert(u, evaluated.reach);
            self.found.insert(u, functions);
            self.worklist.push(u);
            self.phase = Phase::Dynamic {
                next: next + 1,
                added: true,
            };
        }
    }
}

/// what a derivation has found so far, as a formula reading through a
/// reference it computes sees it.
struct DerivedWatch<'w> {
    graph: &'w DepGraph,
    found: &'w HashMap<Key, Vec<String>>,
}

impl HeldCells for DerivedWatch<'_> {
    fn held(&self, sheet: SheetId, at: CellRef) -> Option<Vec<String>> {
        let mut functions = Vec::new();
        for source in holders(self.graph, sheet, at) {
            if let Some(found) = self.found.get(&source) {
                functions.extend(found.iter().cloned());
            }
        }
        functions.sort_unstable();
        functions.dedup();
        (!functions.is_empty()).then_some(functions)
    }
}

/// the formulas whose value a read of the cell at `at` takes: its own, and
/// any array formula the graph knows to spill over it.
fn holders(graph: &DepGraph, sheet: SheetId, at: CellRef) -> impl Iterator<Item = Key> + '_ {
    let spilled = graph
        .spill_sources(sheet, CellRange::new(at, at))
        .filter(move |&(_, anchor)| anchor != at)
        .map(|(sheet, anchor)| key(sheet, anchor));
    std::iter::once(key(sheet, at)).chain(spilled)
}

/// the rectangle an array formula's result would fill over the current
/// values, when `at` anchors one and the budget pays for finding out.
fn would_fill(
    wb: &Workbook,
    at: Key,
    scope: Scope<'_>,
    budget: &Rc<EvaluationBudget>,
) -> Option<CellRange> {
    wb.sheet(at.0)?.array_formula(cell_of(at))?;
    let evaluated = eval_node(wb, at, scope, Rc::clone(budget), None);
    match evaluated.value {
        Some(NodeValue::Spill(spill)) => Some(spill.range),
        _ => evaluated.reach,
    }
}

/// formula cells to re-evaluate: transitive dependents of the seeds, plus
/// volatile cells and their dependents.
fn collect_recompute(graph: &DepGraph, seeds: &[(SheetId, CellRef)]) -> HashSet<Key> {
    let mut recompute: HashSet<Key> = HashSet::new();
    let mut worklist: Vec<Key> = Vec::new();

    for &(sheet, cell) in seeds {
        let k = key(sheet, cell);
        worklist.push(k);
        if graph.is_formula(sheet, cell) {
            recompute.insert(k);
        }
    }
    for (sheet, cell) in graph.volatile_cells() {
        let k = key(sheet, cell);
        recompute.insert(k);
        worklist.push(k);
    }

    let mut expanded: HashSet<Key> = HashSet::new();
    let mut readers = Readers::new(graph);
    let mut found = Vec::new();
    while let Some(k) = worklist.pop() {
        if !expanded.insert(k) {
            continue;
        }
        progress();
        readers.dependents_of(k, &mut found);
        for (ds, dc) in found.drain(..) {
            let dk = key(ds, dc);
            recompute.insert(dk);
            worklist.push(dk);
        }
    }
    recompute
}

/// lookups a walk makes into one sheet by scanning its edges before it
/// indexes that sheet.
const SCANNED_LOOKUPS: usize = 16;

/// the readers of a cell for a walk through the graph: a scan per lookup for
/// short walks, and one [`ReaderIndex`] per sheet the walk keeps returning to,
/// so a chain of `n` formulas costs `O(n + edges)` rather than `O(n * edges)`.
struct Readers<'g> {
    graph: &'g DepGraph,
    sheets: HashMap<SheetId, SheetReaders<'g>>,
}

enum SheetReaders<'g> {
    Scanned(usize),
    Indexed(Box<ReaderIndex<'g>>),
}

impl<'g> Readers<'g> {
    fn new(graph: &'g DepGraph) -> Self {
        Self {
            graph,
            sheets: HashMap::new(),
        }
    }

    fn dependents_of(&mut self, k: Key, out: &mut Vec<(SheetId, CellRef)>) {
        let readers = self.sheets.entry(k.0).or_insert(SheetReaders::Scanned(0));
        if let SheetReaders::Scanned(lookups) = readers {
            *lookups += 1;
            if *lookups > SCANNED_LOOKUPS {
                *readers = SheetReaders::Indexed(Box::new(self.graph.reader_index(k.0)));
            }
        }
        match readers {
            SheetReaders::Indexed(index) => index.dependents_of(cell_of(k), out),
            SheetReaders::Scanned(_) => out.extend(self.graph.dependents_of(k.0, cell_of(k))),
        }
    }
}

/// a spilled rectangle that grows or shrinks uncovers cells whose readers were
/// not in the recompute set, so each round seeds the next. bounded so no
/// workbook can loop here.
const MAX_SPILL_ROUNDS: usize = 4;

/// topologically order `recompute` and evaluate it, writing changed values into
/// `wb`. cells caught in a cycle are settled and reported separately. every
/// cell a round takes up joins `recomputed`. an array formula an uncomputable
/// call left unevaluated runs again, so the formulas reading the cells its
/// result would newly fill learn of the call.
fn run_recalc(
    wb: &mut Workbook,
    graph: &DepGraph,
    recompute: HashSet<Key>,
    context: RecalcContext,
    recomputed: Option<&mut HashSet<Key>>,
) -> RecalcResult {
    let mut budget = EvaluationBudget::new(MAX_RECALCULATION_CELL_VISITS);
    budget.currency_coercion = crate::xlsx_calc::coercion::CurrencyCoercion::from_workbook(wb);
    run_recalc_with_budget(wb, graph, recompute, context, recomputed, Rc::new(budget))
}

fn run_recalc_with_budget(
    wb: &mut Workbook,
    graph: &DepGraph,
    mut recompute: HashSet<Key>,
    context: RecalcContext,
    mut recomputed: Option<&mut HashSet<Key>>,
    budget: Rc<EvaluationBudget>,
) -> RecalcResult {
    {
        let mut previous = graph
            .currency_coercion
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        // every builder records the evidence it was built over; a graph that
        // recorded none takes the current evidence as the one its values
        // were computed with
        if previous
            .as_ref()
            .is_some_and(|previous| *previous != budget.currency_coercion)
        {
            recompute.extend(graph.formula_cells().map(|(sheet, cell)| key(sheet, cell)));
        }
        *previous = Some(budget.currency_coercion.clone());
    }
    let mut pass = Pass {
        graph,
        name_index: graph.names_match(&wb.defined_names).then_some(graph),
        context,
        budget,
        changed: Vec::new(),
        cycle_cells: Vec::new(),
        limited_cells: Vec::new(),
        spilled: Vec::new(),
        readers: Readers::new(graph),
        inherited: HashMap::new(),
        answered_reads: HashMap::new(),
        replaced: HashMap::new(),
        rerun: Vec::new(),
        early: HashMap::new(),
        watching: false,
        unwatched: Vec::new(),
    };
    let mut pending = recompute;
    let mut anchors = Vec::new();
    for cell in graph.unevaluated_cells() {
        let at = key(cell.sheet, cell.cell);
        pass.watching |= !cell.functions.is_empty();
        if pending.contains(&at) || cell.functions.is_empty() {
            continue;
        }
        let anchor = wb
            .sheet(cell.sheet)
            .is_some_and(|sheet| sheet.array_formula(cell.cell).is_some());
        if anchor {
            anchors.push(at);
        } else {
            pass.taint_readers(at, &cell.functions, false);
        }
    }
    pending.extend(anchors);

    for round in 0..MAX_SPILL_ROUNDS {
        if round > 0 {
            pass.budget.begin_spill_round();
        }
        if let Some(recomputed) = &mut recomputed {
            recomputed.extend(pending.iter().copied());
        }
        *pass.budget.pending_formulas.borrow_mut() =
            pending.iter().map(|&u| (u.0, cell_of(u))).collect();
        for step in topo_order(graph, &pending) {
            match step {
                Step::Cell(u) => {
                    pass.evaluate(wb, u);
                    pass.budget
                        .pending_formulas
                        .borrow_mut()
                        .remove(&(u.0, cell_of(u)));
                }
                Step::Component(members) => {
                    pass.settle(wb, &members);
                    for u in members {
                        pass.budget
                            .pending_formulas
                            .borrow_mut()
                            .remove(&(u.0, cell_of(u)));
                    }
                }
            }
        }
        if pass.spilled.is_empty() && pass.rerun.is_empty() {
            break;
        }
        let rerun = std::mem::take(&mut pass.rerun);
        let mut seeds = std::mem::take(&mut pass.spilled);
        seeds.extend(rerun.iter().map(|&u| (u.0, cell_of(u))));
        pending = dependents_closure(graph, &seeds);
        pending.extend(rerun);
        if pending.is_empty() {
            break;
        }
    }

    let budget_exhausted = pass.budget.refused();
    let Pass {
        mut changed,
        mut cycle_cells,
        limited_cells,
        ..
    } = pass;
    changed.sort_by(sort_key);
    changed.dedup();
    cycle_cells.sort_by(sort_key);
    cycle_cells.dedup();
    RecalcResult {
        changed,
        cycle_cells,
        limited_cells,
        budget_exhausted,
        unevaluated_cells: graph.unevaluated_cells(),
    }
}

/// formula cells that transitively read any of `seeds`.
fn dependents_closure(graph: &DepGraph, seeds: &[(SheetId, CellRef)]) -> HashSet<Key> {
    let mut found: HashSet<Key> = HashSet::new();
    let mut expanded: HashSet<Key> = HashSet::new();
    let mut worklist: Vec<Key> = seeds.iter().map(|&(s, c)| key(s, c)).collect();
    let mut readers = Readers::new(graph);
    let mut dependents = Vec::new();
    while let Some(node) = worklist.pop() {
        if !expanded.insert(node) {
            continue;
        }
        progress();
        readers.dependents_of(node, &mut dependents);
        for (sheet, cell) in dependents.drain(..) {
            let dependent = key(sheet, cell);
            if found.insert(dependent) {
                worklist.push(dependent);
            }
        }
    }
    found
}

#[cfg(any())]
thread_local! {
    /// seeks retiring spilled cells took, so a test can see the search skip
    /// the empty positions of a rectangle.
    static RETIREMENT_SEEKS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// formula evaluations a recalc ran, the ones it discarded included.
    static FORMULA_EVALUATIONS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// waits settling components registered, plus the members their search
    /// for cycles of waits visited.
    static SCHEDULER_STEPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// reads settling components made, and the spilled rectangles those reads
    /// were compared against.
    static SETTLING_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static SPILL_CHECKS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// what a formula node produced: one value, or a rectangle an array formula
/// fills from its anchor.
enum NodeValue {
    Scalar(CellValue),
    Spill(Spill),
    /// an array formula the budget refused: its anchor shows `#NUM!`, and its
    /// rectangle keeps the extent and the cells it had.
    Refused,
}

/// one recalc: the budget its evaluations share and what they found.
struct Pass<'g> {
    graph: &'g DepGraph,
    /// the graph again when its names are the workbook's, so evaluation looks
    /// names up there rather than scanning the workbook's table.
    name_index: Option<&'g DepGraph>,
    context: RecalcContext,
    budget: Rc<EvaluationBudget>,
    changed: Vec<(SheetId, CellRef)>,
    cycle_cells: Vec<(SheetId, CellRef)>,
    limited_cells: Vec<(SheetId, CellRef)>,
    /// spilled cells whose value moved; the next round runs their readers.
    spilled: Vec<(SheetId, CellRef)>,
    readers: Readers<'g>,
    /// formulas reading a cell an uncomputable function left unevaluated,
    /// with those functions.
    inherited: HashMap<Key, Vec<String>>,
    /// formulas reading a cell an unknown function reached that holds the
    /// engine's answer rather than a value of excel's, with those functions:
    /// what they compute from it stands, and they are listed.
    answered_reads: HashMap<Key, Vec<String>>,
    /// what writes no gap reached replaced, by formula, as it was before this
    /// recalc: a later round that finds a gap reaching the formula puts it
    /// back. one entry per cell written, whatever the rounds.
    replaced: HashMap<Key, Replaced>,
    /// formulas reading cells an array result an uncomputable call kept from
    /// being written would newly fill, or reading through a computed
    /// reference a formula this round had not settled yet; the next round
    /// runs them again, so they learn what keeps those cells.
    rerun: Vec<Key>,
    /// by formula not yet evaluated this round, each formula that read it
    /// through a computed reference, with what the formula was held for then.
    early: HashMap<Key, HashMap<Key, Option<Vec<String>>>>,
    /// whether an uncomputable call holds any cell yet, so formulas reading
    /// through computed references watch their reads; until one does, they
    /// read as every formula does.
    watching: bool,
    /// the formulas reading through computed references this recalc
    /// evaluated before it watched; they run again once it does.
    unwatched: Vec<Key>,
}

/// what a formula the graph cannot know the reads of finds during a recalc:
/// the cells the graph holds unevaluated so far. it notes each formula it
/// reads before this round evaluated it, so the reader runs again should the
/// formula settle held otherwise.
struct RecalcWatch<'w> {
    graph: &'w DepGraph,
    budget: &'w EvaluationBudget,
    reader: Key,
    early: RefCell<Vec<(Key, Option<Vec<String>>)>>,
    /// the functions behind the engine's answers the reader read.
    answered: RefCell<Vec<String>>,
}

impl<'w> RecalcWatch<'w> {
    /// a watch for `reader` when the graph cannot know what it reads, a
    /// volatile formula: `INDIRECT`, a computed `OFFSET`, or one using them.
    fn over(graph: &'w DepGraph, budget: &'w EvaluationBudget, reader: Key) -> Option<Self> {
        graph
            .is_volatile_cell(reader.0, cell_of(reader))
            .then(|| Self {
                graph,
                budget,
                reader,
                early: RefCell::new(Vec::new()),
                answered: RefCell::new(Vec::new()),
            })
    }
}

impl HeldCells for RecalcWatch<'_> {
    fn held(&self, sheet: SheetId, at: CellRef) -> Option<Vec<String>> {
        let mut functions = Vec::new();
        for source in holders(self.graph, sheet, at) {
            let held = self
                .graph
                .unevaluated_functions(source.0, cell_of(source))
                .filter(|functions| !functions.is_empty());
            if source != self.reader
                && self
                    .budget
                    .pending_formulas
                    .borrow()
                    .contains(&(source.0, cell_of(source)))
            {
                self.early.borrow_mut().push((source, held.clone()));
            }
            if self.graph.answered(source.0, cell_of(source)).is_some() {
                self.answered
                    .borrow_mut()
                    .extend(held.into_iter().flatten());
            } else {
                functions.extend(held.into_iter().flatten());
            }
        }
        functions.sort_unstable();
        functions.dedup();
        (!functions.is_empty()).then_some(functions)
    }
}

/// what one formula's writes replaced: each cell's previous value, and the
/// rectangle an array formula recorded before.
struct Replaced {
    cells: HashMap<Key, CellValue>,
    range: Option<CellRange>,
}

/// what evaluating one formula node produced.
struct Evaluated {
    /// `None` keeps the cached value.
    value: Option<NodeValue>,
    /// the shared budget ran out during the evaluation.
    limited: bool,
    /// the uncomputable and unknown functions called, when an engine gap
    /// reached the result.
    gap: Option<Vec<String>>,
    /// the rectangle an array result would fill, when an uncomputable call
    /// kept it from being written.
    reach: Option<CellRange>,
}

impl<'g> Pass<'g> {
    /// evaluate a formula no cycle of the range graph passes through.
    fn evaluate(&mut self, wb: &mut Workbook, u: Key) {
        #[cfg(any())]
        FORMULA_EVALUATIONS.with(|count| count.set(count.get() + 1));
        progress();
        let authored = self.authored(wb, u);
        let budget = Rc::clone(&self.budget);
        let watch = self.watch(&budget, u);
        let evaluated = eval_node_with(
            wb,
            wb,
            u,
            authored,
            self.scope(),
            Rc::clone(&budget),
            watch.as_ref().map(|watch| watch as &dyn HeldCells),
        );
        self.note_early(watch);
        self.write(wb, u, evaluated, false);
    }

    /// the watch over what `u` reads, when it reads through computed
    /// references and an uncomputable call holds some cell.
    fn watch<'w>(&mut self, budget: &'w EvaluationBudget, u: Key) -> Option<RecalcWatch<'w>>
    where
        'g: 'w,
    {
        let watch = RecalcWatch::over(self.graph, budget, u)?;
        if self.watching {
            return Some(watch);
        }
        self.unwatched.push(u);
        None
    }

    /// keeps what `watch` saw of formulas this round had not evaluated yet.
    fn note_early(&mut self, watch: Option<RecalcWatch<'_>>) {
        let Some(watch) = watch else {
            return;
        };
        let reader = watch.reader;
        for (source, held) in watch.early.into_inner() {
            self.early
                .entry(source)
                .or_default()
                .entry(reader)
                .or_insert(held);
        }
        let answered = watch.answered.into_inner();
        if !answered.is_empty() {
            note_functions(self.answered_reads.entry(reader).or_default(), &answered);
        }
    }

    /// `u` settled, held for `held`: each formula that read it through a
    /// computed reference before, when it was held otherwise, runs again.
    fn release_early(&mut self, u: Key, held: Option<&[String]>) {
        let Some(readers) = self.early.remove(&u) else {
            return;
        };
        let before = self.rerun.len();
        for (reader, seen) in readers {
            if seen.as_deref() != held {
                self.rerun.push(reader);
            }
        }
        if self.rerun.len() != before {
            self.budget.schedule_spill_round();
        }
    }

    fn scope(&self) -> Scope<'g> {
        Scope {
            graph: self.graph,
            name_index: self.name_index,
            context: self.context,
        }
    }

    /// the rectangle an array formula at `u` recorded before this recalc,
    /// whatever an earlier round wrote since.
    fn authored(&self, wb: &Workbook, u: Key) -> Option<CellRange> {
        match self.replaced.get(&u) {
            Some(replaced) => replaced.range,
            None => wb.sheet(u.0)?.array_formula(cell_of(u)),
        }
    }

    /// passes a cell's uncomputable functions on to the formulas that read it.
    /// a gap of this engine alone passes nothing: what excel saved for the
    /// cell is its value, so its readers recalculate from that. `answered`
    /// says the cell holds the engine's answer: nothing of excel's rests on
    /// it, so its readers recalculate from that too, and are listed.
    fn taint_readers(&mut self, u: Key, functions: &[String], answered: bool) {
        if functions.is_empty() {
            return;
        }
        let mut readers = Vec::new();
        self.readers.dependents_of(u, &mut readers);
        let tainted = match answered {
            true => &mut self.answered_reads,
            false => &mut self.inherited,
        };
        for (sheet, cell) in readers {
            note_functions(tainted.entry(key(sheet, cell)).or_default(), functions);
        }
    }

    /// passes an anchor's uncomputable functions on to the formulas reading
    /// the cells its result would fill, when the graph does not know that
    /// rectangle, and runs them again in the next round.
    fn taint_spill_readers(
        &mut self,
        u: Key,
        range: CellRange,
        functions: &[String],
        answered: bool,
    ) {
        let graph = self.graph;
        if functions.is_empty()
            || range.start == range.end
            || graph.spill_of(u.0, cell_of(u)) == Some(range)
        {
            return;
        }
        for (sheet, cell) in graph.readers_of_range(u.0, range) {
            let reader = key(sheet, cell);
            if reader == u {
                continue;
            }
            let tainted = match answered {
                true => &mut self.answered_reads,
                false => &mut self.inherited,
            };
            note_functions(tainted.entry(reader).or_default(), functions);
            self.rerun.push(reader);
        }
        if !self.rerun.is_empty() {
            self.budget.schedule_spill_round();
        }
    }

    /// show an array formula the budget refused: an uncached anchor shows
    /// `#NUM!`, and a cached one, like the rest of its rectangle, keeps what
    /// it had.
    fn refuse(&mut self, wb: &mut Workbook, u: Key, log: Option<&mut Vec<(Key, CellValue)>>) {
        let refused = CellValue::Error {
            value: ErrorValue::Num,
        };
        if matches!(wb.value_cow(u.0, cell_of(u)).as_ref(), CellValue::Empty)
            && write_if_changed(wb, u, refused, &self.budget)
        {
            self.changed.push((u.0, cell_of(u)));
            if let Some(log) = log {
                log.push((u, CellValue::Empty));
            }
        }
    }

    /// puts back what an earlier evaluation of `u` replaced, as it was.
    fn restore(&mut self, wb: &mut Workbook, u: Key, replaced: Replaced) {
        let Some(sheet) = wb.sheet_mut(u.0) else {
            return;
        };
        for (at, value) in replaced.cells {
            self.budget.invalidate_criteria_cell(at.0, cell_of(at));
            sheet.set_calculated_value(cell_of(at), value);
            self.changed.push((at.0, cell_of(at)));
            if at != u {
                self.spilled.push((at.0, cell_of(at)));
            }
        }
        match replaced.range {
            Some(range) => sheet.set_array_formula(cell_of(u), range),
            None => sheet.clear_array_formula(cell_of(u)),
        }
        if !self.spilled.is_empty() {
            self.budget.schedule_spill_round();
        }
    }

    /// settle the members of one component of the range graph by what they
    /// actually read. a member that reads another before it settles waits on
    /// it: that one runs next, and the waiting member runs again once it has
    /// settled. the members waiting form one chain, so a member that reads
    /// one on the chain closes a cycle of reads: the members from that one on
    /// are circular and settle at `circular_value`, and the member waiting on
    /// the first of them runs again with that value. a cycle one of whose
    /// members holds or reached an uncomputable call settles at nothing: what
    /// it would settle at hangs on values no engine computes, so every member
    /// keeps what it holds and is listed with the calls. iterative cycles also
    /// keep their values and are listed as unevaluated.
    fn settle(&mut self, wb: &mut Workbook, members: &[Key]) {
        self.budget.set_settling(true);
        let ids: HashMap<Key, usize> = members.iter().enumerate().map(|(id, &u)| (u, id)).collect();
        let spills = Spills::new(wb, members);
        let mut reached: Vec<Vec<String>> = vec![Vec::new(); members.len()];
        let mut settled = vec![false; members.len()];
        let mut on_chain: Vec<Option<usize>> = vec![None; members.len()];
        let mut chain: Vec<usize> = Vec::new();
        for start in 0..members.len() {
            if settled[start] {
                continue;
            }
            on_chain[start] = Some(0);
            chain.push(start);
            while let Some(&id) = chain.last() {
                let u = members[id];
                let log = ReadLog {
                    inner: wb,
                    ids: &ids,
                    spills: &spills,
                    settled: &settled,
                    first: Flag::new(None),
                };
                #[cfg(any())]
                FORMULA_EVALUATIONS.with(|count| count.set(count.get() + 1));
                progress();
                let budget = Rc::clone(&self.budget);
                let watch = self.watch(&budget, u);
                let evaluated = eval_node_with(
                    &log,
                    wb,
                    u,
                    self.authored(wb, u),
                    self.scope(),
                    Rc::clone(&budget),
                    watch.as_ref().map(|watch| watch as &dyn HeldCells),
                );
                let target = log.first.get();
                self.note_early(watch);
                reached[id].extend(evaluated.gap.iter().flatten().cloned());
                let Some(target) = target else {
                    self.write(wb, u, evaluated, false);
                    settled[id] = true;
                    on_chain[id] = None;
                    chain.pop();
                    continue;
                };
                #[cfg(any())]
                SCHEDULER_STEPS.with(|count| count.set(count.get() + 1));
                let Some(at) = on_chain[target] else {
                    on_chain[target] = Some(chain.len());
                    chain.push(target);
                    continue;
                };
                let circular: Vec<usize> = chain.drain(at..).collect();
                let mut functions: Vec<String> = Vec::new();
                for &member in &circular {
                    let u = members[member];
                    functions.extend(reached[member].iter().cloned());
                    functions.extend(self.graph.uncomputable_calls_at(u.0, cell_of(u)));
                    functions.extend(self.inherited.get(&u).into_iter().flatten().cloned());
                }
                functions.sort_unstable();
                functions.dedup();
                let iterate = wb.iterate;
                for member in circular {
                    #[cfg(any())]
                    SCHEDULER_STEPS.with(|count| count.set(count.get() + 1));
                    let u = members[member];
                    settled[member] = true;
                    on_chain[member] = None;
                    if iterate || !functions.is_empty() {
                        let kept = Evaluated {
                            value: None,
                            limited: false,
                            gap: Some(functions.clone()),
                            reach: None,
                        };
                        self.write(wb, u, kept, iterate);
                        continue;
                    }
                    if write_if_changed(wb, u, circular_value(wb, u), &self.budget) {
                        self.changed.push((u.0, cell_of(u)));
                    }
                    self.graph.set_unevaluated(u.0, cell_of(u), None);
                    self.release_early(u, None);
                    self.cycle_cells.push((u.0, cell_of(u)));
                }
            }
        }
        self.budget.set_settling(false);
    }

    /// a formula an uncomputable call reaches, through its own evaluation or
    /// a cell it reads, is never written: it keeps what it holds, excel's
    /// value or a blank, and its readers learn of the call. a call to an
    /// unknown function keeps a value of excel's the same way; with none, the
    /// engine's answer stands and the formula is listed all the same. once a
    /// gap keeps a formula's value, what an earlier round of this recalc wrote
    /// for it is put back as it was before the recalc.
    fn write(&mut self, wb: &mut Workbook, u: Key, evaluated: Evaluated, iterative: bool) {
        let Evaluated {
            mut value,
            limited,
            mut gap,
            mut reach,
        } = evaluated;
        if let Some(inherited) = self.inherited.get(&u) {
            note_functions(gap.get_or_insert_with(Vec::new), inherited);
        }
        let iterative =
            iterative || (wb.iterate && limited && self.graph.is_iterative_gap(u.0, cell_of(u)));
        let keeps = iterative
            || gap.as_ref().is_some_and(|functions| {
                !functions.is_empty() && !answers(self.graph, wb, u, functions)
            });
        if iterative {
            gap.get_or_insert_with(Vec::new);
        }
        if let Some(reads) = self.answered_reads.get(&u) {
            note_functions(gap.get_or_insert_with(Vec::new), reads);
        }
        if keeps && let Some(NodeValue::Spill(spill)) = value.take() {
            reach = Some(spill.range);
        }
        let answered = value.is_some() && gap.as_ref().is_some_and(|gap| !gap.is_empty());
        if answered
            && reach.is_none()
            && let Some(NodeValue::Spill(spill)) = &value
        {
            reach = Some(spill.range);
        }
        if gap.is_some()
            && value.is_none()
            && let Some(replaced) = self.replaced.remove(&u)
        {
            self.restore(wb, u, replaced);
        }
        if let Some(functions) = &gap {
            self.taint_readers(u, functions, answered);
            if let Some(range) = reach {
                self.taint_spill_readers(u, range, functions, answered);
            }
        }
        let at = (u.0, cell_of(u));
        let mut log = ((gap.is_none() || answered) && value.is_some()).then(Vec::new);
        if limited {
            self.limited_cells.push(at);
        }
        let range = wb.sheet(u.0).and_then(|sheet| sheet.array_formula(at.1));
        match value {
            Some(NodeValue::Scalar(value)) => {
                if let Some(previous) = replace_if_changed(wb, u, value, &self.budget) {
                    self.changed.push(at);
                    if let Some(log) = &mut log {
                        log.push((u, previous));
                    }
                }
            }
            Some(NodeValue::Spill(spill)) => {
                match write_spill(wb, u, spill, &self.budget, &mut self.changed, log.as_mut()) {
                    Some(moved) => {
                        if !moved.is_empty() {
                            self.budget.schedule_spill_round();
                            self.spilled.extend(moved);
                        }
                    }
                    None => {
                        if !limited {
                            self.limited_cells.push(at);
                        }
                        if let Some(held) = held_gap(self.graph, u, true, false) {
                            let kept = Evaluated {
                                value: None,
                                limited: false,
                                gap: Some(held),
                                reach: None,
                            };
                            let iterative = wb.iterate && self.graph.is_iterative_gap(u.0, at.1);
                            self.write(wb, u, kept, iterative);
                            return;
                        }
                        self.refuse(wb, u, log.as_mut());
                    }
                }
            }
            Some(NodeValue::Refused) => self.refuse(wb, u, log.as_mut()),
            None => {}
        }
        let held = gap.clone().filter(|functions| !functions.is_empty());
        let gap = gap.map(|functions| Gap {
            functions,
            iterative,
        });
        self.graph.set_unevaluated(u.0, at.1, gap);
        let wrote = answered.then(|| Answer {
            formula: wb.formula(u.0, at.1).unwrap_or_default().to_owned(),
            value: wb.value_cow(u.0, at.1).into_owned(),
        });
        self.graph.set_answered(u.0, at.1, wrote);
        self.release_early(u, held.as_deref());
        if held.is_some() && !self.watching {
            self.watching = true;
            let unwatched = std::mem::take(&mut self.unwatched);
            self.rerun.extend(
                unwatched
                    .into_iter()
                    .filter(|&reader| reader != u || answered),
            );
            if !self.rerun.is_empty() {
                self.budget.schedule_spill_round();
            }
        }
        let reshaped = wb.sheet(u.0).and_then(|sheet| sheet.array_formula(at.1)) != range;
        if let Some(log) = log.filter(|log| !log.is_empty() || reshaped) {
            let replaced = self.replaced.entry(u).or_insert_with(|| Replaced {
                cells: HashMap::new(),
                range,
            });
            for (at, previous) in log {
                replaced.cells.entry(at).or_insert(previous);
            }
        }
    }
}

/// a provider that notes the first unsettled member of the settling component
/// a formula reads, through the member's own cell or the rectangle it spills
/// over. what the formula reads after that may follow from the stale value, so
/// only the first such read is certain to be needed.
struct ReadLog<'a> {
    inner: &'a Workbook,
    ids: &'a HashMap<Key, usize>,
    spills: &'a Spills,
    settled: &'a [bool],
    first: Flag<Option<usize>>,
}

impl ReadLog<'_> {
    fn note(&self, sheet: SheetId, at: CellRef) {
        #[cfg(any())]
        SETTLING_READS.with(|count| count.set(count.get() + 1));
        if self.first.get().is_some() {
            return;
        }
        let read = self
            .ids
            .get(&key(sheet, at))
            .copied()
            .filter(|&id| !self.settled[id])
            .or_else(|| self.spills.holding(sheet, at, self.settled));
        self.first.set(read);
    }
}

/// a grid block of one size class: sheet, size class, row block, column block.
type Block = (SheetId, u32, u32, u32, u32);

/// the rectangles the members of a component spill over. one between `2^j`
/// and `2^(j+1)` rows high and between `2^k` and `2^(k+1)` columns wide is
/// filed under the block of a `2^j` by `2^k` grid that holds its top-left
/// cell, so a cell lies in at most nine blocks a rectangle of that size can
/// start in, and two rectangles in one block overlap.
struct Spills {
    sizes: Vec<(u32, u32)>,
    blocks: HashMap<Block, Vec<(usize, CellRange)>>,
}

impl Spills {
    fn new(wb: &Workbook, members: &[Key]) -> Self {
        let rectangles: Vec<(usize, SheetId, CellRange)> = members
            .iter()
            .enumerate()
            .filter_map(|(id, &u)| {
                let range = wb.sheet(u.0)?.array_formula(cell_of(u))?;
                (range.start != range.end).then_some((id, u.0, range))
            })
            .collect();
        let mut spills = Self {
            sizes: Vec::new(),
            blocks: HashMap::new(),
        };
        for (id, sheet, range) in rectangles {
            let size = (
                (range.end.row - range.start.row).saturating_add(1).ilog2(),
                (range.end.col - range.start.col).saturating_add(1).ilog2(),
            );
            if !spills.sizes.contains(&size) {
                spills.sizes.push(size);
            }
            let block = (
                sheet,
                size.0,
                size.1,
                range.start.row >> size.0,
                range.start.col >> size.1,
            );
            spills.blocks.entry(block).or_default().push((id, range));
        }
        spills
    }

    /// the first member, in key order, not settled yet whose rectangle holds
    /// `at`.
    fn holding(&self, sheet: SheetId, at: CellRef, settled: &[bool]) -> Option<usize> {
        let mut first: Option<usize> = None;
        for &(rows, cols) in &self.sizes {
            for row in starts(at.row, rows) {
                for col in starts(at.col, cols) {
                    let Some(spills) = self.blocks.get(&(sheet, rows, cols, row, col)) else {
                        continue;
                    };
                    for &(id, range) in spills {
                        #[cfg(any())]
                        SPILL_CHECKS.with(|count| count.set(count.get() + 1));
                        if range.contains(at)
                            && !settled[id]
                            && first.is_none_or(|found| id < found)
                        {
                            first = Some(id);
                        }
                    }
                }
            }
        }
        first
    }
}

/// the blocks of a `2^size` grid where a span shorter than `2^(size+1)` that
/// holds `at` can start.
fn starts(at: u32, size: u32) -> std::ops::RangeInclusive<u32> {
    let reach = (2u64 << size) - 2;
    let first = u64::from(at).saturating_sub(reach) >> size;
    first as u32..=at >> size
}

impl CellProvider for ReadLog<'_> {
    fn workbook(&self) -> Option<&Workbook> {
        Some(self.inner)
    }

    fn value(&self, sheet: SheetId, at: CellRef) -> CellValue {
        self.note(sheet, at);
        self.inner.value(sheet, at)
    }

    fn value_cow(&self, sheet: SheetId, at: CellRef) -> Cow<'_, CellValue> {
        self.note(sheet, at);
        self.inner.value_cow(sheet, at)
    }

    fn formula(&self, sheet: SheetId, at: CellRef) -> Option<&str> {
        self.inner.formula(sheet, at)
    }

    fn sheet_id(&self, name: &str) -> Option<SheetId> {
        self.inner.sheet_id(name)
    }

    fn defined_name(&self, sheet: SheetId, name: &str) -> Option<&DefinedName> {
        self.inner.defined_name(sheet, name)
    }

    fn table(&self, name: &str) -> Option<&Table> {
        self.inner.table(name)
    }

    fn used_rows(&self, sheet: SheetId) -> RowId {
        let spilled = self.inner.sheet(sheet).map_or(0, |sheet| {
            sheet
                .array_formulas()
                .map(|(_, range)| range.end.row.saturating_add(1))
                .max()
                .unwrap_or(0)
        });
        self.inner.used_rows(sheet).max(spilled)
    }

    fn used_cols(&self, sheet: SheetId) -> ColId {
        self.inner.used_cols(sheet)
    }

    fn spill_range(&self, sheet: SheetId, at: CellRef) -> Option<CellRange> {
        self.inner.spill_range(sheet, at)
    }
}

fn mix_random_seed(mut state: u64) -> u64 {
    state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    state = (state ^ (state >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    state = (state ^ (state >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    state ^ (state >> 31)
}

fn cell_random_seed(seed: u32, cell: Key) -> u64 {
    let seed_sheet = (u64::from(seed) << 32) | u64::from(cell.0.0);
    let row_col = (u64::from(cell.1) << 32) | u64::from(cell.2);
    mix_random_seed(mix_random_seed(seed_sheet) ^ row_col)
}

/// evaluate one formula node; `None` keeps the cached value, because the cell
/// has no formula, it no longer parses, it reads another workbook, or an engine
/// gap reached the result.
fn eval_node(
    wb: &Workbook,
    u: Key,
    scope: Scope<'_>,
    budget: Rc<EvaluationBudget>,
    watch: Option<&dyn HeldCells>,
) -> Evaluated {
    let authored = wb
        .sheet(u.0)
        .and_then(|sheet| sheet.array_formula(cell_of(u)));
    eval_node_with(wb, wb, u, authored, scope, budget, watch)
}

/// evaluate one node, reading cells through `provider` while `wb` supplies the
/// formula's own shape; `authored` is the rectangle an array formula recorded.
/// `watch` answers, for every cell the formula reads, which uncomputable calls
/// keep that cell, for a formula the graph cannot know the reads of.
fn eval_node_with(
    provider: &dyn CellProvider,
    wb: &Workbook,
    u: Key,
    authored: Option<CellRange>,
    scope: Scope<'_>,
    budget: Rc<EvaluationBudget>,
    watch: Option<&dyn HeldCells>,
) -> Evaluated {
    let Scope {
        graph,
        name_index,
        context,
    } = scope;
    let Some(expr) = graph
        .ast(u.0, cell_of(u))
        .filter(|expr| !reads_other_workbook(expr))
    else {
        return Evaluated {
            value: None,
            limited: false,
            gap: None,
            reach: None,
        };
    };
    #[cfg(any())]
    EVALUATED_FORMULAS.with(|cells| {
        if let Some(cells) = &mut *cells.borrow_mut() {
            cells.push((u.0, cell_of(u)));
        }
    });
    let cell = cell_of(u);
    let mut ctx = EvalContext::with_budget(provider, u.0, budget);
    ctx.cell = Some(cell);
    ctx.now_serial = context.now_serial;
    ctx.rand_seed = context.rand_seed.map(|seed| cell_random_seed(seed, u));
    ctx.date_system = wb.date_system;
    ctx.parse_cache = Some(graph.asts());
    ctx.name_index = name_index;
    ctx.spill_index = Some(graph);
    ctx.held_cells = watch;
    let value = match authored {
        Some(_) => NodeValue::Spill(evaluate_spill(&expr, &ctx, cell, authored)),
        None => NodeValue::Scalar(computed(evaluate_cell_formula(
            &expr,
            &ctx,
            wb.formula(u.0, cell),
        ))),
    };
    if ctx.read_other_workbook() {
        return Evaluated {
            value: None,
            limited: ctx.exhausted(),
            gap: None,
            reach: None,
        };
    }
    let unsupported = ctx.has_unhandled_unsupported_function();
    let refused = ctx.has_unhandled_budget_error();
    let mut gap = unsupported.then(|| ctx.uncomputable_functions());
    let undated = context.now_serial.is_none() && graph.is_volatile_cell(u.0, cell);
    let held = held_gap(graph, u, refused, undated);
    let kept = held.is_some();
    if let Some(held) = held {
        note_functions(gap.get_or_insert_with(Vec::new), &held);
    }
    let answer = gap
        .as_ref()
        .is_some_and(|functions| answers(graph, wb, u, functions));
    if !answer && (kept || gap.as_ref().is_some_and(|functions| !functions.is_empty())) {
        let reach = match value {
            NodeValue::Spill(spill) => Some(spill.range),
            NodeValue::Scalar(_) | NodeValue::Refused => None,
        };
        return Evaluated {
            value: None,
            limited: ctx.exhausted(),
            gap,
            reach,
        };
    }
    if !answer
        && (refused || unsupported)
        && !matches!(wb.value_cow(u.0, cell).as_ref(), CellValue::Empty)
    {
        return Evaluated {
            value: None,
            limited: ctx.exhausted(),
            gap,
            reach: None,
        };
    }
    // a refusal is no error value a wrapper may answer, so what `IFERROR` or
    // `ISERROR` made of it never stands in for the result
    if refused {
        let refused = match authored {
            Some(_) => NodeValue::Refused,
            None => NodeValue::Scalar(CellValue::Error {
                value: ErrorValue::Num,
            }),
        };
        return Evaluated {
            value: Some(refused),
            limited: ctx.exhausted(),
            gap,
            reach: None,
        };
    }
    let reach = match &value {
        NodeValue::Spill(spill) if answer => Some(spill.range),
        _ => None,
    };
    // a rectangle an engine gap reshaped would retire cells the real result
    // still covers, so report the gap over the recorded rectangle instead.
    let value = match value {
        NodeValue::Spill(spill)
            if unsupported && authored.is_some_and(|range| range != spill.range) =>
        {
            let name = CellValue::Error {
                value: ErrorValue::Name,
            };
            charged_spill(&ctx, cell, authored, name.into())
                .map_or(NodeValue::Refused, NodeValue::Spill)
        }
        value => value,
    };
    Evaluated {
        value: Some(value),
        limited: ctx.exhausted(),
        gap,
        reach,
    }
}

/// `functions` joined by `more`, sorted without repeats.
fn note_functions(functions: &mut Vec<String>, more: &[String]) {
    functions.extend(more.iter().cloned());
    functions.sort_unstable();
    functions.dedup();
}

/// whether `u` holds no value of excel's: none at all, or the one a recalc
/// wrote for it while an unknown function reached it.
fn unsaved(graph: &DepGraph, wb: &Workbook, u: Key) -> bool {
    let at = cell_of(u);
    let held = wb.value_cow(u.0, at);
    matches!(held.as_ref(), CellValue::Empty)
        || graph.answered(u.0, at).is_some_and(|answer| {
            answer.value == *held && Some(answer.formula.as_str()) == wb.formula(u.0, at)
        })
}

/// whether the engine's answer stands for a formula reached by `functions`:
/// they are all unknown ones, so a blank means no more than the engine's own
/// `#NAME?` does, and `u` holds no value of excel's to keep.
fn answers(graph: &DepGraph, wb: &Workbook, u: Key, functions: &[String]) -> bool {
    !functions.is_empty()
        && functions
            .iter()
            .all(|name| crate::xlsx_calc::functions::uncomputable(name).is_none())
        && unsaved(graph, wb, u)
}

/// what keeps a formula whose evaluation may not have reached its
/// uncomputable calls: when the budget stopped it, every call it holds and
/// what it was already held for; when it is volatile and there is no clock,
/// every call it holds, since what it reaches may depend on the date. `None`
/// when nothing does.
fn held_gap(graph: &DepGraph, u: Key, refused: bool, undated: bool) -> Option<Vec<String>> {
    if !refused && !undated {
        return None;
    }
    let mut held = graph.uncomputable_calls_at(u.0, cell_of(u));
    if refused && let Some(listed) = graph.unevaluated_functions(u.0, cell_of(u)) {
        held.extend(listed);
        held.sort_unstable();
        held.dedup();
        return Some(held);
    }
    (!held.is_empty()).then_some(held)
}

/// a formula never leaves its cell blank: excel reads an empty cell as the
/// number zero, so a result that resolves to one shows `0`.
pub(crate) fn computed(value: CellValue) -> CellValue {
    match value {
        CellValue::Empty => CellValue::Number { value: 0.0 },
        value => value,
    }
}

/// what a cell caught in a cycle settles at. excel settles an ordinary
/// circular reference at `0`, but an array formula has no rectangle to settle
/// into and caches an empty string instead.
fn circular_value(wb: &Workbook, u: Key) -> CellValue {
    match wb
        .sheet(u.0)
        .and_then(|sheet| sheet.array_formula(cell_of(u)))
    {
        Some(_) => CellValue::Text {
            value: String::new(),
        },
        None => CellValue::Number { value: 0.0 },
    }
}

/// lay a spilled result out from its anchor: retire the cells the previous
/// result reached and no longer fills, then write the new ones. returns the
/// spilled cells whose value moved, so their readers can be rescheduled, or
/// `None`, having written nothing, when the budget refuses the retirement.
fn write_spill(
    wb: &mut Workbook,
    u: Key,
    spill: Spill,
    budget: &EvaluationBudget,
    changed: &mut Vec<(SheetId, CellRef)>,
    mut log: Option<&mut Vec<(Key, CellValue)>>,
) -> Option<Vec<(SheetId, CellRef)>> {
    let anchor = cell_of(u);
    let previous = wb.sheet(u.0).and_then(|sheet| sheet.array_formula(anchor));
    let (range, values) = if blocked(wb, u.0, anchor, spill.range, previous) {
        (
            CellRange::new(anchor, anchor),
            vec![CellValue::Error {
                value: ErrorValue::Spill,
            }],
        )
    } else {
        (spill.range, spill.values)
    };
    let retired = match (previous, wb.sheet(u.0)) {
        (Some(previous), Some(sheet)) => retired_cells(sheet, previous, anchor, range, budget)?,
        _ => Vec::new(),
    };
    let mut moved = Vec::new();
    for at in retired {
        write_spilled_cell(
            wb,
            (u.0, at.row, at.col),
            CellValue::Empty,
            budget,
            changed,
            &mut moved,
            log.as_deref_mut(),
        );
    }
    for ((row, col), value) in cells_of(range).zip(values) {
        if row == anchor.row && col == anchor.col {
            if let Some(previous) = replace_if_changed(wb, u, value, budget) {
                changed.push((u.0, anchor));
                if let Some(log) = log.as_deref_mut() {
                    log.push((u, previous));
                }
            }
            continue;
        }
        write_spilled_cell(
            wb,
            (u.0, row, col),
            value,
            budget,
            changed,
            &mut moved,
            log.as_deref_mut(),
        );
    }
    if let Some(sheet) = wb.sheet_mut(u.0) {
        sheet.set_array_formula(anchor, range);
    }
    Some(moved)
}

/// the stored cells of `previous` a result over `range` from `anchor` no
/// longer covers. the search seeks stored cells rather than walking every
/// position, and pays before it starts for the two seeks each row of
/// `previous` may take, then for each cell it finds; `None` once the budget
/// refuses.
fn retired_cells(
    sheet: &crate::xlsx_model::Sheet,
    previous: CellRange,
    anchor: CellRef,
    range: CellRange,
    budget: &EvaluationBudget,
) -> Option<Vec<CellRef>> {
    if range.contains(previous.start) && range.contains(previous.end) {
        return Some(Vec::new());
    }
    let rows = u64::from(previous.end.row - previous.start.row) + 1;
    if !budget.consume(2 * rows + 1) {
        return None;
    }
    let mut cells = sheet.cells_in_range(previous);
    let mut retired = Vec::new();
    let mut paid = true;
    for (at, _) in cells.by_ref() {
        if !budget.consume(1) {
            paid = false;
            break;
        }
        if (at.row, at.col) != (anchor.row, anchor.col) && !range.contains(at) {
            retired.push(at);
        }
    }
    #[cfg(any())]
    RETIREMENT_SEEKS.with(|seeks| seeks.set(seeks.get() + cells.seeks()));
    paid.then_some(retired)
}

/// whether anything the author put in the way stops a result spilling. only
/// cells beyond the rectangle this anchor already records count: what is inside
/// it is the previous result, and a file may record one over its own formulas.
fn blocked(
    wb: &Workbook,
    sheet: SheetId,
    anchor: CellRef,
    range: CellRange,
    previous: Option<CellRange>,
) -> bool {
    if range.start == range.end {
        return false;
    }
    cells_of(range).any(|(row, col)| {
        let at = CellRef::new(row, col);
        if at.row == anchor.row && at.col == anchor.col {
            return false;
        }
        if previous.is_some_and(|previous| previous.contains(at)) {
            return false;
        }
        owns_formula(wb, sheet, at) || !matches!(wb.value_cow(sheet, at).as_ref(), CellValue::Empty)
    })
}

/// whether a cell carries a formula of its own. producers mark the interior
/// of a spilled rectangle with an empty `<f/>`, which is the anchor's formula
/// reaching that cell, not one the cell owns.
fn owns_formula(wb: &Workbook, sheet: SheetId, at: CellRef) -> bool {
    wb.formula(sheet, at)
        .is_some_and(|formula| !formula.trim().is_empty())
}

fn write_spilled_cell(
    wb: &mut Workbook,
    u: Key,
    value: CellValue,
    budget: &EvaluationBudget,
    changed: &mut Vec<(SheetId, CellRef)>,
    moved: &mut Vec<(SheetId, CellRef)>,
    log: Option<&mut Vec<(Key, CellValue)>>,
) {
    if owns_formula(wb, u.0, cell_of(u)) {
        return;
    }
    if let Some(previous) = replace_if_changed(wb, u, value, budget) {
        changed.push((u.0, cell_of(u)));
        moved.push((u.0, cell_of(u)));
        if let Some(log) = log {
            log.push((u, previous));
        }
    }
}

fn cells_of(range: CellRange) -> impl Iterator<Item = (RowId, ColId)> {
    (range.start.row..=range.end.row)
        .flat_map(move |row| (range.start.col..=range.end.col).map(move |col| (row, col)))
}

/// write `value` only if it differs from the stored value; returns whether
/// anything changed. formula and style are preserved.
fn write_if_changed(
    wb: &mut Workbook,
    u: Key,
    value: CellValue,
    budget: &EvaluationBudget,
) -> bool {
    replace_if_changed(wb, u, value, budget).is_some()
}

/// [`write_if_changed`], returning the value it replaced.
fn replace_if_changed(
    wb: &mut Workbook,
    u: Key,
    value: CellValue,
    budget: &EvaluationBudget,
) -> Option<CellValue> {
    let value = precision_as_displayed(wb, u, stored(value));
    let previous = wb.value_cow(u.0, cell_of(u));
    let negative_zero = !wb.full_precision
        && matches!(previous.as_ref(), CellValue::Number { value } if *value == 0.0 && value.is_sign_negative())
        && matches!(&value, CellValue::Number { value } if *value == 0.0 && value.is_sign_positive());
    if *previous == value && !negative_zero {
        return None;
    }
    budget.invalidate_criteria_cell(u.0, cell_of(u));
    Some(wb.sheet_mut(u.0).map_or(CellValue::Empty, |sheet| {
        sheet.set_calculated_value(cell_of(u), value)
    }))
}

/// a result as excel stores it: below the smallest normal double it is 0,
/// while the math that produced it kept every bit.
fn stored(value: CellValue) -> CellValue {
    match value {
        CellValue::Number { value } if value != 0.0 && value.abs() < f64::MIN_POSITIVE => {
            CellValue::Number { value: 0.0 }
        }
        value => value,
    }
}

fn precision_as_displayed(wb: &Workbook, u: Key, value: CellValue) -> CellValue {
    if wb.full_precision {
        return value;
    }
    let CellValue::Number { value: number } = value else {
        return value;
    };
    let style = wb
        .sheet(u.0)
        .and_then(|sheet| sheet.effective_style(cell_of(u)));
    let code = match wb.styles.resolved_format(style).number_format {
        crate::xlsx_model::styles::FormatCode::Custom(code) => Some(code),
        crate::xlsx_model::styles::FormatCode::Builtin(id) => crate::xlsx_model::numfmt::builtin_format_code(id),
    };
    let Some(digits) = code.and_then(|code| crate::xlsx_model::numfmt::displayed_precision(number, code))
    else {
        return value;
    };
    let rounded = crate::xlsx_calc::functions::math::round_number(number, digits);
    if rounded.is_finite() {
        CellValue::Number {
            value: if rounded == 0.0 { 0.0 } else { rounded },
        }
    } else {
        value
    }
}

fn sort_key(a: &(SheetId, CellRef), b: &(SheetId, CellRef)) -> std::cmp::Ordering {
    (a.0.0, a.1.row, a.1.col).cmp(&(b.0.0, b.1.row, b.1.col))
}


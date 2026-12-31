// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! tree-walking evaluator; reads cells only through `xlsx_model::CellProvider`.
//! coercion follows excel; errors propagate leftmost-first.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::xlsx_model::sheet_qualifier::is_path_qualifier;
use crate::xlsx_model::{CellProvider, CellRef, CellValue, DateSystem, ErrorValue, SheetId};

use crate::xlsx_calc::TableSpec;
use crate::xlsx_calc::array::{Binding, evaluate_array};
use crate::xlsx_calc::deps::{mentions_workbook_index, names_other_workbook, reads_other_workbook};
use crate::xlsx_calc::fmath;
use crate::xlsx_calc::functions::criteria_index::CriteriaCache;
use crate::xlsx_calc::graph::{DepGraph, formula_source};
use crate::xlsx_calc::lexer::{SheetSpan, TokKind, lex_for_evaluation};
use crate::xlsx_calc::parser::{BinaryOp, Expr, UnaryOp, parse_released_definition, parse_with_sheet_span};
use crate::xlsx_calc::reference::table_rect;

pub const MAX_EVALUATION_CELL_VISITS: u64 = 1_100_000;
pub const MAX_RECALCULATION_CELL_VISITS: u64 = 10_000_000;
/// bytes of text one formula may create or copy, and one recalculation.
pub const MAX_EVALUATION_TEXT_BYTES: u64 = 64 << 20;
pub const MAX_RECALCULATION_TEXT_BYTES: u64 = 512 << 20;
pub const MAX_CELL_TEXT_CHARS: usize = 32_767;
const MAX_DEFINED_NAME_DEPTH: usize = 16;
/// names one formula may have bound at once across nested `LET`/`LAMBDA`.
const MAX_BINDINGS: usize = 1024;
/// nested `LAMBDA` invocations, so a callback chain cannot exhaust the stack.
/// the parser's depth cap already keeps real formulas well under this.
const MAX_LAMBDA_DEPTH: usize = 64;

#[cfg(any())]
thread_local! {
    static DEFINED_NAME_EXPANSIONS: Cell<usize> = const { Cell::new(0) };
    static DEFINED_NAME_PARSES: Cell<usize> = const { Cell::new(0) };
    static LAMBDA_CALLS: Cell<usize> = const { Cell::new(0) };
}

pub(crate) struct EvaluationBudget {
    remaining: Cell<u64>,
    text: Cell<u64>,
    refused: Cell<bool>,
    pub(crate) currency_coercion: crate::xlsx_calc::coercion::CurrencyCoercion,
    settling: Cell<bool>,
    spill_round_pending: Cell<bool>,
    pub(crate) pending_formulas: RefCell<HashSet<(SheetId, CellRef)>>,
    #[cfg(any())]
    pub(crate) criteria_index_enabled: Cell<bool>,
    /// cells criteria indexes read, kept or rolled back
    #[cfg(any())]
    pub(crate) criteria_index_reads: Cell<u64>,
    criteria_cache: Rc<RefCell<CriteriaCache>>,
}

impl EvaluationBudget {
    pub(crate) fn set_settling(&self, settling: bool) {
        self.settling.set(settling);
    }

    /// start a spill round: indexes built from the previous round's values
    /// are dropped.
    pub(crate) fn begin_spill_round(&self) {
        self.criteria_cache.borrow_mut().clear();
        self.spill_round_pending.set(false);
    }

    pub(crate) fn schedule_spill_round(&self) {
        if !self.spill_round_pending.replace(true) {
            self.criteria_cache.borrow_mut().clear();
        }
    }

    pub(crate) fn invalidate_criteria_cell(&self, sheet: SheetId, at: CellRef) {
        self.criteria_cache.borrow_mut().invalidate(sheet, at);
    }

    pub(crate) fn new(limit: u64) -> Self {
        Self::with_text(limit, MAX_RECALCULATION_TEXT_BYTES)
    }

    pub(crate) fn with_text(cells: u64, bytes: u64) -> Self {
        Self {
            remaining: Cell::new(cells),
            text: Cell::new(bytes),
            refused: Cell::new(false),
            currency_coercion: crate::xlsx_calc::coercion::CurrencyCoercion::default(),
            settling: Cell::new(false),
            spill_round_pending: Cell::new(false),
            pending_formulas: RefCell::new(HashSet::new()),
            #[cfg(any())]
            criteria_index_enabled: Cell::new(true),
            #[cfg(any())]
            criteria_index_reads: Cell::new(0),
            criteria_cache: Rc::new(RefCell::new(CriteriaCache::default())),
        }
    }

    /// a budget taking up where one that [`EvaluationBudget::left`] read
    /// stopped.
    pub(crate) fn resumed(cells: u64, text: u64, refused: bool) -> Self {
        let budget = Self::with_text(cells, text);
        budget.refused.set(refused);
        budget
    }

    /// the cell visits and text bytes left, and whether work was turned away.
    pub(crate) fn left(&self) -> (u64, u64, bool) {
        (self.remaining.get(), self.text.get(), self.refused.get())
    }

    pub(crate) fn consume(&self, count: u64) -> bool {
        self.granted(take(&self.remaining, count))
    }

    fn consume_text(&self, bytes: u64) -> bool {
        self.granted(take(&self.text, bytes))
    }

    fn granted(&self, granted: bool) -> bool {
        if !granted {
            self.refused.set(true);
        }
        granted
    }

    /// whether this budget has turned any work away.
    pub(crate) fn refused(&self) -> bool {
        self.refused.get()
    }

    fn can_consume(&self, count: u64) -> bool {
        count <= self.remaining.get()
    }

    fn can_consume_text(&self, bytes: u64) -> bool {
        bytes <= self.text.get()
    }

}

/// an open array evaluation; see [`EvalContext::array_scope`].
pub(crate) struct ArrayScope<'c>(&'c Cell<u32>);

impl Drop for ArrayScope<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

/// take `count` from what is left, or nothing when that is not enough.
fn take(left: &Cell<u64>, count: u64) -> bool {
    let remaining = left.get();
    if count > remaining {
        return false;
    }
    left.set(remaining - count);
    true
}

/// evaluation environment: the cell source, the sheet unqualified refs resolve
/// against, and the cell the formula belongs to.
pub struct EvalContext<'a> {
    pub provider: &'a dyn CellProvider,
    pub sheet: SheetId,
    /// the cell this formula belongs to; `None` -> referenceless ROW()/COLUMN()
    /// return #VALUE!.
    pub cell: Option<CellRef>,
    /// wall-clock as an excel date serial; `None` -> TODAY()/NOW() return #VALUE!.
    pub now_serial: Option<f64>,
    /// seed for the volatile random functions; `None` takes a fresh stream from
    /// a process-local counter. set before the first draw; later writes are
    /// ignored because the stream has already started.
    pub rand_seed: Option<u64>,
    pub date_system: DateSystem,
    random_state: Rc<Cell<Option<u64>>>,
    remaining_cell_visits: Rc<Cell<u64>>,
    remaining_text_bytes: Rc<Cell<u64>>,
    exhausted: Rc<Cell<bool>>,
    unhandled_budget_errors: Rc<Cell<u64>>,
    unsupported_functions: Rc<Cell<u64>>,
    /// names of the uncomputable and unknown functions this evaluation
    /// called, in call order; no handler answers for them.
    uncomputable: Rc<RefCell<Vec<String>>>,
    other_workbook: Rc<Cell<bool>>,
    defined_name_stack: Rc<RefCell<Vec<DefinedNameKey>>>,
    defined_name_values: Rc<RefCell<DefinedNameValues>>,
    array_depth: Rc<Cell<u32>>,
    bindings: Rc<RefCell<Vec<Binding>>>,
    lambda_depth: Rc<Cell<usize>>,
    shared_budget: Option<Rc<EvaluationBudget>>,
    currency_coercion: crate::xlsx_calc::coercion::CurrencyCoercion,
    pub(crate) criteria_cache: Rc<RefCell<CriteriaCache>>,
    pub(crate) spill_index: Option<&'a DepGraph>,
    /// recalc-wide parse memo; `None` for one-off `evaluate` calls.
    pub(crate) parse_cache: Option<&'a ParseCache>,
    /// defined-name ASTs shared by derived contexts when `parse_cache` is `None`.
    parsed_definitions: Rc<RefCell<ParsedDefinitions>>,
    /// a graph whose names match the provider's, looked up instead of
    /// scanning them; `None` reads names through the provider.
    pub(crate) name_index: Option<&'a DepGraph>,
    /// the cells an uncomputable call keeps unevaluated, consulted on every
    /// read of a formula whose reads the graph cannot know ahead.
    pub(crate) held_cells: Option<&'a dyn HeldCells>,
}

/// what a read tells a formula about the cell it reads.
pub(crate) trait HeldCells {
    /// the uncomputable functions keeping the cell at `at` unevaluated, if
    /// any do.
    fn held(&self, sheet: SheetId, at: CellRef) -> Option<Vec<String>>;
}

impl<'a> EvalContext<'a> {
    pub(crate) fn formula_index_ready(&self, sheet: SheetId, at: CellRef) -> bool {
        self.spill_index
            .is_some_and(|graph| graph.is_formula(sheet, at) && !graph.is_volatile_cell(sheet, at))
            && self.shared_budget.as_ref().is_some_and(|budget| {
                !budget.settling.get()
                    && !budget.spill_round_pending.get()
                    && !budget.pending_formulas.borrow().contains(&(sheet, at))
            })
    }

    pub(crate) fn is_settling(&self) -> bool {
        self.shared_budget
            .as_ref()
            .is_some_and(|budget| budget.settling.get())
    }

    pub fn new(provider: &'a dyn CellProvider, sheet: SheetId) -> Self {
        Self {
            provider,
            sheet,
            cell: None,
            now_serial: None,
            rand_seed: None,
            date_system: provider
                .workbook()
                .map_or(DateSystem::V1900, |workbook| workbook.date_system),
            random_state: Rc::new(Cell::new(None)),
            remaining_cell_visits: Rc::new(Cell::new(MAX_EVALUATION_CELL_VISITS)),
            remaining_text_bytes: Rc::new(Cell::new(MAX_EVALUATION_TEXT_BYTES)),
            exhausted: Rc::new(Cell::new(false)),
            unhandled_budget_errors: Rc::new(Cell::new(0)),
            unsupported_functions: Rc::new(Cell::new(0)),
            uncomputable: Rc::new(RefCell::new(Vec::new())),
            other_workbook: Rc::new(Cell::new(false)),
            defined_name_stack: Rc::new(RefCell::new(Vec::new())),
            defined_name_values: Rc::new(RefCell::new(DefinedNameValues::default())),
            array_depth: Rc::new(Cell::new(0)),
            bindings: Rc::new(RefCell::new(Vec::new())),
            lambda_depth: Rc::new(Cell::new(0)),
            shared_budget: None,
            currency_coercion: provider
                .workbook()
                .map(crate::xlsx_calc::coercion::CurrencyCoercion::from_workbook)
                .unwrap_or_default(),
            criteria_cache: Rc::new(RefCell::new(CriteriaCache::default())),
            parse_cache: None,
            parsed_definitions: Rc::new(RefCell::new(HashMap::new())),
            name_index: None,
            spill_index: None,
            held_cells: None,
        }
    }

    pub(crate) fn parse_number(&self, raw: &str) -> Option<f64> {
        parse_num(raw).or_else(|| self.currency_coercion.currency_number(raw))
    }

    pub(crate) fn number(&self, value: &CellValue) -> Result<f64, ErrorValue> {
        match value {
            CellValue::Text { value } => self.parse_number(value).ok_or(ErrorValue::Value),
            _ => to_number(value),
        }
    }

    pub fn with_now(provider: &'a dyn CellProvider, sheet: SheetId, now_serial: f64) -> Self {
        Self {
            provider,
            sheet,
            cell: None,
            now_serial: Some(now_serial),
            rand_seed: None,
            date_system: provider
                .workbook()
                .map_or(DateSystem::V1900, |workbook| workbook.date_system),
            random_state: Rc::new(Cell::new(None)),
            remaining_cell_visits: Rc::new(Cell::new(MAX_EVALUATION_CELL_VISITS)),
            remaining_text_bytes: Rc::new(Cell::new(MAX_EVALUATION_TEXT_BYTES)),
            exhausted: Rc::new(Cell::new(false)),
            unhandled_budget_errors: Rc::new(Cell::new(0)),
            unsupported_functions: Rc::new(Cell::new(0)),
            uncomputable: Rc::new(RefCell::new(Vec::new())),
            other_workbook: Rc::new(Cell::new(false)),
            defined_name_stack: Rc::new(RefCell::new(Vec::new())),
            defined_name_values: Rc::new(RefCell::new(DefinedNameValues::default())),
            array_depth: Rc::new(Cell::new(0)),
            bindings: Rc::new(RefCell::new(Vec::new())),
            lambda_depth: Rc::new(Cell::new(0)),
            shared_budget: None,
            currency_coercion: provider
                .workbook()
                .map(crate::xlsx_calc::coercion::CurrencyCoercion::from_workbook)
                .unwrap_or_default(),
            criteria_cache: Rc::new(RefCell::new(CriteriaCache::default())),
            parse_cache: None,
            parsed_definitions: Rc::new(RefCell::new(HashMap::new())),
            name_index: None,
            spill_index: None,
            held_cells: None,
        }
    }

    pub(crate) fn with_budget(
        provider: &'a dyn CellProvider,
        sheet: SheetId,
        budget: Rc<EvaluationBudget>,
    ) -> Self {
        Self {
            provider,
            sheet,
            cell: None,
            now_serial: None,
            rand_seed: None,
            date_system: provider
                .workbook()
                .map_or(DateSystem::V1900, |workbook| workbook.date_system),
            random_state: Rc::new(Cell::new(None)),
            remaining_cell_visits: Rc::new(Cell::new(MAX_EVALUATION_CELL_VISITS)),
            remaining_text_bytes: Rc::new(Cell::new(MAX_EVALUATION_TEXT_BYTES)),
            exhausted: Rc::new(Cell::new(false)),
            unhandled_budget_errors: Rc::new(Cell::new(0)),
            unsupported_functions: Rc::new(Cell::new(0)),
            uncomputable: Rc::new(RefCell::new(Vec::new())),
            other_workbook: Rc::new(Cell::new(false)),
            defined_name_stack: Rc::new(RefCell::new(Vec::new())),
            defined_name_values: Rc::new(RefCell::new(DefinedNameValues::default())),
            array_depth: Rc::new(Cell::new(0)),
            bindings: Rc::new(RefCell::new(Vec::new())),
            lambda_depth: Rc::new(Cell::new(0)),
            currency_coercion: budget.currency_coercion.clone(),
            criteria_cache: Rc::clone(&budget.criteria_cache),
            shared_budget: Some(budget),
            parse_cache: None,
            parsed_definitions: Rc::new(RefCell::new(HashMap::new())),
            name_index: None,
            spill_index: None,
            held_cells: None,
        }
    }

    pub(crate) fn for_sheet(&self, sheet: SheetId) -> Self {
        Self {
            provider: self.provider,
            sheet,
            cell: self.cell,
            now_serial: self.now_serial,
            rand_seed: self.rand_seed,
            date_system: self.date_system,
            random_state: Rc::clone(&self.random_state),
            remaining_cell_visits: Rc::clone(&self.remaining_cell_visits),
            remaining_text_bytes: Rc::clone(&self.remaining_text_bytes),
            exhausted: Rc::clone(&self.exhausted),
            unhandled_budget_errors: Rc::clone(&self.unhandled_budget_errors),
            unsupported_functions: Rc::clone(&self.unsupported_functions),
            uncomputable: Rc::clone(&self.uncomputable),
            other_workbook: Rc::clone(&self.other_workbook),
            defined_name_stack: Rc::clone(&self.defined_name_stack),
            defined_name_values: Rc::clone(&self.defined_name_values),
            array_depth: Rc::clone(&self.array_depth),
            bindings: Rc::clone(&self.bindings),
            lambda_depth: Rc::clone(&self.lambda_depth),
            shared_budget: self.shared_budget.clone(),
            currency_coercion: self.currency_coercion.clone(),
            criteria_cache: Rc::clone(&self.criteria_cache),
            parse_cache: self.parse_cache,
            parsed_definitions: Rc::clone(&self.parsed_definitions),
            name_index: self.name_index,
            spill_index: self.spill_index,
            held_cells: self.held_cells,
        }
    }

    pub(crate) fn try_indexed<T>(&self, attempt: impl FnOnce() -> Option<T>) -> Option<T> {
        let cells = self.remaining_cell_visits.get();
        let text = self.remaining_text_bytes.get();
        let exhausted = self.exhausted.get();
        let errors = self.unhandled_budget_errors.get();
        let unsupported = self.unsupported_functions.get();
        let uncomputable = self.uncomputable_checkpoint();
        let random = self.random_state.get();
        let names = self.defined_name_values.borrow().insertions.len();
        let cache = self.criteria_cache.borrow().checkpoint();
        let shared = self.shared_budget.as_ref().map(|budget| {
            (
                budget.remaining.get(),
                budget.text.get(),
                budget.refused.get(),
            )
        });
        let result = attempt();
        if result.is_none() {
            self.remaining_cell_visits.set(cells);
            self.remaining_text_bytes.set(text);
            self.exhausted.set(exhausted);
            self.unhandled_budget_errors.set(errors);
            self.unsupported_functions.set(unsupported);
            self.discard_uncomputable_since(uncomputable);
            self.random_state.set(random);
            self.defined_name_values.borrow_mut().restore(names);
            self.criteria_cache.borrow_mut().restore(cache);
            if let (Some(budget), Some((cells, text, refused))) = (&self.shared_budget, shared) {
                budget.remaining.set(cells);
                budget.text.set(text);
                budget.refused.set(refused);
            }
        }
        result
    }

    /// cell visits this evaluation may still make.
    pub fn remaining_cells(&self) -> u64 {
        self.remaining_cell_visits.get()
    }

    pub(crate) fn can_consume(&self, count: u64) -> bool {
        count <= self.remaining_cell_visits.get()
            && self
                .shared_budget
                .as_ref()
                .is_none_or(|budget| budget.can_consume(count))
    }

    /// whether `consume_text(bytes)` would be granted; charges nothing.
    pub(crate) fn can_consume_text(&self, bytes: u64) -> bool {
        bytes <= self.remaining_text_bytes.get()
            && self
                .shared_budget
                .as_ref()
                .is_none_or(|budget| budget.can_consume_text(bytes))
    }

    pub(crate) fn consume_cells(&self, count: u64) -> bool {
        let remaining = self.remaining_cell_visits.get();
        if count > remaining {
            self.record_budget_error();
            return false;
        }
        if self
            .shared_budget
            .as_ref()
            .is_some_and(|budget| !budget.consume(count))
        {
            self.record_budget_error();
            return false;
        }
        self.remaining_cell_visits.set(remaining - count);
        if !exav_render_ooxml::shim::guard::work(count) {
            self.record_budget_error();
            return false;
        }
        true
    }

    /// charge `bytes` of text created or copied, as `consume_cells` charges
    /// cells: text a formula builds is memory the cell budget does not see.
    pub(crate) fn consume_text(&self, bytes: usize) -> bool {
        let bytes = bytes as u64;
        let remaining = self.remaining_text_bytes.get();
        if bytes > remaining
            || self
                .shared_budget
                .as_ref()
                .is_some_and(|budget| !budget.consume_text(bytes))
        {
            self.record_budget_error();
            return false;
        }
        self.remaining_text_bytes.set(remaining - bytes);
        if !exav_render_ooxml::shim::guard::work(bytes / 64) {
            self.record_budget_error();
            return false;
        }
        true
    }

    /// charge a value's text before it is kept.
    pub(crate) fn keep_text(&self, value: &CellValue) -> bool {
        match value {
            CellValue::Text { value } => self.consume_text(value.len()),
            _ => true,
        }
    }

    /// next draw in [0, 1) from this context's stream; advances it.
    pub(crate) fn next_random_unit(&self) -> f64 {
        let seed = self
            .random_state
            .get()
            .or(self.rand_seed)
            .unwrap_or_else(next_random_stream)
            .wrapping_add(0x9E37_79B9_7F4A_7C15);
        self.random_state.set(Some(seed));
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) >> 11) as f64 / (1u64 << 53) as f64
    }

    /// whether this evaluation was refused budget.
    pub fn exhausted(&self) -> bool {
        self.exhausted.get()
    }

    /// readies this context for another formula: a fresh budget and no state
    /// left from the last one, keeping the criteria indexes it built.
    pub fn restart(&self) {
        self.random_state.set(None);
        self.remaining_cell_visits.set(MAX_EVALUATION_CELL_VISITS);
        self.remaining_text_bytes.set(MAX_EVALUATION_TEXT_BYTES);
        self.exhausted.set(false);
        self.unhandled_budget_errors.set(0);
        self.unsupported_functions.set(0);
        self.uncomputable.borrow_mut().clear();
        self.other_workbook.set(false);
        self.defined_name_stack.borrow_mut().clear();
        *self.defined_name_values.borrow_mut() = DefinedNameValues::default();
        self.array_depth.set(0);
        self.bindings.borrow_mut().clear();
        self.lambda_depth.set(0);
    }

    /// `#NUM!`, recorded as a budget error, once this evaluation has been
    /// refused budget, so a loop stops instead of repeating refused work.
    pub(crate) fn within_budget(&self) -> Result<(), ErrorValue> {
        if self.exhausted.get() {
            self.record_budget_error();
            return Err(ErrorValue::Num);
        }
        Ok(())
    }

    pub(crate) fn budget_error_checkpoint(&self) -> u64 {
        self.unhandled_budget_errors.get()
    }

    pub(crate) fn handle_budget_errors_since(&self, checkpoint: u64) {
        self.unhandled_budget_errors
            .set(self.unhandled_budget_errors.get().min(checkpoint));
    }

    pub(crate) fn has_unhandled_budget_error(&self) -> bool {
        self.unhandled_budget_errors.get() != 0
    }

    pub(crate) fn unsupported_checkpoint(&self) -> u64 {
        self.unsupported_functions.get()
    }

    pub(crate) fn handle_unsupported_since(&self, checkpoint: u64) {
        self.unsupported_functions
            .set(self.unsupported_functions.get().min(checkpoint));
    }

    /// whether a function the engine does not implement reached this
    /// evaluation's result, rather than being answered by a handler, or an
    /// uncomputable one was called at all.
    pub fn has_unhandled_unsupported_function(&self) -> bool {
        self.unsupported_functions.get() != 0 || !self.uncomputable.borrow().is_empty()
    }

    /// notes a call the engine cannot compute, offline or at all. unlike
    /// other gaps it survives `IFERROR` and every other handler: what excel
    /// returned for the call is unknown, so no handler's answer is known
    /// either.
    pub(crate) fn record_uncomputable(&self, name: String) {
        self.uncomputable.borrow_mut().push(name);
    }

    /// notes a read of the cell at `at`: an uncomputable call keeping that
    /// cell unevaluated reaches this evaluation too.
    pub(crate) fn note_read(&self, sheet: SheetId, at: CellRef) {
        let Some(functions) = self.held_cells.and_then(|held| held.held(sheet, at)) else {
            return;
        };
        let mut called = self.uncomputable.borrow_mut();
        for name in functions {
            if !called.contains(&name) {
                called.push(name);
            }
        }
    }

    /// whether every read must pass through [`EvalContext::note_read`], so no
    /// index built for other formulas may answer for one.
    pub(crate) fn watches_reads(&self) -> bool {
        self.held_cells.is_some()
    }

    pub(crate) fn uncomputable_checkpoint(&self) -> usize {
        self.uncomputable.borrow().len()
    }

    /// forgets the uncomputable calls since `checkpoint`, for an evaluation
    /// whose value never reaches the result.
    pub(crate) fn discard_uncomputable_since(&self, checkpoint: usize) {
        self.uncomputable.borrow_mut().truncate(checkpoint);
    }

    /// the distinct uncomputable functions called, sorted.
    pub(crate) fn uncomputable_functions(&self) -> Vec<String> {
        let mut names = self.uncomputable.borrow().clone();
        names.sort_unstable();
        names.dedup();
        names
    }

    /// whether this evaluation read another workbook, directly or through a
    /// defined name. the package carries none of its cells, so the result
    /// stands in for nothing, whatever a handler made of the gap.
    pub fn read_other_workbook(&self) -> bool {
        self.other_workbook.get()
    }

    pub(crate) fn record_other_workbook(&self) {
        self.other_workbook.set(true);
        self.record_unsupported_function();
    }

    pub(crate) fn record_unsupported_function(&self) {
        self.unsupported_functions
            .set(self.unsupported_functions.get().saturating_add(1));
    }

    /// marks an array evaluation until the scope drops; a scalar formula
    /// intersects a range only outside every such scope.
    pub(crate) fn array_scope(&self) -> ArrayScope<'_> {
        self.array_depth.set(self.array_depth.get() + 1);
        ArrayScope(&self.array_depth)
    }

    fn intersects(&self) -> bool {
        self.cell.is_some() && self.array_depth.get() == 0
    }

    fn record_budget_error(&self) {
        self.exhausted.set(true);
        self.unhandled_budget_errors
            .set(self.unhandled_budget_errors.get().saturating_add(1));
    }

    pub(crate) fn binding_depth(&self) -> usize {
        self.bindings.borrow().len()
    }

    /// bind a `LET` name or `LAMBDA` parameter; `false` once the formula holds
    /// as many as it may.
    pub(crate) fn push_binding(&self, binding: Binding) -> bool {
        let mut bindings = self.bindings.borrow_mut();
        if bindings.len() >= MAX_BINDINGS {
            return false;
        }
        bindings.push(binding);
        true
    }

    pub(crate) fn truncate_bindings(&self, depth: usize) {
        self.bindings.borrow_mut().truncate(depth);
    }

    /// innermost binding for `name`, so a `LAMBDA` parameter shadows an outer
    /// `LET` name and both shadow a defined name.
    pub(crate) fn binding(&self, name: &str) -> Option<Binding> {
        self.bindings
            .borrow()
            .iter()
            .rev()
            .find(|binding| binding.matches(name))
            .cloned()
    }

    pub(crate) fn enter_lambda(&self) -> bool {
        let depth = self.lambda_depth.get();
        if depth >= MAX_LAMBDA_DEPTH {
            return false;
        }
        #[cfg(any())]
        LAMBDA_CALLS.with(|count| count.set(count.get() + 1));
        self.lambda_depth.set(depth + 1);
        true
    }

    pub(crate) fn leave_lambda(&self) {
        self.lambda_depth
            .set(self.lambda_depth.get().saturating_sub(1));
    }

    /// evaluate a bound definition with the name held on the re-entry stack.
    fn inside_defined_name<T>(
        &self,
        binding: &DefinedNameBinding,
        evaluate_definition: impl FnOnce(&Expr, &EvalContext<'_>) -> T,
    ) -> T {
        self.defined_name_stack
            .borrow_mut()
            .push(binding.key.clone());
        let value = evaluate_definition(&binding.expression, &self.for_sheet(binding.sheet));
        self.defined_name_stack.borrow_mut().pop();
        value
    }

    fn parsed_definition(&self, owner: SheetId, formula: &str) -> Option<Arc<Expr>> {
        if let Some(cache) = self.parse_cache {
            return parse_definition_cached(cache, formula, &|first, last| {
                self.is_sheet_span(owner, first, last)
            });
        }
        {
            let definitions = self.parsed_definitions.borrow();
            let lookup = |sheet| {
                definitions
                    .get(&sheet)
                    .and_then(|formulas| formulas.get(formula))
            };
            if let Some(expression) = lookup(None).or_else(|| lookup(Some(owner))) {
                return Some(Arc::clone(expression));
            }
        }
        #[cfg(any())]
        DEFINED_NAME_PARSES.with(|count| count.set(count.get() + 1));
        let (expression, contextual) = parse_with_span_tracking(formula, &|first, last| {
            self.is_sheet_span(owner, first, last)
        });
        let expression = expression.or_else(|| released_definition(formula))?;
        self.parsed_definitions
            .borrow_mut()
            .entry(contextual.then_some(owner))
            .or_default()
            .insert(formula.to_owned(), Arc::clone(&expression));
        Some(expression)
    }

    pub(crate) fn parse_formula(&self, owner: SheetId, formula: &str) -> Option<Arc<Expr>> {
        let is_span = |first: &str, last: &str| self.is_sheet_span(owner, first, last);
        match self.parse_cache {
            Some(cache) => parse_cached(cache, formula, &is_span),
            None => parse_with_sheet_span(formula, Some(&is_span))
                .ok()
                .map(Arc::new),
        }
    }

    fn is_sheet_span(&self, owner: SheetId, first: &str, last: &str) -> bool {
        self.provider.sheet_id(first).is_some()
            && self.provider.sheet_id(last).is_some()
            && match self.name_index {
                Some(graph) => graph.defined_name(owner, first),
                None => self.provider.defined_name(owner, first),
            }
            .is_none()
    }
}

/// one stream per unseeded context, so sibling cells draw different values and
/// each recalc re-draws; a process that evaluates in the same order replays the
/// same draws.
fn next_random_stream() -> u64 {
    static NEXT_STREAM: AtomicU64 = AtomicU64::new(0);
    NEXT_STREAM.fetch_add(0x2545_F491_4F6C_DD1D, Ordering::Relaxed)
}

/// Sheet-independent ASTs shared by graph build and recalculation.
pub(crate) type ParseCache = Mutex<HashMap<String, Arc<Expr>>>;
type ParsedDefinitions = HashMap<Option<SheetId>, HashMap<String, Arc<Expr>>>;

pub(crate) fn parse_cached(
    cache: &ParseCache,
    src: &str,
    is_span: &SheetSpan<'_>,
) -> Option<Arc<Expr>> {
    if let Some(expr) = cache.lock().expect("parse cache poisoned").get(src) {
        return Some(Arc::clone(expr));
    }
    let (expr, contextual) = parse_with_span_tracking(src, is_span);
    let expr = expr?;
    if !contextual {
        cache
            .lock()
            .expect("parse cache poisoned")
            .insert(src.to_string(), Arc::clone(&expr));
    }
    Some(expr)
}

pub(crate) fn parse_definition_cached(
    cache: &ParseCache,
    source: &str,
    is_span: &SheetSpan<'_>,
) -> Option<Arc<Expr>> {
    parse_cached(cache, source, is_span).or_else(|| released_definition(source))
}

fn released_definition(source: &str) -> Option<Arc<Expr>> {
    parse_released_definition(source).ok().map(Arc::new)
}

fn parse_with_span_tracking(src: &str, is_span: &SheetSpan<'_>) -> (Option<Arc<Expr>>, bool) {
    let contextual = Cell::new(false);
    let expr = parse_with_sheet_span(
        src,
        Some(&|first, last| {
            contextual.set(true);
            is_span(first, last)
        }),
    )
    .ok()
    .map(Arc::new);
    (expr, contextual.get())
}

pub(crate) fn err(value: ErrorValue) -> CellValue {
    CellValue::Error { value }
}

pub(crate) fn num(value: f64) -> CellValue {
    if value.is_finite() {
        CellValue::Number { value }
    } else {
        err(ErrorValue::Num)
    }
}

/// text a formula built, charged to the text budget.
pub(crate) fn text(ctx: &EvalContext<'_>, value: impl Into<String>) -> CellValue {
    let value = value.into();
    if value.chars().count() > MAX_CELL_TEXT_CHARS {
        err(ErrorValue::Value)
    } else {
        kept(ctx, CellValue::Text { value })
    }
}

/// text whose bytes were charged before it was built.
pub(crate) fn text_unmetered(value: String) -> CellValue {
    if value.chars().count() > MAX_CELL_TEXT_CHARS {
        err(ErrorValue::Value)
    } else {
        CellValue::Text { value }
    }
}

/// `value` once its text is charged, or the budget error in its place.
pub(crate) fn kept(ctx: &EvalContext<'_>, value: CellValue) -> CellValue {
    if ctx.keep_text(&value) {
        value
    } else {
        err(ErrorValue::Num)
    }
}

pub(crate) fn boolean(value: bool) -> CellValue {
    CellValue::Bool { value }
}

fn is_grouped_formula(source: &str, ctx: &EvalContext<'_>) -> bool {
    let source = formula_source(source.trim()).trim();
    if !source.starts_with('(') || !source.ends_with(')') {
        return false;
    }
    let is_span = |first: &str, last: &str| ctx.is_sheet_span(ctx.sheet, first, last);
    let Ok(tokens) = lex_for_evaluation(source, Some(&is_span)) else {
        return false;
    };
    let mut depth = 0;
    for token in tokens {
        match token.kind {
            TokKind::LParen => depth += 1,
            TokKind::RParen => {
                depth -= 1;
                if depth == 0 {
                    return token.end == source.len();
                }
            }
            _ => {}
        }
    }
    false
}

pub(crate) fn evaluate_cell_formula(
    expr: &Expr,
    ctx: &EvalContext<'_>,
    source: Option<&str>,
) -> CellValue {
    let Expr::Binary {
        op: op @ (BinaryOp::Add | BinaryOp::Sub),
        lhs,
        rhs,
    } = expr
    else {
        return evaluate(expr, ctx);
    };

    const RELATIVE_TOLERANCE: f64 = 4.0 * f64::EPSILON;
    eval_binary(lhs, rhs, ctx, |lv, rv| {
        apply_arithmetic(lv, rv, ctx, |a, b| {
            let result = arithmetic(*op, a, b);
            if let CellValue::Number { value } = result
                && a.is_finite()
                && b.is_finite()
                && value != 0.0
                && value.abs() <= RELATIVE_TOLERANCE * a.abs().max(b.abs())
                && source.is_some_and(|s| !is_grouped_formula(s, ctx))
            {
                return num(0.0);
            }
            result
        })
    })
}

/// evaluate an expression against a cell provider.
pub fn evaluate(expr: &Expr, ctx: &EvalContext<'_>) -> CellValue {
    match expr {
        Expr::Number(n) => num(*n),
        Expr::Text(s) => kept(ctx, CellValue::Text { value: s.clone() }),
        Expr::Bool(b) => CellValue::Bool { value: *b },
        Expr::Error(e) => err(*e),
        Expr::Ref { sheet, cell } => resolve_ref(sheet, *cell, ctx),
        Expr::Range { .. } | Expr::ColumnRange { .. } | Expr::RowRange { .. } => {
            match as_area(expr, ctx) {
                Some(area) => intersect(area, ctx),
                None => err(ErrorValue::Value),
            }
        }
        Expr::RangeJoin { start, end } => match range_join_area(start, end, ctx) {
            Ok(area) => intersect(area, ctx),
            Err(error) => err(error),
        },
        Expr::TableRef { table, spec } => match table_area(table, spec, ctx) {
            Ok(area) => intersect(area, ctx),
            Err(error) => err(error),
        },
        Expr::Name { scope, name } => match bound(scope, name, ctx) {
            Some(binding) => kept(ctx, binding.scalar()),
            None => evaluate_defined_name(scope, name, ctx),
        },
        Expr::Unary { op, expr } => coerced(&evaluate(expr, ctx), ctx, |v| apply_unary(*op, v)),
        Expr::Binary { op, lhs, rhs } => {
            eval_binary(lhs, rhs, ctx, |lv, rv| apply_binary(*op, lv, rv, ctx))
        }
        Expr::Percent(inner) => coerced(&evaluate(inner, ctx), ctx, apply_percent),
        Expr::Literal(value) => kept(ctx, normalize_provider_value(value.clone())),
        Expr::ArrayLiteral { .. } => crate::xlsx_calc::array::evaluate_array(expr, ctx).into_scalar(),
        Expr::FuncCall { func, name, args } => match func {
            Some(_)
                if crate::xlsx_calc::array::is_array_builtin(name) && crate::xlsx_calc::array::args_need_array(args) =>
            {
                evaluate_array(expr, ctx).into_scalar()
            }
            Some(f) => f.call(args, ctx),
            None if crate::xlsx_calc::array::is_array_builtin(name) => evaluate_array(expr, ctx).into_scalar(),
            None => err(unimplemented_call(name, ctx)),
        },
    }
}

/// a call to a function the engine has no implementation for. one no
/// offline engine can compute is `#VALUE!`, what excel shows without the
/// service it needs; any other name is excel's own `#NAME?`. the engine
/// cannot tell a typo from a function excel knows, so either call survives a
/// handler, whose answer is known no better than the call's.
pub(crate) fn unimplemented_call(name: &str, ctx: &EvalContext<'_>) -> ErrorValue {
    match crate::xlsx_calc::functions::uncomputable(name) {
        Some(name) => {
            ctx.record_uncomputable(name);
            ErrorValue::Value
        }
        None => {
            ctx.record_unsupported_function();
            ctx.record_uncomputable(crate::xlsx_calc::functions::bare_name(name).to_owned());
            ErrorValue::Name
        }
    }
}

/// a reference read as one value. a scalar formula takes the cell on its own
/// row or column, as excel's implicit intersection does; `#VALUE!` when there
/// is none, and always inside array evaluation.
fn intersect(area: Area, ctx: &EvalContext<'_>) -> CellValue {
    let along = |start: u32, len: usize, at: Option<u32>| match len {
        1 => Some(0),
        _ => at
            .filter(|at| (start..start.saturating_add(len as u32)).contains(at))
            .map(|at| (at - start) as usize),
    };
    let at = ctx.cell.filter(|_| ctx.intersects());
    let row = along(area.start.row, area.rows, at.map(|at| at.row));
    let col = along(area.start.col, area.cols, at.map(|at| at.col));
    match (row, col) {
        (Some(row), Some(col)) => area.get(ctx, row, col).unwrap_or_else(err),
        _ => err(ErrorValue::Value),
    }
}

/// a defined name identified by the sheet its lookup resolved against.
type DefinedNameKey = (SheetId, String);

/// each name's value, whether it reached an engine gap, and the uncomputable
/// functions it called, per intersection mode.
#[derive(Default)]
struct DefinedNameValues {
    values: HashMap<(DefinedNameKey, bool), (CellValue, bool, Vec<String>)>,
    insertions: Vec<(DefinedNameKey, bool)>,
}

impl DefinedNameValues {
    fn restore(&mut self, checkpoint: usize) {
        while self.insertions.len() > checkpoint {
            if let Some(key) = self.insertions.pop() {
                self.values.remove(&key);
            }
        }
    }
}

/// a defined name resolved to its parsed definition plus the sheet that
/// definition's unqualified refs bind to.
struct DefinedNameBinding {
    key: DefinedNameKey,
    expression: Arc<Expr>,
    sheet: SheetId,
}

/// a name's value is stable for the life of a context, so each one is expanded
/// at most once per intersection mode: without the memo a chain of `A=B+B`
/// definitions costs 2^n. a hit replays the engine gap the expansion recorded,
/// which a handler may have cleared since.
fn evaluate_defined_name(scope: &Option<String>, name: &str, ctx: &EvalContext<'_>) -> CellValue {
    let key = match defined_name_key(scope, name, ctx) {
        Ok(key) => key,
        Err(error) => return err(error),
    };
    let memo = (key, ctx.intersects());
    if let Some((cached, gap, uncomputable)) = ctx.defined_name_values.borrow().values.get(&memo) {
        if *gap {
            ctx.record_unsupported_function();
        }
        for name in uncomputable {
            ctx.record_uncomputable(name.clone());
        }
        return cached.clone();
    }
    let (key, intersects) = memo;
    let binding = match bind_defined_name(key, name, ctx) {
        Ok(binding) => binding,
        Err(error) => return err(error),
    };
    let checkpoint = ctx.unsupported_checkpoint();
    let called = ctx.uncomputable_checkpoint();
    let value = ctx.inside_defined_name(&binding, evaluate);
    let gap = ctx.unsupported_checkpoint() > checkpoint;
    let uncomputable = ctx
        .uncomputable
        .borrow()
        .get(called..)
        .map(<[String]>::to_vec)
        .unwrap_or_default();
    let mut names = ctx.defined_name_values.borrow_mut();
    let memo = (binding.key, intersects);
    names.insertions.push(memo.clone());
    names
        .values
        .insert(memo, (value.clone(), gap, uncomputable));
    value
}

fn defined_name_key(
    scope: &Option<String>,
    name: &str,
    ctx: &EvalContext<'_>,
) -> Result<DefinedNameKey, ErrorValue> {
    let lookup_sheet = resolve_sheet(scope, ctx).ok_or(ErrorValue::Ref)?;
    Ok((lookup_sheet, name.to_lowercase()))
}

/// Parses a name's definition, refusing re-entry, and charges the work budget.
fn bind_defined_name(
    key: DefinedNameKey,
    name: &str,
    ctx: &EvalContext<'_>,
) -> Result<DefinedNameBinding, ErrorValue> {
    {
        let stack = ctx.defined_name_stack.borrow();
        if stack.contains(&key) {
            return Err(ErrorValue::Name);
        }
        if stack.len() >= MAX_DEFINED_NAME_DEPTH {
            return Err(ErrorValue::Num);
        }
    }
    let names = ctx
        .provider
        .workbook()
        .map_or(0, |book| book.defined_names.len() as u64);
    if !ctx.consume_cells(1 + names / 64) {
        return Err(ErrorValue::Num);
    }
    let defined = match ctx.name_index {
        Some(graph) => graph.defined_name(key.0, name),
        None => ctx.provider.defined_name(key.0, name),
    }
    .ok_or(ErrorValue::Name)?;
    let formula = defined
        .formula
        .strip_prefix('=')
        .unwrap_or(&defined.formula);
    let sheet = defined.local_sheet.unwrap_or(key.0);
    let expression = ctx.parsed_definition(sheet, formula).ok_or_else(|| {
        if mentions_workbook_index(formula) {
            ctx.record_other_workbook();
        } else if formula.contains('[') {
            ctx.record_unsupported_function();
        }
        ErrorValue::Name
    })?;
    if reads_other_workbook(&expression) {
        ctx.record_other_workbook();
    }
    #[cfg(any())]
    DEFINED_NAME_EXPANSIONS.with(|count| count.set(count.get() + 1));
    Ok(DefinedNameBinding {
        key,
        expression,
        sheet,
    })
}

/// the `LET`/`LAMBDA` binding a bare name stands for, if any. a sheet
/// qualifier always means a defined name.
pub(crate) fn bound(scope: &Option<String>, name: &str, ctx: &EvalContext<'_>) -> Option<Binding> {
    match scope {
        Some(_) => None,
        None => ctx.binding(name),
    }
}

/// resolve a possibly sheet-qualified cell reference to its stored value.
pub(crate) fn resolve_ref(
    sheet: &Option<String>,
    cell: CellRef,
    ctx: &EvalContext<'_>,
) -> CellValue {
    let Some(sid) = resolve_sheet(sheet, ctx) else {
        return err(ErrorValue::Ref);
    };
    if !ctx.consume_cells(1) {
        return err(ErrorValue::Num);
    }
    ctx.note_read(sid, cell);
    kept(
        ctx,
        normalize_cow(ctx.provider.value_cow(sid, cell)).into_owned(),
    )
}

/// resolve a possibly sheet-qualified name to its sheet id (`None` -> the
/// context sheet). returns `None` only when a named sheet does not exist.
pub(crate) fn resolve_sheet(sheet: &Option<String>, ctx: &EvalContext<'_>) -> Option<SheetId> {
    match sheet {
        Some(name) if is_path_qualifier(name) => missing_sheet(name, ctx),
        Some(name) => ctx
            .provider
            .sheet_id(name)
            .or_else(|| missing_sheet(name, ctx)),
        None => Some(ctx.sheet),
    }
}

/// a sheet qualifier the workbook does not hold. one that names another
/// workbook (`[1]Sheet`; a sheet name cannot contain `[`) is an engine gap,
/// since the package carries none of that workbook's cells.
fn missing_sheet(name: &str, ctx: &EvalContext<'_>) -> Option<SheetId> {
    if names_other_workbook(name) {
        ctx.record_other_workbook();
    } else if name.contains('[') {
        ctx.record_unsupported_function();
    }
    None
}

pub(crate) fn apply_unary(op: UnaryOp, v: &CellValue) -> CellValue {
    // the lotus-style leading `+` passes its operand through whatever it is,
    // so `+A1` on text is that text; only negation needs a number
    if op == UnaryOp::Plus {
        return v.clone();
    }
    match to_number(v) {
        Ok(n) => num(-n),
        Err(e) => err(e),
    }
}

pub(crate) fn apply_percent(v: &CellValue) -> CellValue {
    match to_number(v) {
        Ok(n) => num(n / 100.0),
        Err(e) => err(e),
    }
}

fn eval_binary(
    lhs: &Expr,
    rhs: &Expr,
    ctx: &EvalContext<'_>,
    apply: impl FnOnce(&CellValue, &CellValue) -> CellValue,
) -> CellValue {
    let lv = evaluate(lhs, ctx);
    if let CellValue::Error { value } = lv {
        return err(value);
    }
    let rv = evaluate(rhs, ctx);
    if let CellValue::Error { value } = rv {
        return err(value);
    }
    apply(&lv, &rv)
}

/// the operator itself, over values already evaluated; errors propagate
/// leftmost-first.
pub(crate) fn apply_binary(
    op: BinaryOp,
    lv: &CellValue,
    rv: &CellValue,
    ctx: &EvalContext<'_>,
) -> CellValue {
    if let CellValue::Error { value } = lv {
        return err(*value);
    }
    if let CellValue::Error { value } = rv {
        return err(*value);
    }
    match op {
        BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Pow => {
            apply_arithmetic(lv, rv, ctx, |a, b| arithmetic(op, a, b))
        }
        BinaryOp::Concat => {
            let a = match to_text(lv) {
                Ok(s) => s,
                Err(e) => return err(e),
            };
            let b = match to_text(rv) {
                Ok(s) => s,
                Err(e) => return err(e),
            };
            if !ctx.consume_text(a.len() + b.len()) {
                return err(ErrorValue::Num);
            }
            text_unmetered(a + &b)
        }
        _ => compare(op, lv, rv),
    }
}

fn apply_arithmetic(
    lv: &CellValue,
    rv: &CellValue,
    ctx: &EvalContext<'_>,
    apply: impl FnOnce(f64, f64) -> CellValue,
) -> CellValue {
    let a = match operand(lv, ctx) {
        Ok(n) => n,
        Err(e) => return err(e),
    };
    let b = match operand(rv, ctx) {
        Ok(n) => n,
        Err(e) => return err(e),
    };
    apply(a, b)
}

/// excel reads date text as a number through the author's locale, which the
/// file does not record, so failing to coerce such text is an engine gap
/// rather than `#VALUE!`.
fn date_text_gap(operand: &CellValue, ctx: &EvalContext<'_>) {
    if let CellValue::Text { value } = operand
        && crate::xlsx_calc::functions::datetime::is_date_text(value)
    {
        ctx.record_unsupported_function();
    }
}

fn operand(value: &CellValue, ctx: &EvalContext<'_>) -> Result<f64, ErrorValue> {
    ctx.number(value).or_else(|error| {
        year_first_serial(value, ctx).ok_or_else(|| {
            date_text_gap(value, ctx);
            error
        })
    })
}

/// text that spells a date year first, as the serial an operator reads.
fn year_first_serial(value: &CellValue, ctx: &EvalContext<'_>) -> Option<f64> {
    match value {
        CellValue::Text { value } => {
            crate::xlsx_calc::functions::datetime::year_first_date_text(value, ctx.date_system)
        }
        _ => None,
    }
}

/// a numeric operator over one value; see [`date_text_gap`].
pub(crate) fn coerced(
    value: &CellValue,
    ctx: &EvalContext<'_>,
    apply: impl Fn(&CellValue) -> CellValue,
) -> CellValue {
    let result = apply(value);
    if matches!(
        result,
        CellValue::Error {
            value: ErrorValue::Value
        }
    ) {
        if let Ok(serial) = ctx
            .number(value)
            .or_else(|_| year_first_serial(value, ctx).ok_or(ErrorValue::Value))
        {
            return apply(&num(serial));
        }
        date_text_gap(value, ctx);
    }
    result
}

fn arithmetic(op: BinaryOp, a: f64, b: f64) -> CellValue {
    match op {
        BinaryOp::Add => num(a + b),
        BinaryOp::Sub => num(a - b),
        BinaryOp::Mul => num(a * b),
        BinaryOp::Div => {
            if b == 0.0 {
                err(ErrorValue::Div0)
            } else {
                num(a / b)
            }
        }
        BinaryOp::Pow => {
            let r = fmath::pow(a, b);
            if r.is_finite() {
                num(r)
            } else {
                err(ErrorValue::Num)
            }
        }
        _ => unreachable!("non-arithmetic op"),
    }
}

fn compare(op: BinaryOp, lv: &CellValue, rv: &CellValue) -> CellValue {
    use std::cmp::Ordering::*;
    let ord = cmp_values(lv, rv);
    let result = match op {
        BinaryOp::Eq => ord == Equal,
        BinaryOp::Ne => ord != Equal,
        BinaryOp::Lt => ord == Less,
        BinaryOp::Le => ord != Greater,
        BinaryOp::Gt => ord == Greater,
        BinaryOp::Ge => ord != Less,
        _ => unreachable!("non-comparison op"),
    };
    CellValue::Bool { value: result }
}

/// excel cross-type ordering: number < text < bool; blanks adopt the other
/// operand's type (0 / "" / false); text compares case-insensitively.
pub(crate) fn cmp_values(a: &CellValue, b: &CellValue) -> std::cmp::Ordering {
    use CellValue::*;
    use std::cmp::Ordering::Equal;
    match (a, b) {
        (Number { value: x }, Number { value: y }) => x.partial_cmp(y).unwrap_or(Equal),
        (Text { value: x }, Text { value: y }) => cmp_text(x, y),
        (Bool { value: x }, Bool { value: y }) => x.cmp(y),
        (Empty, Empty) => Equal,
        (Empty, Number { value: y }) => 0.0_f64.partial_cmp(y).unwrap_or(Equal),
        (Number { value: x }, Empty) => x.partial_cmp(&0.0).unwrap_or(Equal),
        (Empty, Text { value: y }) => cmp_text("", y),
        (Text { value: x }, Empty) => cmp_text(x, ""),
        (Empty, Bool { value: y }) => false.cmp(y),
        (Bool { value: x }, Empty) => x.cmp(&false),
        _ => type_rank(a).cmp(&type_rank(b)),
    }
}

pub(crate) fn cmp_text(a: &str, b: &str) -> std::cmp::Ordering {
    a.to_lowercase()
        .chars()
        .map(collation_key)
        .cmp(b.to_lowercase().chars().map(collation_key))
}

/// excel orders text by a collation rather than by code point: punctuation
/// and symbols come before digits, and digits before letters. that is what
/// puts `[Person_1]` above `[Person_10]`, where `]` against `0` would not.
fn collation_key(ch: char) -> (u8, char) {
    let class = if ch.is_alphabetic() {
        2
    } else if ch.is_numeric() {
        1
    } else {
        0
    };
    (class, ch)
}

fn type_rank(v: &CellValue) -> u8 {
    match v {
        CellValue::Empty | CellValue::Number { .. } => 0,
        CellValue::Text { .. } => 1,
        CellValue::Bool { .. } => 2,
        CellValue::Error { .. } => 3,
    }
}

/// coerce a value to a number for arithmetic. numeric text coerces (excel),
/// non-numeric text is #VALUE!, errors propagate.
pub(crate) fn to_number(v: &CellValue) -> Result<f64, ErrorValue> {
    match v {
        CellValue::Empty => Ok(0.0),
        CellValue::Number { value } if value.is_finite() => Ok(*value),
        CellValue::Number { .. } => Err(ErrorValue::Num),
        CellValue::Bool { value } => Ok(if *value { 1.0 } else { 0.0 }),
        CellValue::Text { value } => parse_num(value).ok_or(ErrorValue::Value),
        CellValue::Error { value } => Err(*value),
    }
}

pub(crate) fn to_text(v: &CellValue) -> Result<String, ErrorValue> {
    match v {
        CellValue::Empty => Ok(String::new()),
        CellValue::Number { value } => Ok(format_number(*value)),
        CellValue::Bool { value } => Ok(if *value { "TRUE" } else { "FALSE" }.to_string()),
        CellValue::Text { value } => Ok(value.clone()),
        CellValue::Error { value } => Err(*value),
    }
}

pub(crate) fn to_bool(v: &CellValue) -> Result<bool, ErrorValue> {
    match v {
        CellValue::Empty => Ok(false),
        CellValue::Bool { value } => Ok(*value),
        CellValue::Number { value } => Ok(*value != 0.0),
        CellValue::Text { value } => {
            if value.eq_ignore_ascii_case("true") {
                Ok(true)
            } else if value.eq_ignore_ascii_case("false") {
                Ok(false)
            } else {
                Err(ErrorValue::Value)
            }
        }
        CellValue::Error { value } => Err(*value),
    }
}

pub(crate) fn parse_num(s: &str) -> Option<f64> {
    let s = s.trim();
    if let Ok(value) = s.parse::<f64>() {
        return value.is_finite().then_some(value);
    }
    if let Some(rest) = s.strip_suffix('%') {
        return parse_num(rest).map(|value| value / 100.0);
    }
    parse_mixed_fraction(s).or_else(|| parse_clock(s))
}

/// a mixed number — `"1 1/4"` — as excel coerces it. a bare `"1/4"` is not
/// one: excel reads that as a date, so it stays for the caller to refuse.
fn parse_mixed_fraction(s: &str) -> Option<f64> {
    let (whole, fraction) = s.split_once(' ')?;
    let (numerator, denominator) = fraction.trim_start().split_once('/')?;
    let digits = |text: &str| {
        (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| text.parse::<f64>().ok())
            .flatten()
    };
    let (sign, whole) = match whole.strip_prefix('-') {
        Some(rest) => (-1.0, rest),
        None => (1.0, whole.strip_prefix('+').unwrap_or(whole)),
    };
    let whole = digits(whole)?;
    let numerator = digits(numerator)?;
    let denominator = digits(denominator).filter(|value| *value != 0.0)?;
    Some(sign * (whole + numerator / denominator))
}

/// a text time — `"0:15"`, `"12:30:45"`, either with a meridiem — as the
/// fraction of a day excel coerces it to.
pub(crate) fn parse_clock(s: &str) -> Option<f64> {
    let (body, pm) = match s.to_ascii_uppercase() {
        upper if upper.ends_with("AM") => (s[..s.len() - 2].trim_end(), Some(false)),
        upper if upper.ends_with("PM") => (s[..s.len() - 2].trim_end(), Some(true)),
        _ => (s, None),
    };
    let mut parts = body.split(':');
    let hour: f64 = parts.next()?.trim().parse().ok()?;
    let minute: f64 = parts.next()?.trim().parse().ok()?;
    let second: f64 = match parts.next() {
        Some(text) => text.trim().parse().ok()?,
        None => 0.0,
    };
    if parts.next().is_some() || !(0.0..60.0).contains(&minute) || !(0.0..60.0).contains(&second) {
        return None;
    }
    if hour < 0.0 || hour.fract() != 0.0 || minute.fract() != 0.0 {
        return None;
    }
    let hour = match pm {
        Some(_) if !(1.0..=12.0).contains(&hour) => return None,
        Some(true) if hour < 12.0 => hour + 12.0,
        Some(false) if hour == 12.0 => 0.0,
        _ => hour,
    };
    Some((hour * 3600.0 + minute * 60.0 + second) / 86400.0)
}

/// the longest plain form, sign excluded, excel writes for a number in text;
/// a longer one switches to scientific notation.
const PLAIN_TEXT_CHARS: usize = 20;

/// a number as excel writes it into text: rounded to 15 significant digits
/// without trailing zeros, plain unless that takes more than
/// [`PLAIN_TEXT_CHARS`] characters, then scientific with a signed exponent
/// of at least two digits. so `0.1+0.2` reads as "0.3", 10^19 as
/// "10000000000000000000", 10^20 as "1E+20" and 10^-19 as "1E-19".
pub(crate) fn format_number(x: f64) -> String {
    if x == 0.0 || !x.is_finite() {
        return exact_number_text(x);
    }
    let scientific = format!("{:.14e}", x.abs());
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let digits = digits.trim_end_matches('0');
    let sign = if x < 0.0 { "-" } else { "" };
    let magnitude = exponent.unsigned_abs() as usize;
    let plain_chars = if exponent < 0 {
        magnitude + 1 + digits.len()
    } else if digits.len() <= magnitude + 1 {
        magnitude + 1
    } else {
        digits.len() + 1
    };
    if plain_chars > PLAIN_TEXT_CHARS {
        let (head, tail) = digits.split_at(1);
        let point = if tail.is_empty() { "" } else { "." };
        let exponent_sign = if exponent < 0 { '-' } else { '+' };
        return format!("{sign}{head}{point}{tail}E{exponent_sign}{magnitude:02}");
    }
    if exponent < 0 {
        let zeros = "0".repeat(magnitude - 1);
        return format!("{sign}0.{zeros}{digits}");
    }
    let whole = magnitude + 1;
    if digits.len() <= whole {
        format!("{sign}{digits:0<whole$}")
    } else {
        format!("{sign}{}.{}", &digits[..whole], &digits[whole..])
    }
}

/// a number as the shortest text that reads back as the same double, for
/// keys and formula text that must not merge distinct values.
pub(crate) fn exact_number_text(n: f64) -> String {
    if n == 0.0 {
        return "0".to_string();
    }
    if n == n.trunc() && n.abs() < 1e15 {
        return format!("{}", n as i64);
    }
    format!("{n}")
}

/// a reference cut to the extent the sheet uses, so a whole-column or
/// whole-row argument costs the authored data rather than a million blanks.
pub(crate) fn bound_area(mut area: Area, ctx: &EvalContext<'_>) -> Area {
    if area.rows >= crate::xlsx_model::MAX_ROWS as usize {
        area.rows = used_height(&area, ctx);
    }
    if area.cols >= crate::xlsx_model::MAX_COLS as usize {
        area.cols = used_width(&area, ctx);
    }
    area
}

pub(crate) fn used_height(area: &Area, ctx: &EvalContext<'_>) -> usize {
    (ctx.provider.used_rows(area.sheet) as usize)
        .saturating_sub(area.start.row as usize)
        .max(1)
}

pub(crate) fn used_width(area: &Area, ctx: &EvalContext<'_>) -> usize {
    (ctx.provider.used_cols(area.sheet) as usize)
        .saturating_sub(area.start.col as usize)
        .max(1)
}

/// a resolved rectangular reference: absolute top-left plus dimensions on a
/// known sheet, for positional access by function modules.
#[derive(Clone, Copy)]
pub(crate) struct Area {
    pub sheet: SheetId,
    pub start: CellRef,
    pub rows: usize,
    pub cols: usize,
}

impl Area {
    /// value at 0-based `(row, col)` within the area.
    pub(crate) fn get(
        &self,
        ctx: &EvalContext<'_>,
        row: usize,
        col: usize,
    ) -> Result<CellValue, ErrorValue> {
        let value = self.get_ref(ctx, row, col)?;
        if !ctx.keep_text(&value) {
            return Err(ErrorValue::Num);
        }
        Ok(value.into_owned())
    }

    /// borrowed variant of `get` for callers that only inspect the value.
    pub(crate) fn get_ref<'p>(
        &self,
        ctx: &EvalContext<'p>,
        row: usize,
        col: usize,
    ) -> Result<Cow<'p, CellValue>, ErrorValue> {
        if !ctx.consume_cells(1) {
            return Err(ErrorValue::Num);
        }
        Ok(self.get_unmetered_ref(ctx, row, col))
    }

    pub(crate) fn get_unmetered_ref<'p>(
        &self,
        ctx: &EvalContext<'p>,
        row: usize,
        col: usize,
    ) -> Cow<'p, CellValue> {
        let cell = CellRef::new(self.start.row + row as u32, self.start.col + col as u32);
        ctx.note_read(self.sheet, cell);
        normalize_cow(ctx.provider.value_cow(self.sheet, cell))
    }

    /// all values in row-major order, borrowed where the provider can lend them.
    pub(crate) fn values_ref<'p>(
        &self,
        ctx: &EvalContext<'p>,
    ) -> Result<Vec<Cow<'p, CellValue>>, ErrorValue> {
        // reading a whole-column or whole-row band for its values costs the
        // extent the sheet reaches; the blanks past it contribute nothing and
        // would spend the recalculation's budget on the address space
        bound_area(*self, ctx).cells_ref(ctx)
    }

    /// every cell of exactly this rectangle, row-major, for an area already
    /// cut to an extent it shares with others.
    pub(crate) fn cells_ref<'p>(
        &self,
        ctx: &EvalContext<'p>,
    ) -> Result<Vec<Cow<'p, CellValue>>, ErrorValue> {
        let count = self.cell_count().ok_or(ErrorValue::Num)?;
        if !ctx.consume_cells(count) {
            return Err(ErrorValue::Num);
        }
        let capacity = usize::try_from(count).map_err(|_| ErrorValue::Num)?;
        let mut out = Vec::with_capacity(capacity);
        for row in 0..self.rows {
            for col in 0..self.cols {
                out.push(self.get_unmetered_ref(ctx, row, col));
            }
        }
        Ok(out)
    }

    /// the cells a read of `read` values left unread past the used extent,
    /// every one of them blank.
    pub(crate) fn unread(&self, read: u64) -> u64 {
        self.cell_count().unwrap_or(0).saturating_sub(read)
    }

    pub(crate) fn cell_count(&self) -> Option<u64> {
        u64::try_from(self.rows)
            .ok()?
            .checked_mul(u64::try_from(self.cols).ok()?)
    }
}

/// the rectangle a reference argument designates, or the error excel reports
/// for it: an unresolved name is #NAME? wherever it appears, not a bad value.
pub(crate) fn required_area(arg: &Expr, ctx: &EvalContext<'_>) -> Result<Area, ErrorValue> {
    match as_area(arg, ctx) {
        Some(area) => Ok(area),
        None => match evaluate(arg, ctx) {
            CellValue::Error { value } => Err(value),
            _ => Err(ErrorValue::Value),
        },
    }
}

/// the areas a `(a,b)` union designates, nested unions flattened in order;
/// `None` when `arg` is not a union.
pub(crate) fn union_areas(
    arg: &Expr,
    ctx: &EvalContext<'_>,
) -> Option<Result<Vec<Area>, ErrorValue>> {
    match arg {
        Expr::FuncCall {
            func: Some(crate::xlsx_calc::functions::Func::Union),
            args,
            ..
        } => Some(member_areas(args, ctx)),
        _ => None,
    }
}

/// every member of a union must be a reference, all on one sheet.
fn member_areas(members: &[Expr], ctx: &EvalContext<'_>) -> Result<Vec<Area>, ErrorValue> {
    let mut areas = Vec::new();
    for member in members {
        match union_areas(member, ctx) {
            Some(nested) => areas.extend(nested?),
            None => areas.push(required_area(member, ctx)?),
        }
    }
    if areas.iter().any(|area| area.sheet != areas[0].sheet) {
        return Err(ErrorValue::Value);
    }
    Ok(areas)
}

/// interpret an argument as a rectangular reference (1x1 for single cells);
/// `None` for non-references, unknown sheets, and reference functions whose
/// result is #REF!.
pub(crate) fn as_area(arg: &Expr, ctx: &EvalContext<'_>) -> Option<Area> {
    match arg {
        Expr::FuncCall { name, args, .. } if name.eq_ignore_ascii_case("OFFSET") => {
            crate::xlsx_calc::functions::lookups::offset_area(args, ctx).ok()
        }
        Expr::FuncCall { name, args, .. } if name.eq_ignore_ascii_case("INDIRECT") => {
            crate::xlsx_calc::functions::lookups::indirect_area(args, ctx).ok()
        }
        Expr::FuncCall { name, args, .. } if name.eq_ignore_ascii_case("INDEX") => {
            crate::xlsx_calc::functions::lookups::index_area(args, ctx).ok()
        }
        Expr::FuncCall { name, args, .. } if crate::xlsx_calc::functions::grouping::trims(name) => {
            crate::xlsx_calc::functions::grouping::trim_area(name, args, ctx).and_then(Result::ok)
        }
        Expr::Ref { sheet, cell } => Some(Area {
            sheet: resolve_sheet(sheet, ctx)?,
            start: *cell,
            rows: 1,
            cols: 1,
        }),
        Expr::Range { sheet, range } => Some(Area {
            sheet: resolve_sheet(sheet, ctx)?,
            start: range.start,
            rows: (range.end.row - range.start.row + 1) as usize,
            cols: (range.end.col - range.start.col + 1) as usize,
        }),
        Expr::ColumnRange { sheet, range } => Some(Area {
            sheet: resolve_sheet(sheet, ctx)?,
            start: CellRef::new(0, range.start),
            rows: crate::xlsx_model::addr::MAX_ROWS as usize,
            cols: (range.end - range.start + 1) as usize,
        }),
        Expr::RowRange { sheet, range } => Some(Area {
            sheet: resolve_sheet(sheet, ctx)?,
            start: CellRef::new(range.start, 0),
            rows: (range.end - range.start + 1) as usize,
            cols: crate::xlsx_model::addr::MAX_COLS as usize,
        }),
        Expr::RangeJoin { start, end } => range_join_area(start, end, ctx).ok(),
        Expr::TableRef { table, spec } => table_area(table, spec, ctx).ok(),
        Expr::Name { scope, name } => {
            if let Some(binding) = bound(scope, name, ctx) {
                return binding.reference().and_then(|expr| as_area(expr, ctx));
            }
            let key = defined_name_key(scope, name, ctx).ok()?;
            let definition = bind_defined_name(key, name, ctx).ok()?;
            ctx.inside_defined_name(&definition, as_area)
        }
        _ => None,
    }
}

/// an argument resolved as a reference once: its rectangle, the error a
/// reference function in it reports, or `None` for a value to compute instead.
/// a caller that keeps the error never evaluates a failed reference again.
pub(crate) fn resolve_area(arg: &Expr, ctx: &EvalContext<'_>) -> Option<Result<Area, ErrorValue>> {
    match arg {
        Expr::FuncCall { name, args, .. } if name.eq_ignore_ascii_case("OFFSET") => {
            Some(crate::xlsx_calc::functions::lookups::offset_area(args, ctx))
        }
        Expr::FuncCall { name, args, .. } if name.eq_ignore_ascii_case("INDIRECT") => {
            Some(crate::xlsx_calc::functions::lookups::indirect_area(args, ctx))
        }
        // a computed source is no reference, so the array form indexes it
        Expr::FuncCall { name, args, .. }
            if name.eq_ignore_ascii_case("INDEX") && (2..=3).contains(&args.len()) =>
        {
            let area = resolve_area(&args[0], ctx)?;
            Some(area.and_then(|area| crate::xlsx_calc::functions::lookups::index_within(area, args, ctx)))
        }
        Expr::FuncCall { name, args, .. } if crate::xlsx_calc::functions::grouping::trims(name) => {
            crate::xlsx_calc::functions::grouping::trim_area(name, args, ctx)
        }
        Expr::RangeJoin { start, end } => Some(range_join_area(start, end, ctx)),
        Expr::TableRef { table, spec } => Some(table_area(table, spec, ctx)),
        Expr::Name { scope, name } => {
            if let Some(binding) = bound(scope, name, ctx) {
                return binding.reference().and_then(|expr| resolve_area(expr, ctx));
            }
            let key = defined_name_key(scope, name, ctx).ok()?;
            let definition = bind_defined_name(key, name, ctx).ok()?;
            ctx.inside_defined_name(&definition, resolve_area)
        }
        _ => as_area(arg, ctx).map(Ok),
    }
}

/// the rectangle `start:end` designates, on the sheet both ends share. it
/// reports why an end has no rectangle, so a failed `MATCH` inside
/// `A1:INDEX(..)` surfaces as that end's own error.
pub(crate) fn range_join_area(
    start: &Expr,
    end: &Expr,
    ctx: &EvalContext<'_>,
) -> Result<Area, ErrorValue> {
    let a = endpoint_area(start, ctx)?;
    let b = endpoint_area(end, ctx)?;
    if a.sheet != b.sheet {
        return Err(ErrorValue::Ref);
    }
    let last = |area: &Area| {
        (
            area.start.row.saturating_add(area.rows as u32 - 1),
            area.start.col.saturating_add(area.cols as u32 - 1),
        )
    };
    let (a_bottom, a_right) = last(&a);
    let (b_bottom, b_right) = last(&b);
    let top = a.start.row.min(b.start.row);
    let left = a.start.col.min(b.start.col);
    Ok(Area {
        sheet: a.sheet,
        start: CellRef::new(top, left),
        rows: (a_bottom.max(b_bottom) - top + 1) as usize,
        cols: (a_right.max(b_right) - left + 1) as usize,
    })
}

/// one end of a `:` join. the reference-returning builtins already report
/// their own errors, so those pass straight through.
fn endpoint_area(expr: &Expr, ctx: &EvalContext<'_>) -> Result<Area, ErrorValue> {
    match expr {
        Expr::FuncCall { name, args, .. } if name.eq_ignore_ascii_case("OFFSET") => {
            crate::xlsx_calc::functions::lookups::offset_area(args, ctx)
        }
        Expr::FuncCall { name, args, .. } if name.eq_ignore_ascii_case("INDEX") => {
            crate::xlsx_calc::functions::lookups::index_area(args, ctx)
        }
        Expr::FuncCall { name, args, .. } if name.eq_ignore_ascii_case("INDIRECT") => {
            crate::xlsx_calc::functions::lookups::indirect_area(args, ctx)
        }
        Expr::TableRef { table, spec } => table_area(table, spec, ctx),
        Expr::RangeJoin { start, end } => range_join_area(start, end, ctx),
        Expr::Error(value) => Err(*value),
        _ => as_area(expr, ctx).ok_or(ErrorValue::Ref),
    }
}

/// the rectangle a structured reference designates, on the sheet its table
/// lives on. an unknown table name is #REF!.
pub(crate) fn table_area(
    table: &str,
    spec: &TableSpec,
    ctx: &EvalContext<'_>,
) -> Result<Area, ErrorValue> {
    let definition = ctx.provider.table(table).ok_or(ErrorValue::Ref)?;
    let rect = table_rect(definition, spec, ctx.cell)?;
    Ok(Area {
        sheet: definition.sheet,
        start: rect.start,
        rows: (rect.end.row - rect.start.row + 1) as usize,
        cols: (rect.end.col - rect.start.col + 1) as usize,
    })
}

/// the value a stored cell surfaces as, with invalid stored values mapped to
/// errors.
pub(crate) fn normalize_provider_value(value: CellValue) -> CellValue {
    match provider_error(&value) {
        Some(error) => err(error),
        None => value,
    }
}

/// Map invalid stored values to errors.
fn normalize_cow(value: Cow<'_, CellValue>) -> Cow<'_, CellValue> {
    match provider_error(&value) {
        Some(error) => Cow::Owned(err(error)),
        None => value,
    }
}

/// `ErrorValue` a stored value must surface as, if any.
fn provider_error(value: &CellValue) -> Option<ErrorValue> {
    match value {
        CellValue::Number { value } if !value.is_finite() => Some(ErrorValue::Num),
        CellValue::Text { value }
            if value.len() > MAX_CELL_TEXT_CHARS && value.chars().count() > MAX_CELL_TEXT_CHARS =>
        {
            Some(ErrorValue::Value)
        }
        _ => None,
    }
}


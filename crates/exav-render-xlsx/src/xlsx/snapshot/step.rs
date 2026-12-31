// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::cell::Cell;

#[derive(Clone, Copy, Default, Debug)]
pub(crate) struct StepWork {
    pub(crate) records: usize,
    pub(crate) bytes: usize,
    #[cfg(any())]
    pub(crate) initialized_bytes: usize,
    #[cfg(any())]
    pub(crate) scanned_bytes: usize,
    #[cfg(any())]
    pub(crate) allocated_bytes: usize,
}

thread_local! {
    static WORK: Cell<StepWork> = Cell::new(StepWork::default());
    static DELETED_CLOCKS: Cell<usize> = const { Cell::new(0) };
    static MIGRATED_ENTRIES: Cell<usize> = const { Cell::new(0) };
    static DRAINED_ENTRIES: Cell<usize> = const { Cell::new(0) };
}

pub(crate) fn reset() {
    WORK.set(StepWork::default());
    DELETED_CLOCKS.set(0);
    DRAINED_ENTRIES.set(0);
    MIGRATED_ENTRIES.set(0);
}

pub(crate) fn record(records: usize, bytes: usize) {
    let mut work = WORK.get();
    work.records += records;
    work.bytes += bytes;
    WORK.set(work);
}

pub(crate) fn initialize(bytes: usize) {
    record(usize::from(bytes != 0), bytes);
    #[cfg(any())]
    {
        let mut work = WORK.get();
        work.initialized_bytes += bytes;
        WORK.set(work);
    }
}

pub(crate) fn current() -> StepWork {
    WORK.get()
}


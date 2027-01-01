// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Table embeds whose payload lost one of its keys. Each table operation rewrites `tblPr`, `grid`
//! and `rows` as separate map entries, so two collaborators who each change a table and undo in
//! crossing order can leave every entry deleted. Such a table lays out as nothing, takes no table
//! operation and blocks saving until its last undo is redone or the table is deleted.

use exav_render_ooxml::shim::yrs::{Map, MapRef, Out, ReadTxn};

use crate::docx_edit::{EditingDoc, TableLocator};

/// The refusal text of a table operation or save over an unavailable table.
pub const TABLE_UNAVAILABLE: &str = "a table is unavailable after a concurrent undo: redo on the collaborator who undid, or delete the table";

/// A table embed's payload entries, each read once.
pub(crate) struct TablePayload {
    pub(crate) tbl_pr: Out,
    pub(crate) grid: Out,
    pub(crate) rows: Out,
}

/// The payload of the table embed `table`, or `None` when it lacks any of its entries: the
/// table is unavailable. Readers take the entries from here rather than reading them again.
pub(crate) fn table_payload<T: ReadTxn>(table: &MapRef, txn: &T) -> Option<TablePayload> {
    #[cfg(any())]
    PAYLOAD_READS.with(|reads| reads.set(reads.get() + 1));
    Some(TablePayload {
        tbl_pr: table.get(txn, "tblPr")?,
        grid: table.get(txn, "grid")?,
        rows: table.get(txn, "rows")?,
    })
}

#[cfg(any())]
thread_local! {
    /// Table payloads read on this thread.
    static PAYLOAD_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl EditingDoc {
}


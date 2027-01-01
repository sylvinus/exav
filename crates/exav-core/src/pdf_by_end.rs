//! A PDF with no header at its start, told by how it ends
//! ([`unpack::ends_as_pdf`]). The end adds a reading to an object and takes
//! none away. An archive gets it with its other second readings
//! ([`unpack::also_reads_as`]).

use crate::byte_source::ByteSource;
use crate::filetype::FileType;
use crate::{
    DeepOutcome, Finding, Obj, ScanOptions, Scanner, Sink, part_outcome, unpack, walk_members,
};

/// The type of an object `ft` that `fmt` reads: PDF for one that nothing else
/// claims.
pub(crate) fn file_type(
    ft: FileType,
    fmt: Option<unpack::Format>,
    data: &dyn ByteSource,
) -> FileType {
    match (ft, fmt) {
        (FileType::Unknown, None) if unpack::ends_as_pdf(data) => FileType::Pdf,
        _ => ft,
    }
}

/// Read an object that is not an archive as a PDF too. It keeps its type and
/// every check of it. `Some` means the walk must stop.
///
/// What was carved or decoded (`!obj.carve`) is read only if nothing else
/// claims it: a part of a file that runs to its end has that file's trailer.
#[allow(clippy::too_many_arguments)]
pub(crate) fn read(
    db: &Scanner,
    data: &dyn ByteSource,
    ft: FileType,
    fmt: Option<unpack::Format>,
    obj: Obj<'_>,
    opts: &ScanOptions,
    budget: &mut unpack::Budget,
    findings: &mut Vec<Finding>,
    sink: &mut Sink,
    deferred: &mut DeepOutcome,
) -> Option<DeepOutcome> {
    if fmt == Some(unpack::Format::Pdf)
        || !(obj.carve || ft == FileType::Pdf)
        || !unpack::ends_as_pdf(data)
    {
        return None;
    }
    let again = Obj {
        carve: false,
        embedded: true,
        ..obj
    };
    let verdict = walk_members(
        db,
        data,
        again,
        FileType::Pdf,
        unpack::Format::Pdf,
        opts,
        budget,
        findings,
        sink,
    );
    part_outcome(budget, sink, deferred, verdict)
}

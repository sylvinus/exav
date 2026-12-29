//! Carving at the depth limit.

use crate::filetype::FileType;
use crate::{
    DeepOutcome, Facts, Obj, ScanOptions, Sink, byte_source, carving_capped, defer, engine,
    limits_outcome_at, tree, unpack,
};

/// An object at the depth limit is not carved, and says so when it holds what
/// would have been scanned on its own one level up: an archive its reader
/// confirms, or a program. A limit that is an alert ends the walk; any other is
/// held for the end of it, so a detection still beats it.
pub(crate) fn at_depth_limit(
    facts: &Facts<'_>,
    ft: FileType,
    obj: Obj<'_>,
    opts: &ScanOptions,
    budget: &mut unpack::Budget,
    sink: &mut Sink,
    deferred: &mut DeepOutcome,
) -> Option<DeepOutcome> {
    let hit = tree::Cx::new(&opts.walk(), budget).depth_hit(obj.depth)?;
    let data = facts.data;
    let embedded = facts.embedded();
    // What compat mode carves: a PE out of a PE, and no compressed stream.
    let restrict = opts.restrict_extractors;
    let program = if restrict {
        ft == FileType::Pe && !embedded.pe.is_empty()
    } else {
        !(embedded.pe.is_empty() && embedded.elf.is_empty() && embedded.macho.is_empty())
    };
    let archive = || {
        embedded.archives.iter().any(|&off| {
            let rest = byte_source::Sub::new(data, off, data.len() - off);
            unpack::detect_archive_start(&rest).is_some_and(|fmt| {
                !(restrict
                    && matches!(
                        fmt,
                        unpack::Format::Gzip | unpack::Format::Bzip2 | unpack::Format::Xz
                    ))
            })
        })
    };
    if !program && !archive() {
        // Past a cap, what is there was not looked at.
        if embedded.pe_capped || embedded.others_capped {
            engine::mark_capped(|| carving_capped(facts.caps));
        }
        return None;
    }
    match limits_outcome_at(opts, &mut sink.under(obj.path), hit.kind, hit.reason) {
        stop @ DeepOutcome::Infected { .. } => Some(stop),
        held => {
            defer(sink, deferred, held);
            None
        }
    }
}

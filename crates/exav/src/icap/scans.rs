//! How the ICAP listener has an object scanned: in its own process, or by a
//! worker of the pool.
//!
//! The listener receives the object and answers the client either way. What
//! differs is who scans: under `--workers threads` and where there is no pool,
//! the thread that received the object; under the pool, a worker process that
//! takes the scan as a job and scans it under the limits of every other job
//! (`--max-scan-secs`, `--max-process-bytes`). The two answer through
//! [`Scans`], so the request loop does not know which it has.

use exav_core::{ScanOptions, Scanner};

use super::response::Decision;
use crate::coded::Coded;
use crate::daemon::{Held, Rest, size_counted};

/// No scan worker took the scan within `?queue-secs=`: the request is answered
/// `503`, which a proxy does not read as clean.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct NoWorker;

/// Scans an object received.
pub(super) trait Scans: Send + Sync {
    /// Scan an object received, as far as it was held.
    ///
    /// The scan every other entry point runs, through the daemon's own payload
    /// scanner: an object arriving here is examined exactly as the same object
    /// arriving over `INSTREAM` would be, through the seekable path, which is
    /// what gives archives their container-aware treatment (a ZIP's directory
    /// lives at its end), from RAM or from the spill file. The part of an
    /// object over `--max-input-bytes`, or past what the spill budgets could
    /// hold, is scanned, and the limit is reported only with no detection in
    /// it.
    ///
    /// `size` is the object's size as far as it was counted, which is a floor
    /// when `rest` says the read of it stopped. `name` is what the object is
    /// called, for rules that read the file name. An object `coded` says is in
    /// a content coding is also decoded, and its content scanned.
    #[allow(clippy::too_many_arguments)]
    fn object(
        &self,
        scanner: &Scanner,
        opts: &ScanOptions,
        held: &Held,
        size: u64,
        rest: Rest,
        name: Option<&str>,
        coded: &Coded,
    ) -> Result<Scanned, NoWorker>;
}

/// What a scan decided, and the member a detection is in when it is in one:
/// the file of a form, or a member of an archive.
pub(super) struct Scanned {
    pub(super) decision: Decision,
    pub(super) member: Option<String>,
}

impl From<Decision> for Scanned {
    fn from(decision: Decision) -> Self {
        Self {
            decision,
            member: None,
        }
    }
}

/// The options an object is scanned under, when the request names it
/// something. `None` means the caller's options serve.
///
/// Naming the object after the URL it came from is what lets filename-sensitive
/// rules (YARA's `filename` / `extension` externals) see what a scan of the
/// downloaded file would have seen.
fn named(opts: &ScanOptions, name: Option<&str>) -> Option<ScanOptions> {
    name.map(|name| {
        let mut o = opts.clone();
        o.filename = Some(name.to_string());
        o
    })
}

/// Turn a scan result into a decision.
///
/// A malicious object that panics a decoder must fail this one request, not the
/// connection and not the process: the scan runs in [`crate::daemon::contained`],
/// as it does for the clamd listener and the command line, and a panic is worded
/// as they word it.
pub(super) fn decide(
    scanned: std::io::Result<(exav_core::ScanReport, Option<String>)>,
) -> Decision {
    let decision = match scanned {
        Ok((mut report, _loc)) => {
            crate::policy::current().decide(&mut report);
            Decision::from_report(&report)
        }
        Err(e) if crate::daemon::scan_panicked(&e) => Decision::Error(e.to_string()),
        // Not a partial: nothing was examined, and `--partial-as ok` must not
        // deliver it.
        Err(e) => Decision::Error(format!("scan failed: {e}")),
    };
    apply_found_policy(decision)
}

/// Turn a partial decision into a detection where `--partial-as` says `found`.
///
/// `found` is settled here; `ok` is not, because whether this listener can
/// honour a pass depends on whether it still holds the object's bytes, a
/// question only the request loop can answer. `partial` and `error` change
/// nothing: ICAP has no exit code, which is all those two differ in.
///
/// Applied to every partial, not only the ones the engine produced, so a
/// deployment's answer to "what becomes of an object I could not examine" does
/// not depend on which layer noticed.
pub(super) fn apply_found_policy(decision: Decision) -> Decision {
    match &decision {
        Decision::Partial(tag, _)
            if crate::policy::current().for_tag(tag) == crate::policy::PartialStatus::Found =>
        {
            Decision::Infected(crate::policy::heuristic_name(tag))
        }
        _ => decision,
    }
}

/// Scans in the process that received the object.
pub(super) struct InProcess;

impl Scans for InProcess {
    fn object(
        &self,
        scanner: &Scanner,
        opts: &ScanOptions,
        held: &Held,
        size: u64,
        rest: Rest,
        name: Option<&str>,
        coded: &Coded,
    ) -> Result<Scanned, NoWorker> {
        let owned = named(opts, name);
        let opts = owned.as_ref().unwrap_or(opts);

        // Timed so a listener can answer "where did the CPU go" about itself. The
        // object is named after the request target where there is one, because a
        // slow-scan line nobody can trace back to an object says only that
        // something was slow.
        let timer = crate::metrics::ScanTimer::start();
        let mut member = None;
        let decision = decide(crate::daemon::contained(|| {
            crate::coded::scan(scanner, opts, held, size, coded).map(|(report, loc)| {
                member = loc.clone();
                (size_counted(report, size, rest), loc)
            })
        }));
        timer.finish(
            opts.filename.as_deref().unwrap_or("<icap object>"),
            held.payload.len(),
            decision.category(),
        );
        Ok(Scanned { decision, member })
    }
}

/// Scans in the workers of the pool: each scan is a job on the pool's private
/// socket, taken by the first worker that is free.
#[cfg(unix)]
pub(super) struct Pooled {
    socket: std::path::PathBuf,
    /// How long a scan waits for a worker. `None`: as long as it takes.
    queue: Option<std::time::Duration>,
}

#[cfg(unix)]
impl Pooled {
    pub(super) fn new(socket: std::path::PathBuf, queue: Option<std::time::Duration>) -> Self {
        Self { socket, queue }
    }

    fn run(&self, job: &crate::daemon::Job<'_>) -> Result<Scanned, NoWorker> {
        use crate::daemon::JobAnswer;
        let answer = crate::daemon::run_job(&self.socket, job, self.queue).map_err(|_| NoWorker)?;
        let mut member = None;
        let decision = apply_found_policy(match answer {
            JobAnswer::Clean => Decision::Clean,
            JobAnswer::Found(name, location) => {
                member = location;
                Decision::Infected(name)
            }
            JobAnswer::Partial { tag, reason } => Decision::Partial(tag, reason),
            JobAnswer::Error(reason) => Decision::Error(reason),
        });
        Ok(Scanned { decision, member })
    }
}

#[cfg(unix)]
impl Scans for Pooled {
    fn object(
        &self,
        _scanner: &Scanner,
        _opts: &ScanOptions,
        held: &Held,
        size: u64,
        rest: Rest,
        name: Option<&str>,
        coded: &Coded,
    ) -> Result<Scanned, NoWorker> {
        self.run(&crate::daemon::Job {
            name,
            size,
            rest,
            held,
            coded,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scan that failed is an error, not a partial: `--partial-as ok` passes
    /// a partial, and must never pass an object nothing examined.
    #[test]
    fn a_failed_scan_is_an_error_that_blocks() {
        let failed = decide(Err(std::io::Error::other("read failed")));
        assert!(matches!(failed, Decision::Error(_)), "{}", failed.summary());
        assert!(failed.blocks());
    }

    /// A scan that panics fails its request with the reason the clamd listener
    /// and the command line give for it.
    #[test]
    fn a_panic_in_a_scan_is_an_error_worded_as_on_the_other_surfaces() {
        crate::daemon::before_scan::set(|| panic!("a scan that panics"));
        let scanner = Scanner::builtin();
        let held = Held {
            payload: crate::daemon::StreamPayload::Mem(b"abc".to_vec()),
            short: None,
        };
        let panicked = InProcess
            .object(
                &scanner,
                &ScanOptions::default(),
                &held,
                3,
                Rest::Read,
                None,
                &Coded::default(),
            )
            .unwrap()
            .decision;
        assert!(
            matches!(&panicked, Decision::Error(why) if why == crate::daemon::SCAN_PANICKED),
            "{}",
            panicked.summary()
        );
        assert!(panicked.blocks());
    }
}

//! The walk over a container's members: [`walk`].
//!
//! Every format goes through it. A format whose decoder can produce a member
//! as it is read hands the visitor a [`Member::Stream`], so a member of any
//! size is never held here; the rest decode each member whole and hand it
//! over as [`Member::Bytes`]. A format whose parser needs the whole container
//! gets it from the source, without a copy when the container is in memory,
//! and is refused as over the buffer limit when it is larger. Bomb defenses
//! are enforced as bytes flow, through [`BudgetReader`].
//!
//! Any buffering of a streamed member (to run the checks that need it whole)
//! is the caller's decision, made in `exav-core`.
//!
//! A reader takes `Visit<()>` and its input as `&dyn ByteSource` or
//! `&mut dyn Disk`, with no type parameter for what the visitor stops with or
//! for what it reads from, so that it is compiled once in a binary
//! (`make compiled-once` checks the release builds).

use crate::source::ByteSource;
use crate::{Budget, Format, LimitHit};
use std::io::{self, Read, Seek};

/// A `Read + Seek` source, whichever it is: the readers take this rather than
/// being generic over it, so each is compiled once.
pub(crate) trait Disk: Read + Seek {}
impl<T: Read + Seek + ?Sized> Disk for T {}

/// The error wrapped in an `io::Error` when a member's decoded bytes exceed its
/// reserved budget. The extraction walk recognises it ([`is_budget_overflow`])
/// and converts it to a [`LimitHit`] (`LimitsExceeded`), so a bomb is never a
/// silent truncation. Its text is what a user reads where it is shown.
#[derive(Debug)]
struct BudgetOverflow(Option<&'static str>);

const BUDGET_OVERFLOW: &str = "member over its budget: not read to its end";

impl std::fmt::Display for BudgetOverflow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0.unwrap_or(BUDGET_OVERFLOW))
    }
}

impl std::error::Error for BudgetOverflow {}

/// The error a member's reader gives when a limit stops its decoder part way,
/// as a [`BudgetReader`] gives at its cap: the walk leaves the member, and the
/// reader that hands it over reports the limit.
#[cfg_attr(not(feature = "rar"), allow(dead_code))]
pub(crate) fn limit_stop() -> io::Error {
    io::Error::other(BudgetOverflow(None))
}

/// [`limit_stop`], with the reason the limit is shown by.
#[allow(dead_code)]
pub(crate) fn limit_stop_because(why: &'static str) -> io::Error {
    io::Error::other(BudgetOverflow(Some(why)))
}

/// A `Read` that yields at most `cap` bytes from `inner`, counting what it
/// delivers and refusing to deliver a single byte past the cap. When `inner`
/// still has data at the cap, the next `read` fails with [`BudgetOverflow`]
/// rather than returning EOF, so an over-budget (bomb) member is reported, not
/// silently cut short and treated as fully scanned.
pub(crate) struct BudgetReader<'a> {
    inner: &'a mut dyn Read,
    cap: u64,
    count: u64,
    overflowed: bool,
    /// The reason `inner` gave when a limit of its own stopped it
    /// ([`limit_stop_because`]).
    stopped: Option<&'static str>,
    done: bool,
    /// How many of the bytes `inner` gave were holes, which `cap` does not
    /// count, and the most of them there may be.
    holes: Option<&'a std::cell::Cell<u64>>,
    hole_cap: u64,
    /// Bytes past `cap` were read along with the last ones delivered: the
    /// next read fails.
    over: bool,
}

impl<'a> BudgetReader<'a> {
    pub(crate) fn new(inner: &'a mut dyn Read, cap: u64) -> Self {
        Self {
            inner,
            cap,
            count: 0,
            overflowed: false,
            stopped: None,
            done: false,
            holes: None,
            hole_cap: 0,
            over: false,
        }
    }

    fn overflow(&mut self) -> io::Error {
        self.overflowed = true;
        self.done = true;
        io::Error::other(BudgetOverflow(None))
    }

    /// A read of `inner`, noting the limit that stops it, if one does.
    fn pull(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let got = self.inner.read(buf);
        if let Err(e) = &got
            && let Some(BudgetOverflow(Some(why))) = e.get_ref().and_then(|e| e.downcast_ref())
        {
            self.stopped.get_or_insert(why);
        }
        got
    }

    /// A read from an `inner` that gives holes. Those are not counted against
    /// `cap`, and how many of the bytes it gives are is known once it has
    /// given them, so it is asked for all of `buf`: a stretch of a hole goes
    /// out in reads as long as the caller's, whatever room is left.
    fn read_with_holes(&mut self, buf: &mut [u8], room: u64) -> io::Result<usize> {
        let before = self.holes();
        let n = self.pull(buf)?;
        if n == 0 {
            self.done = true;
            return Ok(0);
        }
        let real = (n as u64).saturating_sub(self.holes().saturating_sub(before));
        if real <= room {
            self.count += n as u64;
            return Ok(n);
        }
        if room == 0 {
            return Err(self.overflow());
        }
        // What fits goes out; the bytes after it are the member's overflow.
        self.count += room;
        self.over = true;
        Ok(room as usize)
    }

    fn holes(&self) -> u64 {
        self.holes.map_or(0, std::cell::Cell::get)
    }

    /// The bytes delivered that `cap` counts.
    fn counted(&self) -> u64 {
        self.count.saturating_sub(self.holes())
    }

    /// Bytes actually delivered to the caller so far.
    #[cfg(test)]
    fn count(&self) -> u64 {
        self.count
    }
}

impl Read for BudgetReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        if self.over || self.holes() > self.hole_cap {
            return Err(self.overflow());
        }
        let room = self.cap.saturating_sub(self.counted());
        if self.holes.is_some() {
            self.read_with_holes(buf, room)
        } else if room == 0 {
            // At the cap. Probe one byte: if the member has more, it is a bomb.
            let mut probe = [0u8; 1];
            match self.pull(&mut probe)? {
                0 => {
                    self.done = true;
                    Ok(0)
                }
                _ => Err(self.overflow()),
            }
        } else {
            let want = (buf.len() as u64).min(room) as usize;
            let n = self.pull(&mut buf[..want])?;
            self.count += n as u64;
            if n == 0 {
                self.done = true;
            }
            Ok(n)
        }
    }
}

/// What [`skip_decoded`] did: how many bytes it read, and the error that
/// stopped it before the end it was asked for, if one did.
// Dead in a build without a reader that skips by decoding.
#[allow(dead_code)]
pub(crate) struct Skipped {
    pub(crate) n: u64,
    pub(crate) failed: Option<io::Error>,
}

/// Read and drop up to `n` bytes of `r`, a decoder, charging each chunk to the
/// scan as it is decoded: the work of a reader that decodes what it does not
/// hand over (a gap before the next member, the rest of a member a visitor
/// left unread), which a hostile offset or a visitor that declines members
/// must not get for nothing. The scan limit ends it as soon as it is crossed.
// Dead in a build without a reader that skips by decoding.
#[allow(dead_code)]
pub(crate) fn skip_decoded(
    r: &mut dyn Read,
    n: u64,
    budget: &mut Budget,
) -> Result<Skipped, LimitHit> {
    // On the heap: a walk calls this at any level of nesting, under the frames
    // of the levels above it.
    let mut buf = vec![0u8; 16 * 1024];
    let mut done = 0u64;
    while done < n {
        let want = (n - done).min(buf.len() as u64) as usize;
        match r.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(k) => {
                done += k as u64;
                budget.charge_scan(k as u64)?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => {
                return Ok(Skipped {
                    n: done,
                    failed: Some(e),
                });
            }
        }
    }
    Ok(Skipped {
        n: done,
        failed: None,
    })
}

/// A reader that charges what is read through it to the scan as it is read:
/// for what a reader decodes to learn the structure of a container (a
/// directory, a table of contents) and does not hand over. The limit the
/// charge crosses ends the read with an error; [`Self::take_hit`] says it was
/// the limit, which the caller returns in place of the read's error.
// Dead in a build without a reader that decodes its directory.
#[allow(dead_code)]
pub(crate) struct Charging<'b, R> {
    inner: R,
    budget: &'b mut Budget,
    hit: Option<LimitHit>,
}

#[allow(dead_code)]
impl<'b, R> Charging<'b, R> {
    pub(crate) fn new(inner: R, budget: &'b mut Budget) -> Self {
        Charging {
            inner,
            budget,
            hit: None,
        }
    }

    /// The scan limit the charge crossed, if it did.
    pub(crate) fn take_hit(&mut self) -> Option<LimitHit> {
        self.hit.take()
    }
}

impl<R: Read> Read for Charging<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.hit.is_some() {
            return Err(io::Error::other("the scan limit was reached"));
        }
        let n = self.inner.read(buf)?;
        if let Err(hit) = self.budget.charge_scan(n as u64) {
            self.hit = Some(hit);
            return Err(io::Error::other("the scan limit was reached"));
        }
        Ok(n)
    }
}

/// Metadata for a member handed to a [`walk`] visitor.
///
/// New fields may appear in any release: build one with
/// `..MemberMeta::default()` for the fields you do not set.
#[derive(Debug, Clone, Default)]
pub struct MemberMeta {
    pub name: String,
    /// Compressed size within the container (for `.cdb` matching), or the
    /// decompressed length when the extractor can't report it.
    pub comp_size: u64,
    /// The decoded size the container declares for the member, when it
    /// declares one: what an index lists without decoding anything. Declared,
    /// not measured, so a hostile container can make it anything.
    pub size: Option<u64>,
    pub encrypted: bool,
    /// `Some(reason)` when the member is recognised but its content can't be
    /// decoded, or not all of it (unsupported method, encryption with no
    /// matching password, damage part way). What was decoded, if anything,
    /// still comes with it.
    pub unsupported: Option<&'static str>,
    /// What kind of reason `unsupported` is, when the reader says so:
    /// `Some(ReasonKind::Unsupported)` for a method or format it does not
    /// decode. `None` for damage and any other reason, which read as
    /// `ReasonKind::Damaged`, and for an encrypted member, whose reason is a
    /// password's.
    pub reason_kind: Option<crate::tree::ReasonKind>,
    /// When the member was last modified, as its container records it.
    /// Recorded, not checked.
    pub mtime: Option<Mtime>,
    /// Its Unix mode (`st_mode`: file type and permission bits), as its
    /// container records it.
    pub mode: Option<u32>,
    /// For a symbolic link whose container records the target apart from the
    /// content (tar), that target. A ZIP link's target is its content.
    pub link: Option<String>,
    /// For a hard link (tar), the name of the earlier member whose content it
    /// shares, as the archive spells it: it has no content of its own.
    pub hard_link: Option<String>,
    /// For a ZIP member, its compression method number (0 stored, 8
    /// deflate, ...).
    pub zip_method: Option<u16>,
    /// For a ZIP member, the general-purpose flags of its local header, which
    /// can disagree with the central directory's that set `encrypted`.
    pub zip_local_flags: Option<u16>,
    /// `(offset, length)` when the member's content is that range of the
    /// source handed to [`walk`], as it stands: a stored ZIP member, a tar
    /// member. It still comes as a [`Member::Stream`] over the same bytes, so
    /// a visitor may read either; one that reads the range instead (the
    /// scanner, for a member too large to hold) charges it to the scan budget
    /// itself. The range can run past the end of a damaged source. A reader
    /// sets it with `emit_range`.
    pub range: Option<(u64, u64)>,
    /// How to read the member's bytes as pixels, when they are raw samples
    /// with no file header (a PDF image once its filters are undone), or the
    /// stream of an image codec that is not decoded here. A description only:
    /// the bytes are the member's, as for any other, and the pixels are built
    /// by the consumer that wants them.
    pub raster: Option<crate::Raster>,
    /// Whether the member is a PDF object stream, decoded: the text of the
    /// objects it holds, with their names as written.
    pub object_stream: bool,
    /// Whether the member is the lines of a message that none of its parts
    /// holds, which [`Budget::set_unheld_lines`] asks for: text, with the line
    /// breaks of the message, that is never opened as a message itself.
    pub unheld_lines: bool,
    /// The one member of a single-stream format (gzip, xz, zstd...). The
    /// format stores no name for it and `name` is the reader's (`gzip-content`):
    /// a caller shows the name of the file it came from instead. Not set for
    /// other names a reader makes up.
    pub stream_member: bool,
    /// Whether these are other bytes of the member handed over just before (an
    /// encrypted ZIP member decrypted, then as it is stored): it counts once,
    /// at one position in the container.
    pub same_member: bool,
    /// A second layout of the member's bytes, for hash signatures alone: an
    /// unpacked program as clamscan writes it.
    pub relaid: Option<std::sync::Arc<crate::Relaid>>,
    /// Whether the container lists the file and keeps it outside itself (an
    /// `unpacked` file of an asar): the member is a name, with no bytes.
    pub elsewhere: bool,
}

/// When a member was last modified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mtime {
    /// Seconds since the Unix epoch.
    Unix(i64),
    /// A wall-clock time with no zone, as a DOS timestamp records it: the
    /// local time where the archive was written. Turning it into an instant
    /// takes a time zone, which is the reader's to choose.
    Local {
        year: u16,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
    },
}

/// A member's content.
pub enum Member<'a> {
    /// Decoded in full.
    Bytes(Vec<u8>),
    /// Decoded as it is read, up to what the scan budget has left. Reading
    /// past that fails with an error [`is_budget_overflow`] recognises.
    Stream(&'a mut dyn Read),
}

impl Member<'_> {
    /// The member's bytes, a streamed one read whole under the bound a member
    /// decoded whole has ([`Budget::reserve`]). The flag is set when decoding
    /// failed part way; the bytes before the failure are kept.
    pub fn into_bytes(
        self,
        meta: &MemberMeta,
        budget: &mut Budget,
    ) -> Result<(Vec<u8>, bool), LimitHit> {
        self.hold(meta, budget).map_err(|e| match e {
            NotHeld::Large(hit) | NotHeld::Stop(hit) => hit,
        })
    }

    /// [`Self::into_bytes`], telling a member that is over the object limit
    /// from a limit of the whole walk.
    pub(crate) fn hold(
        self,
        meta: &MemberMeta,
        budget: &mut Budget,
    ) -> Result<(Vec<u8>, bool), NotHeld> {
        let reader = match self {
            Member::Bytes(data) => return Ok((data, false)),
            Member::Stream(reader) => reader,
        };
        let name = crate::tree::quoted(&meta.name);
        let cap = budget.reserve().map_err(NotHeld::Stop)?;
        let mut data = Vec::new();
        let partial = match crate::source::read_capped(reader, &mut data, cap.saturating_add(1)) {
            Ok(_) => false,
            Err(e) if is_budget_overflow(&e) => {
                return Err(NotHeld::Stop(LimitHit::new(format!(
                    "member '{name}': {e}"
                ))));
            }
            Err(e) if budget.should_verify_checksums() => {
                return Err(NotHeld::Stop(LimitHit::corrupt(format!(
                    "member '{name}': {e}"
                ))));
            }
            Err(e) => crate::decode_error_hides_content(&e),
        };
        if data.len() as u64 > cap {
            let hit = LimitHit::new(format!("member '{name}' exceeds budget"));
            // Over the room the object limit gives, not the total that is left.
            return Err(match cap >= budget.limits.max_buffer_bytes {
                true => NotHeld::Large(hit),
                false => NotHeld::Stop(hit),
            });
        }
        budget.commit(data.len() as u64);
        Ok((data, partial))
    }
}

/// Why [`Member::hold`] gave no bytes.
pub(crate) enum NotHeld {
    /// The member is over the object limit: the walk can go on with the next.
    Large(LimitHit),
    /// A limit of the whole walk, or damage: it ends here.
    Stop(LimitHit),
}

/// Visitor for [`walk`]: each member's metadata and its content, `None` when
/// none could be produced. Returning `Some(T)` stops the walk; later members
/// are never touched.
pub type Visit<'a, T> =
    &'a mut dyn FnMut(&MemberMeta, Option<Member<'_>>, &mut Budget) -> Option<T>;

/// Walk the members of `src`, a container of format `fmt`, handing each to
/// `visit`. `Ok(Some(t))` when the visitor stopped the walk, `Err` when a
/// budget ran out or the container could not be read. A member that goes past
/// a limit of its own (the compression ratio, a member too large to decode
/// whole) is left out and the walk goes on; unless the visitor stops it first
/// it ends with that limit once the other members are visited.
///
/// Every member is counted toward [`crate::Limits::max_members`], and its
/// decoded bytes are charged to the scan budget as they are produced.
///
/// Panic containment: some third-party decoders panic on crafted input instead
/// of returning an error. The whole dispatch runs inside `catch_unwind`, so a
/// panic becomes undecodable content rather than a crash. This crate is
/// `#![forbid(unsafe_code)]`, so there is no undefined behaviour to leak
/// across the boundary. What it does not contain: an allocation large enough
/// to abort, stack exhaustion, and a loop that neither allocates nor returns.
/// The daemon bounds those with process limits; a one-shot run and a library
/// embedding have no equivalent (see `SECURITY.md`).
///
/// The readers stop with `()`: this is a shell over the one walk that is
/// compiled, which keeps the value the visitor stopped with. A reader that
/// ends in a limit after the visitor stopped it replaces that value with the
/// limit.
///
/// The shell is kept out of line, so that a binary has one of it for each type
/// its callers stop with, and `make compiled-once` can count them.
#[inline(never)]
pub fn walk<T>(
    fmt: Format,
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: Visit<T>,
) -> Result<Option<T>, LimitHit> {
    let mut stopped = None;
    let ended = walk_unit(fmt, src, budget, &mut |meta, content, budget| {
        let value = visit(meta, content, budget)?;
        stopped = Some(value);
        Some(())
    })?;
    Ok(ended.and(stopped))
}

/// [`walk`] for a visitor that stops with `()`: the one walk, which every
/// reader is compiled into once.
fn walk_unit(
    fmt: Format,
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    // A format the caller excluded at runtime is reported, not skipped: the
    // container is there, exav declined to open it, and the scan has to be
    // able to say so. Every walk, nested ones included, passes through here.
    if !budget.limits().allows(fmt) {
        return Ok(visit_excluded(fmt, src.len() as u64, budget, visit));
    }
    let scope = budget.enter(fmt);
    let ended = guarded(&fmt, src, budget, &mut |budget| {
        dispatch(fmt, src, budget, visit)
    });
    budget.leave(scope);
    ended
}

/// Run `read`, a reader of the container `src` that `label` names: its panic is
/// a damaged container, and what it left out or could not read is its end.
pub(crate) fn guarded(
    label: &dyn std::fmt::Debug,
    src: &dyn ByteSource,
    budget: &mut Budget,
    read: &mut dyn FnMut(&mut Budget) -> Result<Option<()>, LimitHit>,
) -> Result<Option<()>, LimitHit> {
    // A member left out for a limit of its own is told by `budget.skipped`,
    // which belongs to the container walked: a walk inside one of its members
    // starts with none and puts it back.
    let outer = budget.skipped.take();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read(budget)));
    let skipped = std::mem::replace(&mut budget.skipped, outer);
    // A source that ran out of what a limit allows gave short reads, and what
    // the reader made of them is not what the container holds: the walk ends
    // with that limit. A visitor that stopped the walk first stands.
    if let Some(hit) = src.limit_hit()
        && !matches!(caught, Ok(Ok(Some(_))))
    {
        return Err(hit);
    }
    match caught {
        // A decoder that met a failed read sees it as the end of its input, so
        // a walk that finished may still have missed the rest of the container.
        // One that finished with a member left out ends with the limit of it.
        Ok(Ok(None)) => match (src.read_error(), skipped) {
            (Some(e), skipped) => Err(LimitHit::corrupt(format!("{label:?}: {e}")).beside(skipped)),
            (None, Some(hit)) => Err(hit),
            (None, None) => Ok(None),
        },
        // A container that is found damaged where the source failed to give it
        // is damaged by the failure: that is the reason to report. A member
        // left out for a limit is told beside it.
        Ok(Err(hit)) if hit.is_corrupt() => Err(match src.read_error() {
            Some(e) => LimitHit::corrupt(format!("{label:?}: {e}")),
            None => hit,
        }
        .beside(skipped)),
        Ok(r) => r,
        Err(_) => Err(
            LimitHit::corrupt(format!("{label:?} decoder panicked on malformed input"))
                .beside(skipped),
        ),
    }
}

/// The one member a container of a format the caller excluded has: the
/// container itself, unsupported. Out of line, as [`walk_unit`] is on the stack
/// once for each level of nesting.
#[inline(never)]
fn visit_excluded(fmt: Format, len: u64, budget: &mut Budget, visit: Visit<()>) -> Option<()> {
    let meta = MemberMeta {
        name: format!("{fmt:?}"),
        comp_size: len,
        size: None,
        encrypted: false,
        unsupported: Some("format excluded by the caller's allowed_formats"),
        ..MemberMeta::default()
    };
    visit(&meta, None, budget)
}

/// How far into a container the _testing-faults marker is looked for.
#[cfg(feature = "_testing-faults")]
const PROVOKE_REACH: usize = 64 * 1024 * 1024;

/// Format dispatch for [`walk`], inside its panic boundary. A format whose
/// members can come out as they are read has its own `walk` (7z's reads the
/// container whole, then streams its members); so has one that decodes its
/// members whole from the parts of the container it needs (NSIS, AutoIt, UPX,
/// the PE packers: [`entries`]); every other one is read whole ([`whole`]).
// In a build with no streamed format, every format takes the last arm.
#[allow(unreachable_code, unused_variables)]
fn dispatch(
    fmt: Format,
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    // Fail on demand, to test the containment boundary rather than the
    // decoders. The marker is looked for anywhere in the container's first
    // bytes, so it can be carried inside a well-formed one.
    #[cfg(feature = "_testing-faults")]
    crate::provoke(&src.window(0, PROVOKE_REACH));
    #[allow(unused_imports)]
    use crate::formats as f;
    // These two are only reported, told from their header whatever their size.
    if matches!(
        fmt,
        Format::Pst | Format::Zpaq | Format::Encrypted | Format::Unread
    ) {
        return f::reported::walk(fmt, src, budget, visit);
    }
    type WalkFn = fn(&dyn ByteSource, &mut Budget, Visit<()>) -> Result<Option<()>, LimitHit>;
    let walk: WalkFn = match fmt {
        #[cfg(feature = "gzip")]
        Format::Gzip => f::gzip::walk,
        #[cfg(feature = "bzip2")]
        Format::Bzip2 => f::bzip2::walk,
        #[cfg(feature = "lzw")]
        Format::Lzw => f::lzw::walk,
        #[cfg(feature = "lz4")]
        Format::Lz4 => f::lz4::walk,
        #[cfg(feature = "xz")]
        Format::Xz => f::xz::walk,
        #[cfg(feature = "zstd")]
        Format::Zstd => f::zstd::walk,
        #[cfg(feature = "lzip")]
        Format::Lzip => f::lzip::walk,
        #[cfg(feature = "lzma")]
        Format::Lzma => f::lzmaalone::walk,
        #[cfg(feature = "rpm")]
        Format::Rpm => f::rpm::walk,
        #[cfg(feature = "sevenz")]
        Format::SevenZip => f::sevenz::walk,
        #[cfg(feature = "cab")]
        Format::Cab => f::cab::walk,
        #[cfg(feature = "chm")]
        Format::Chm => f::chm::walk,
        #[cfg(feature = "tar")]
        Format::Tar => f::tar::walk,
        #[cfg(feature = "zip")]
        Format::Zip => f::zip::walk,
        #[cfg(feature = "lha")]
        Format::Lha => f::lha::walk,
        #[cfg(feature = "ar")]
        Format::Ar => f::ar::walk,
        #[cfg(feature = "applesingle")]
        Format::AppleSingle => f::applesingle::walk,
        #[cfg(feature = "ishieldcab")]
        Format::IshieldCab => f::ishield_cab::walk,
        #[cfg(feature = "ishieldmsi")]
        Format::IshieldMsi => f::ishield_msi::walk,
        #[cfg(feature = "inno")]
        Format::Inno => f::inno::walk,
        #[cfg(feature = "nsis")]
        Format::Nsis => f::nsis::walk,
        #[cfg(feature = "autoit")]
        Format::Autoit => f::autoit::walk,
        #[cfg(feature = "upx")]
        Format::Upx => f::upx::walk,
        #[cfg(feature = "pepack")]
        Format::PePacked => f::pepack::walk,
        #[cfg(feature = "cpio")]
        Format::Cpio => f::cpio::walk,
        #[cfg(feature = "machofat")]
        Format::Machofat => f::machofat::walk,
        #[cfg(feature = "pyc")]
        Format::Pyc => f::pyc::walk,
        #[cfg(feature = "sfx")]
        Format::Sfx => f::sfx::walk,
        #[cfg(feature = "tnef")]
        Format::Tnef => f::tnef::walk,
        #[cfg(feature = "partition")]
        Format::Partition => f::partition::walk,
        #[cfg(feature = "iso")]
        Format::Iso => f::iso::walk,
        #[cfg(feature = "onenote")]
        Format::OneNote => f::onenote::walk,
        #[cfg(feature = "swf")]
        Format::Swf => f::swf::walk,
        #[cfg(feature = "dmg")]
        Format::Dmg => f::dmg::walk,
        #[cfg(feature = "vhd")]
        Format::Vhd => f::vhd::walk,
        #[cfg(feature = "diskimage")]
        Format::Qcow2 => f::qcow2::walk,
        #[cfg(feature = "diskimage")]
        Format::Vmdk => f::vmdk::walk,
        #[cfg(feature = "diskimage")]
        Format::Vhdx => f::vhdx::walk,
        #[cfg(feature = "diskimage")]
        Format::Vdi => f::vdi::walk,
        #[cfg(feature = "diskimage")]
        Format::AndroidSparse => f::android_sparse::walk,
        #[cfg(feature = "asar")]
        Format::Asar => f::asar::walk,
        #[cfg(feature = "ntfs")]
        Format::Ntfs => f::ntfs::walk,
        #[cfg(feature = "fat")]
        Format::Fat => f::fat::walk,
        #[cfg(feature = "ext")]
        Format::Ext => f::ext::walk,
        #[cfg(feature = "exfat")]
        Format::Exfat => f::exfat::walk,
        #[cfg(feature = "squashfs")]
        Format::Squashfs => f::squashfs::walk,
        #[cfg(feature = "cramfs")]
        Format::Cramfs => f::cramfs::walk,
        #[cfg(feature = "romfs")]
        Format::Romfs => f::romfs::walk,
        #[cfg(feature = "erofs")]
        Format::Erofs => f::erofs::walk,
        #[cfg(feature = "pictures")]
        Format::Jpeg => f::pictures::walk_jpeg,
        #[cfg(feature = "pictures")]
        Format::Tiff => f::pictures::walk_tiff,
        #[cfg(feature = "pictures")]
        Format::Raw => f::pictures::walk_raw,
        #[cfg(feature = "dicom")]
        Format::Dicom => f::dicom::walk,
        #[cfg(feature = "szdd")]
        Format::Szdd => f::szdd::walk,
        #[cfg(feature = "wim")]
        Format::Wim => f::wim::walk,
        #[cfg(feature = "xar")]
        Format::Xar => f::xar::walk,
        #[cfg(feature = "ole")]
        Format::Ole => f::ole::walk,
        #[cfg(feature = "email")]
        Format::Email => f::email_stream::walk,
        #[cfg(feature = "rar")]
        Format::Rar => f::rar::walk,
        #[cfg(feature = "p7m")]
        Format::P7m => f::p7m::walk,
        Format::CryptFf => f::cryptff::walk,
        _ => return whole(fmt, src, budget, visit),
    };
    walk(src, budget, visit)
}

/// The member of a single-stream compressor.
#[allow(dead_code)]
pub(crate) fn single_meta(
    name: &str,
    src: &dyn ByteSource,
    unsupported: Option<&'static str>,
) -> MemberMeta {
    MemberMeta {
        name: name.to_string(),
        comp_size: src.len() as u64,
        unsupported,
        stream_member: true,
        ..MemberMeta::default()
    }
}

/// All of `src`, for a format whose parser needs the whole container: the
/// bytes themselves when they are in memory, else read into memory up to the
/// buffer limit.
pub(crate) fn read_whole<'a>(
    fmt: Format,
    src: &'a dyn ByteSource,
    budget: &Budget,
) -> Result<std::borrow::Cow<'a, [u8]>, LimitHit> {
    let max = budget.limits.max_buffer_bytes;
    match src.materialize(usize::try_from(max).unwrap_or(usize::MAX)) {
        Some(data) => Ok(data),
        None if src.len() as u64 > max => Err(LimitHit::new(format!(
            "{fmt:?} container is {} bytes, over the {max}-byte buffer limit \
             (--max-object-bytes), and its format is read whole: its members \
             were not scanned",
            src.len()
        ))),
        None => Err(LimitHit::corrupt(format!(
            "{fmt:?}: {}",
            src.read_error()
                .unwrap_or_else(|| "the source ended early".to_string())
        ))),
    }
}

/// A format whose parser needs the whole container and decodes each member
/// whole.
pub(crate) fn whole(
    fmt: Format,
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let data = read_whole(fmt, src, budget)?;
    let stopped = crate::dispatch_extract(fmt, &data, budget, &mut |e, budget| {
        emit_entry(e, budget, visit).transpose()
    })?;
    stopped.transpose()
}

/// A reader that decodes its members whole from the parts of `src` it reads
/// itself ([`hold`], [`hold_prefix`], [`read_image`]), where [`whole`] holds the
/// container first: `read` hands its members to the visitor as they are made.
#[cfg_attr(not(feature = "autoit"), allow(dead_code))]
pub(crate) fn entries(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: Visit<()>,
    read: fn(&dyn ByteSource, &mut Budget, crate::Sink) -> crate::Extracted,
) -> Result<Option<()>, LimitHit> {
    let stopped = read(src, budget, &mut |e, budget| {
        emit_entry(e, budget, visit).transpose()
    })?;
    stopped.transpose()
}

/// `n` bytes of `src` from `off`, held in memory for a reader that decodes
/// them whole: borrowed when `src` is in memory, else read when they are at
/// most `--max-object-bytes`. `what` says what they are.
#[cfg_attr(not(feature = "autoit"), allow(dead_code))]
pub(crate) fn hold<'a>(
    what: &str,
    src: &'a dyn ByteSource,
    off: usize,
    n: usize,
    budget: &Budget,
) -> Result<std::borrow::Cow<'a, [u8]>, LimitHit> {
    let max = budget.limits.max_buffer_bytes;
    if src.as_slice().is_none() && n as u64 > max {
        return Err(LimitHit::new(format!(
            "{what} is {n} bytes, over the {max}-byte buffer limit (--max-object-bytes), \
             and its reader holds it whole: its members were not scanned"
        )));
    }
    Ok(src.window(off, n))
}

/// How many of `n` bytes of `src` a reader that takes what fits holds
/// ([`hold_prefix`]): all of them when `src` is in memory, else at most
/// `--max-object-bytes`.
#[cfg_attr(not(feature = "upx"), allow(dead_code))]
pub(crate) fn prefix_len(src: &dyn ByteSource, n: usize, budget: &Budget) -> usize {
    let max = usize::try_from(budget.limits.max_buffer_bytes).unwrap_or(usize::MAX);
    if src.as_slice().is_some() {
        n
    } else {
        n.min(max)
    }
}

/// [`hold`] for a reader that takes what fits: the first [`prefix_len`] of the
/// `n` bytes from `off`.
#[cfg_attr(not(feature = "upx"), allow(dead_code))]
pub(crate) fn hold_prefix<'a>(
    src: &'a dyn ByteSource,
    off: usize,
    n: usize,
    budget: &Budget,
) -> std::borrow::Cow<'a, [u8]> {
    src.window(off, prefix_len(src, n, budget))
}

/// The PE `src` as the emulator maps it: all of it when it is in memory or
/// fits `--max-object-bytes`, else the part up to the end of its last section
/// ([`crate::pe_image`]). `None` when `src` is not a PE. `Err` when it is one
/// whose image does not fit either.
#[cfg_attr(
    not(any(feature = "pepack", all(feature = "upx", feature = "pe-emu"))),
    allow(dead_code)
)]
pub(crate) fn read_image<'a>(
    src: &'a dyn ByteSource,
    budget: &Budget,
) -> Result<Option<std::borrow::Cow<'a, [u8]>>, LimitHit> {
    let max = usize::try_from(budget.limits.max_buffer_bytes).unwrap_or(usize::MAX);
    if let Some(image) = src.materialize(max).or_else(|| crate::pe_image(src, max)) {
        return Ok(Some(image));
    }
    if exav_pe_emu::pe::Pe::read(&|off, len| src.window(off, len)).is_none() {
        return Ok(None);
    }
    Err(LimitHit::new(format!(
        "the PE is {} bytes and its image, up to the end of its last section, is not \
         held in memory within the {max}-byte buffer limit (--max-object-bytes): the \
         emulator maps the image, so its stub was not run",
        src.len()
    )))
}

/// Hand the visitor a member an extractor decoded whole.
pub(crate) fn emit_entry(
    e: crate::Entry,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let meta = MemberMeta {
        name: e.name,
        comp_size: e.comp_size,
        size: e.unsupported.is_none().then_some(e.data.len() as u64),
        encrypted: e.encrypted,
        unsupported: e.unsupported,
        reason_kind: e.reason_kind,
        mtime: e.mtime,
        mode: e.mode,
        raster: e.raster,
        object_stream: e.object_stream,
        unheld_lines: e.unheld_lines,
        same_member: e.same_member,
        relaid: e.relaid,
        ..MemberMeta::default()
    };
    // An unsupported member may still carry what was decoded of it.
    let content = (e.unsupported.is_none() || !e.data.is_empty()).then_some(e.data);
    emit_held(&meta, content, e.holes, budget, visit)
}

/// Hand the visitor a member decoded whole. Its bytes are charged to the scan
/// budget, as a streamed member's are while it is read.
#[cfg_attr(not(any(feature = "zip", feature = "rar")), allow(dead_code))]
pub(crate) fn emit_bytes(
    meta: &MemberMeta,
    content: Option<Vec<u8>>,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    emit_held(meta, content, 0, budget, visit)
}

/// [`emit_bytes`], `holes` of the bytes being holes of a sparse file: those
/// are charged to [`crate::Limits::max_hole_bytes`] instead of the scan budget.
fn emit_held(
    meta: &MemberMeta,
    content: Option<Vec<u8>>,
    holes: u64,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    if let Some(data) = &content {
        let len = data.len() as u64;
        let holes = holes.min(len);
        if holes > budget.remaining_holes() {
            return Err(more_holes(meta, budget));
        }
        budget.charge_holes(holes)?;
        budget.charge_scan(len - holes)?;
    }
    Ok(visit(meta, content.map(Member::Bytes), budget))
}

/// A member's holes past what is left of [`crate::Limits::max_hole_bytes`].
fn more_holes(meta: &MemberMeta, budget: &Budget) -> LimitHit {
    LimitHit::new(format!(
        "member '{}' has more holes than the {} bytes of them a scan may hand over",
        crate::tree::quoted(&meta.name),
        budget.limits.max_hole_bytes
    ))
}

/// Shared driver for a single-member sequential compressor: seek to the start,
/// build a streaming `Read` decoder over the source via `mk`, and hand it to the
/// visitor under a [`BudgetReader`]. The decoder pulls compressed bytes on
/// demand, so a member decompressing to any size is never materialized here.
#[allow(dead_code)]
pub(crate) fn stream_single<'s>(
    source: &'s mut dyn Disk,
    budget: &mut Budget,
    visit: Visit<()>,
    name: &str,
    mk: &mut dyn FnMut(&'s mut dyn Disk) -> Result<Box<dyn Read + 's>, LimitHit>,
) -> Result<Option<()>, LimitHit> {
    let comp_size = source
        .seek(io::SeekFrom::End(0))
        .and_then(|len| source.seek(io::SeekFrom::Start(0)).map(|_| len))
        .map_err(|e| LimitHit::corrupt(format!("{name} seek: {e}")))?;
    budget.count_entry()?;
    let mut dec = mk(source)?;
    let meta = MemberMeta {
        name: name.to_string(),
        comp_size,
        stream_member: true,
        ..MemberMeta::default()
    };
    emit_stream(&meta, &mut *dec, budget, visit)
}

/// The most a member `comp_size` bytes long in its container may decode to
/// before its ratio is a bomb's ([`crate::ratio_guard`]): what its ratio
/// allows, and never less than the object limit, up to which a member is held
/// in memory and bounded by the memory limits. `None` when its size in the
/// container is unknown.
pub(crate) fn ratio_cap(comp_size: u64, budget: &Budget) -> Option<u64> {
    if comp_size == 0 {
        return None;
    }
    let ratio = budget.limits.max_compression_ratio.saturating_add(1);
    Some(
        comp_size
            .saturating_mul(ratio)
            .saturating_sub(1)
            .max(budget.limits.max_buffer_bytes),
    )
}

/// Hand the visitor a member decoded as it is read, under a [`BudgetReader`],
/// mapping an over-budget overflow to a [`LimitHit`].
///
/// A streamed member is not held here, so it is bounded by the cumulative
/// *scan* budget ([`Budget::remaining_scan`] = `max_scanned_bytes − scanned`), a
/// processing limit, not by the per-member *buffer* cap (`max_buffer_bytes`)
/// that bounds what is held whole. What the visitor reads is charged against
/// the scan budget, so a container of many large members is still bounded
/// cumulatively.
///
/// A member that goes past its compression ratio is cut there and left out,
/// what was decoded of it charged to the scan budget, and the reader goes on
/// with the next member ([`Budget::skip`]); the other limits end the walk.
pub(crate) fn emit_stream(
    meta: &MemberMeta,
    inner: &mut dyn Read,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    emit_stream_with_holes(meta, inner, None, budget, visit)
}

/// [`emit_stream`] for a file of a filesystem, `holes` counting the bytes
/// of holes `inner` gave: those are charged to [`crate::Limits::max_hole_bytes`]
/// instead of the scan budget.
pub(crate) fn emit_stream_with_holes(
    meta: &MemberMeta,
    inner: &mut dyn Read,
    holes: Option<&std::cell::Cell<u64>>,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let scan_cap = budget.remaining_scan();
    // A hole decodes from nothing, so the ratio is not asked of a file that
    // has them.
    let ratio_cap = ratio_cap(meta.comp_size, budget).filter(|_| holes.is_none());
    let cap = ratio_cap.map_or(scan_cap, |r| r.min(scan_cap));
    let mut br = BudgetReader::new(inner, cap);
    br.holes = holes;
    br.hole_cap = budget.remaining_holes();
    let out = visit(meta, Some(Member::Stream(&mut br)), budget);
    let hole_bytes = br.holes();
    // The visitor stopped on what it read within the budgets: that stands,
    // and what the member cost is charged without ending the walk again.
    if out.is_some() {
        let _ = budget.charge_scan(br.counted());
        let _ = budget.charge_holes(hole_bytes);
        return Ok(out);
    }
    if br.overflowed && hole_bytes > br.hole_cap {
        return Err(more_holes(meta, budget));
    }
    if br.overflowed {
        if ratio_cap.is_some_and(|r| r < scan_cap) {
            // The member is left; what was decoded of it is charged, so a
            // container of many of them still ends at the scan budget.
            budget.charge_scan(br.counted())?;
            let ratio = budget.limits.max_compression_ratio;
            budget.skip(format_args!(
                "member '{}': compression ratio > {ratio}",
                crate::tree::quoted(&meta.name)
            ));
            return Ok(out);
        }
        return Err(LimitHit::new(format!(
            "member '{}' exceeds scan budget {}",
            crate::tree::quoted(&meta.name),
            budget.limits.max_scanned_bytes
        )));
    }
    // A limit of the member's own decoder stopped it: the member is left, and
    // the walk reports the limit once its members are visited.
    if let Some(why) = br.stopped {
        budget.skip(format_args!(
            "member '{}': {why}",
            crate::tree::quoted(&meta.name)
        ));
    }
    budget.charge_scan(br.counted())?;
    budget.charge_holes(hole_bytes)?;
    Ok(out)
}

/// A reader that adds what it gives to a count.
// Dead in a build without the formats that count their input.
#[allow(dead_code)]
pub(crate) struct Counted<'a, R>(pub(crate) R, pub(crate) &'a std::cell::Cell<u64>);

impl<R: Read> Read for Counted<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.0.read(buf)?;
        self.1.set(self.1.get().saturating_add(n as u64));
        Ok(n)
    }
}

/// What the members a table of a container places take of it. The entries can
/// name the same bytes any number of times, and those bytes can decode to
/// nothing: what is taken past the container's size is charged to the scan.
// Dead in a build without the formats that have such a table.
#[allow(dead_code)]
pub(crate) struct Taken {
    size: u64,
    taken: u64,
}

#[allow(dead_code)]
impl Taken {
    /// For a container of `size` bytes.
    pub(crate) fn of(size: u64) -> Self {
        Taken { size, taken: 0 }
    }

    /// A member takes `len` bytes from `start` on, as far as the container goes.
    pub(crate) fn take(
        &mut self,
        start: u64,
        len: u64,
        budget: &mut Budget,
    ) -> Result<(), LimitHit> {
        let before = self.taken.max(self.size);
        self.taken = self
            .taken
            .saturating_add(len.min(self.size.saturating_sub(start)));
        budget.charge_scan(self.taken.saturating_sub(before))
    }
}

/// [`emit_stream`] for a member whose content is `[offset, offset + len)` of
/// the source the walk reads, as it stands, `inner` being a reader of those
/// bytes. The range goes in [`MemberMeta::range`].
// Dead in a build without the formats that name ranges.
#[allow(dead_code)]
pub(crate) fn emit_range(
    meta: &mut MemberMeta,
    (offset, len): (u64, u64),
    inner: &mut dyn Read,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    meta.range = Some((offset, len));
    emit_stream(meta, inner, budget, visit)
}

/// A member stored as it stands in its container, `(name, offset, size)`, or
/// a part of the container the walk stopped short of (too many partitions,
/// too many ISO directories, a table it would not walk) and why.
#[allow(dead_code)]
pub(crate) enum Region {
    Member(String, u64, u64),
    Unwalked(String, &'static str),
    /// A file the container lists and keeps outside itself
    /// ([`MemberMeta::elsewhere`]).
    #[allow(dead_code)]
    Elsewhere(String),
}

impl Region {
    /// The members `(name, offset, size)` as regions.
    #[allow(dead_code)]
    pub(crate) fn list(members: Vec<(String, u64, u64)>) -> Vec<Region> {
        members
            .into_iter()
            .map(|(name, offset, size)| Region::Member(name, offset, size))
            .collect()
    }
}

/// Emit pre-parsed stored (uncompressed) members by seeking to each and handing
/// the visitor a bounded window: the shared tail of every format whose members
/// are stored as they are (ar, cpio, machofat...). No member data is buffered.
// Dead only in a build with none of the STORED-OFFSET formats (ar, cpio,
// machofat, pyc, sfx, tnef, partition, iso, onenote); see
// `crate::cap_prealloc` for why the feature list is not spelled out.
#[allow(dead_code)]
pub(crate) fn stream_stored(
    source: &mut dyn Disk,
    budget: &mut Budget,
    visit: Visit<()>,
    members: Vec<Region>,
) -> Result<Option<()>, LimitHit> {
    stored(source, false, budget, visit, &mut members.into_iter())
}

/// [`stream_stored`] with the offsets in `src`, the source the walk reads:
/// each member's range is named in [`MemberMeta::range`].
#[allow(dead_code)]
pub(crate) fn stream_stored_ranges(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: Visit<()>,
    members: Vec<Region>,
) -> Result<Option<()>, LimitHit> {
    stored(
        &mut crate::source::Reader::new(src),
        true,
        budget,
        visit,
        &mut members.into_iter(),
    )
}

#[allow(dead_code)]
fn stored(
    source: &mut dyn Disk,
    ranges: bool,
    budget: &mut Budget,
    visit: Visit<()>,
    members: &mut dyn Iterator<Item = Region>,
) -> Result<Option<()>, LimitHit> {
    for region in members {
        budget.count_entry()?;
        let (name, offset, size) = match region {
            Region::Member(name, offset, size) => (name, offset, size),
            // Content that was never enumerated arrives as UNSUPPORTED.
            // Emitting it as an ordinary empty member would make "we did not
            // look" indistinguishable from "we looked and it was empty", which
            // is the shape of a silent clean.
            Region::Unwalked(name, reason) => {
                let meta = MemberMeta {
                    name,
                    unsupported: Some(reason),
                    ..MemberMeta::default()
                };
                if let Some(t) = visit(&meta, None, budget) {
                    return Ok(Some(t));
                }
                continue;
            }
            Region::Elsewhere(name) => {
                let meta = MemberMeta {
                    name,
                    elsewhere: true,
                    ..MemberMeta::default()
                };
                if let Some(t) = emit_bytes(&meta, Some(Vec::new()), budget, visit)? {
                    return Ok(Some(t));
                }
                continue;
            }
        };
        source
            .seek(io::SeekFrom::Start(offset))
            .map_err(|e| LimitHit::corrupt(format!("stored member seek: {e}")))?;
        let mut window = source.take(size);
        let meta = MemberMeta {
            name,
            comp_size: size,
            size: Some(size),
            range: ranges.then_some((offset, size)),
            ..MemberMeta::default()
        };
        if let Some(t) = emit_stream(&meta, &mut window, budget, visit)? {
            return Ok(Some(t));
        }
    }
    Ok(None)
}

/// True if `err` is the `BudgetReader` over-budget sentinel (a bomb), as
/// opposed to a genuine I/O error from the underlying source. Callers running a
/// member reader (e.g. a streaming matcher in `exav-core`) use this to map the
/// stop to `LimitsExceeded` rather than a hard I/O failure.
pub fn is_budget_overflow(err: &io::Error) -> bool {
    // By its text too: a decoder may pass it on as a new error of the same words.
    err.get_ref()
        .is_some_and(|e| e.is::<BudgetOverflow>() || e.to_string() == BUDGET_OVERFLOW)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Limits;
    use std::io::Cursor;

    /// Every member `(name, bytes)` a visitor reading each one whole sees in
    /// `blob`, leaving out those reported unsupported.
    ///
    /// Every test using it is behind a format feature, so it is dead in a build
    /// with none of them compiled in.
    #[allow(dead_code)]
    fn members(fmt: Format, blob: &[u8]) -> Vec<(String, Vec<u8>)> {
        members_with(fmt, blob, Budget::new(Limits::default()))
    }

    #[allow(dead_code)] // see `members`
    fn members_with(fmt: Format, blob: &[u8], mut budget: Budget) -> Vec<(String, Vec<u8>)> {
        let mut out: Vec<(String, Vec<u8>)> = Vec::new();
        let mut visit = |m: &MemberMeta, content: Option<Member<'_>>, _: &mut Budget| {
            if m.unsupported.is_some() {
                return None::<()>;
            }
            let data = match content {
                None => Vec::new(),
                Some(Member::Bytes(d)) => d,
                Some(Member::Stream(r)) => {
                    let mut d = Vec::new();
                    let _ = r.read_to_end(&mut d);
                    d
                }
            };
            out.push((m.name.clone(), data));
            None
        };
        let _ = walk(fmt, &blob, &mut budget, &mut visit);
        out
    }

    /// `blob`'s members are exactly `want`.
    #[allow(dead_code)] // see `members`
    fn assert_members(fmt: Format, blob: &[u8], want: &[(&str, &[u8])]) {
        let want: Vec<(String, Vec<u8>)> = want
            .iter()
            .map(|(n, d)| (n.to_string(), d.to_vec()))
            .collect();
        assert_eq!(members(fmt, blob), want, "{fmt:?}");
    }

    /// An LHA member compressed with a method there is no decoder for is
    /// reported, not skipped, and the walk goes on to the next one.
    #[cfg(feature = "lha")]
    #[test]
    fn an_lha_member_with_an_unknown_method_is_reported() {
        // Level-0 headers: size, checksum, method, sizes, time, attribute,
        // level, name, CRC-16 of the content.
        fn member(method: &[u8; 5], name: &[u8], body: &[u8]) -> Vec<u8> {
            let crc = body.iter().fold(0u16, |mut crc, &b| {
                crc ^= b as u16;
                for _ in 0..8 {
                    crc = if crc & 1 != 0 {
                        (crc >> 1) ^ 0xA001
                    } else {
                        crc >> 1
                    };
                }
                crc
            });
            let mut h = method.to_vec();
            h.extend_from_slice(&(body.len() as u32).to_le_bytes());
            h.extend_from_slice(&(body.len() as u32).to_le_bytes());
            h.extend_from_slice(&[0, 0, 0x21, 0x5a, 0x20, 0]);
            h.push(name.len() as u8);
            h.extend_from_slice(name);
            h.extend_from_slice(&crc.to_le_bytes());
            let sum = h.iter().fold(0u8, |s, &b| s.wrapping_add(b));
            [&[h.len() as u8, sum][..], &h, body].concat()
        }
        let blob = [
            member(b"-lh0-", b"a.txt", b"hello"),
            member(b"-lh9-", b"b.txt", b"12345"),
            vec![0],
        ]
        .concat();
        let mut seen = Vec::new();
        let mut budget = Budget::new(Limits::default());
        walk(
            Format::Lha,
            &blob.as_slice(),
            &mut budget,
            &mut |m, content, b| {
                let data = content.map(|c| c.into_bytes(m, b).unwrap().0);
                seen.push((m.name.clone(), m.unsupported.is_some(), data));
                None::<()>
            },
        )
        .unwrap();
        assert_eq!(
            seen,
            [
                ("a.txt".to_string(), false, Some(b"hello".to_vec())),
                ("b.txt".to_string(), true, None),
            ]
        );
    }

    /// A ZIP whose central directory will not parse is salvaged from its local
    /// headers, and each salvaged member counts once toward `max_members`.
    #[cfg(feature = "zip")]
    #[test]
    fn a_salvaged_zip_counts_each_member_once() {
        use std::io::Write;
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zip = crate::zip_write::ZipWriter::new(&mut buf);
            let opts =
                crate::zip_write::FileOptions::default().method(crate::zip_write::Method::Stored);
            for name in ["a.txt", "b.txt"] {
                zip.start_file(name, opts).unwrap();
                zip.write_all(b"member").unwrap();
            }
            zip.finish().unwrap();
        }
        let mut blob = buf.into_inner();
        // Point the end-of-central-directory record's directory offset past
        // the end of the file, so only the local headers remain usable.
        let eocd = blob.len() - 22;
        blob[eocd + 16..eocd + 20].copy_from_slice(&u32::MAX.to_le_bytes());

        let mut budget = Budget::new(Limits {
            max_members: 2,
            ..Limits::default()
        });
        let mut seen = 0;
        let mut visit = |_: &MemberMeta, _: Option<Member<'_>>, _: &mut Budget| -> Option<()> {
            seen += 1;
            None
        };
        let walked = walk(Format::Zip, &blob, &mut budget, &mut visit);
        assert!(walked.is_ok(), "{:?}", walked.err());
        assert_eq!(seen, 2);
    }

    /// A member whose local header and data are in the file but whose entry is
    /// missing from the central directory is still visited: the target extracts
    /// it, so the scan has to read it.
    #[cfg(feature = "zip")]
    #[test]
    fn a_member_hidden_from_the_central_directory_is_visited() {
        use std::io::Write;
        let zip_of = |name: &str, data: &[u8]| {
            let mut buf = Cursor::new(Vec::new());
            {
                let mut zip = crate::zip_write::ZipWriter::new(&mut buf);
                let opts = crate::zip_write::FileOptions::default()
                    .method(crate::zip_write::Method::Stored);
                zip.start_file(name, opts).unwrap();
                zip.write_all(data).unwrap();
                zip.finish().unwrap();
            }
            buf.into_inner()
        };
        let cd_offset = |z: &[u8]| {
            let eocd = z.len() - 22;
            u32::from_le_bytes(z[eocd + 16..eocd + 20].try_into().unwrap()) as usize
        };
        let listed = zip_of("listed.txt", b"listed");
        let hidden = zip_of("hidden.txt", b"hidden");
        // Splice `hidden.txt`'s local header and data in ahead of the listed
        // archive's central directory, and move the directory offset past it.
        let orphan = &hidden[..cd_offset(&hidden)];
        let cd = cd_offset(&listed);
        let mut blob = listed[..cd].to_vec();
        blob.extend_from_slice(orphan);
        blob.extend_from_slice(&listed[cd..]);
        let eocd = blob.len() - 22;
        blob[eocd + 16..eocd + 20].copy_from_slice(&((cd + orphan.len()) as u32).to_le_bytes());

        let names: Vec<String> = members(Format::Zip, &blob)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert_eq!(names, ["listed.txt", "hidden.txt"]);
    }

    // A member at exactly the cap reads fully, with no overflow.
    #[test]
    fn budget_reader_delivers_up_to_cap() {
        let data = vec![b'A'; 1000];
        let mut src = Cursor::new(data);
        let mut br = BudgetReader::new(&mut src, 1000);
        let mut out = Vec::new();
        br.read_to_end(&mut out).unwrap();
        assert_eq!(out.len(), 1000);
        assert_eq!(br.count(), 1000);
        assert!(!br.overflowed);
    }

    /// What a visitor reading all of a member of `len` zeros of `comp_size`
    /// bytes in its container gets of it, and what `emit_stream` made of the
    /// member under `limits`.
    fn stream_of_zeros(
        limits: Limits,
        comp_size: u64,
        len: u64,
    ) -> (usize, Result<Option<()>, LimitHit>, Budget) {
        let mut budget = Budget::new(limits);
        let meta = MemberMeta {
            name: "z".to_string(),
            comp_size,
            ..MemberMeta::default()
        };
        let mut got = 0;
        let out = emit_stream(
            &meta,
            &mut io::repeat(0).take(len),
            &mut budget,
            &mut |_, content, _| {
                if let Some(Member::Stream(r)) = content {
                    let mut all = Vec::new();
                    let _ = r.read_to_end(&mut all);
                    got = all.len();
                }
                None::<()>
            },
        );
        (got, out, budget)
    }

    /// A member that goes past its ratio is cut where the ratio allows, what
    /// was decoded of it is charged to the scan budget, and the reader is told
    /// to go on: the limit is kept for the walk to end with.
    #[test]
    fn a_member_over_the_ratio_is_cut_charged_and_left() {
        let limits = Limits {
            max_compression_ratio: 10,
            max_buffer_bytes: 100,
            ..Limits::default()
        };
        // 50 bytes in the container allow 50 * 11 - 1 = 549 bytes out.
        let (got, out, budget) = stream_of_zeros(limits.clone(), 50, 10_000);
        assert_eq!(out.unwrap(), None);
        assert_eq!((got, budget.scanned.get()), (549, 549));
        let skipped = budget.skipped.expect("the member is noted");
        assert_eq!(skipped.reason, "member 'z': compression ratio > 10");
        // Exactly what the ratio allows is a member within it.
        let (got, out, budget) = stream_of_zeros(limits, 50, 549);
        assert_eq!(out.unwrap(), None);
        assert_eq!((got, budget.scanned.get()), (549, 549));
        assert!(budget.skipped.is_none());
    }

    /// A source that ran out of what a limit allows gives short reads: the walk
    /// of it ends with that limit, whatever its reader made of them (a ZIP
    /// whose directory cannot be read falls back to holding the container).
    #[test]
    fn a_walk_over_a_source_a_limit_stopped_ends_with_that_limit() {
        struct Spent;
        impl ByteSource for Spent {
            fn len(&self) -> usize {
                10_000
            }
            fn window(&self, _: usize, _: usize) -> std::borrow::Cow<'_, [u8]> {
                std::borrow::Cow::Borrowed(&[])
            }
            fn read_error(&self) -> Option<String> {
                Some("read at 0 failed".to_string())
            }
            fn limit_hit(&self) -> Option<LimitHit> {
                Some(crate::scan_spent(7, "--the-flag"))
            }
            fn identity(&self) -> (usize, usize) {
                (0, 10_000)
            }
        }
        let mut budget = Budget::new(Limits {
            max_buffer_bytes: 100,
            ..Limits::default()
        });
        let got = walk(Format::Zip, &Spent, &mut budget, &mut |_, _, _| Some(()));
        let hit = got.expect_err("the walk ends with a limit");
        assert_eq!(hit.kind, crate::LimitKind::MaxScanSize);
        assert!(hit.reason.contains("--the-flag"), "{}", hit.reason);
    }

    /// A member whose decoder stops at a limit of its own is left out, and the
    /// walk reports it whatever the visitor does with the read error, unless
    /// the visitor stopped on a find.
    #[test]
    fn a_member_stopped_by_its_decoder_is_reported_as_a_limit() {
        struct Stops;
        impl Read for Stops {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(limit_stop_because("no room (--max-object-bytes)"))
            }
        }
        let run = |find: bool| {
            let mut budget = Budget::new(Limits::default());
            let meta = MemberMeta {
                name: "m".to_string(),
                ..MemberMeta::default()
            };
            let out = emit_stream(&meta, &mut Stops, &mut budget, &mut |_, content, _| {
                if let Some(Member::Stream(r)) = content {
                    let _ = r.read(&mut [0u8; 8]);
                }
                find.then_some(())
            });
            (out.unwrap(), budget.skipped)
        };
        let (out, skipped) = run(false);
        assert_eq!(out, None);
        let reason = skipped.expect("the member is noted").reason;
        assert_eq!(reason, "member 'm': no room (--max-object-bytes)");
        let (out, skipped) = run(true);
        assert_eq!(out, Some(()));
        assert!(skipped.is_none());
    }

    /// A member left out is the business of the container it is in: a
    /// container in a later member of it ends with no limit of its own, and the
    /// outer one still ends with the ratio.
    #[cfg(feature = "zip")]
    #[test]
    fn a_member_left_out_is_reported_by_its_own_container() {
        use crate::zip_write::Method;
        use std::io::Write;
        let zip_of = |members: &[(&str, &[u8], Method)]| {
            let mut w = crate::zip_write::ZipWriter::new(Cursor::new(Vec::new()));
            for (name, body, method) in members {
                let options = crate::zip_write::FileOptions::default().method(*method);
                w.start_file(name, options).unwrap();
                w.write_all(body).unwrap();
            }
            w.finish().unwrap().into_inner()
        };
        let stored = Method::Stored;
        let deflated = Method::Deflated;
        let inner = zip_of(&[("a.txt", b"nothing", stored)]);
        let outer = zip_of(&[
            ("zeros.bin", &vec![0u8; 1 << 20], deflated),
            ("inner.zip", &inner, stored),
        ]);
        let mut budget = Budget::new(Limits {
            max_compression_ratio: 100,
            max_buffer_bytes: 64 * 1024,
            ..Limits::default()
        });
        let mut inner_end = None;
        let end = walk::<()>(
            Format::Zip,
            &outer.as_slice(),
            &mut budget,
            &mut |meta, content, budget| {
                let mut bytes = Vec::new();
                if let Some(Member::Stream(r)) = content {
                    let _ = r.read_to_end(&mut bytes);
                }
                if meta.name == "inner.zip" {
                    let nested =
                        walk::<()>(Format::Zip, &bytes.as_slice(), budget, &mut |_, _, _| None);
                    inner_end = Some(nested);
                }
                None
            },
        );
        assert!(matches!(inner_end, Some(Ok(None))), "{inner_end:?}");
        let reason = end.unwrap_err().reason;
        assert!(reason.contains("zeros.bin"), "{reason}");
    }

    /// The ratio acts on a member past the object limit, and not before.
    #[test]
    fn the_ratio_acts_only_past_the_object_limit() {
        let limits = Limits {
            max_compression_ratio: 10,
            max_buffer_bytes: 1000,
            ..Limits::default()
        };
        // 5 bytes in the container allow 5 * 11 - 1 = 54 out by the ratio,
        // and 1000 by the object limit.
        let (got, _, budget) = stream_of_zeros(limits.clone(), 5, 1000);
        assert_eq!(got, 1000);
        assert!(budget.skipped.is_none());
        let (got, _, budget) = stream_of_zeros(limits, 5, 1001);
        assert_eq!(got, 1000);
        assert!(budget.skipped.is_some());
    }

    /// How many members of `blob` name a range, each checked to hold the bytes
    /// its stream gives.
    #[allow(dead_code)] // see `members`
    fn ranges_hold_the_streams(blob: &[u8]) -> usize {
        let fmt = crate::detect(&blob).expect("a format");
        let mut budget = Budget::new(Limits::default());
        let mut named = 0;
        let mut visit = |m: &MemberMeta, content: Option<Member<'_>>, _: &mut Budget| {
            if let (Some((off, len)), Some(Member::Stream(r))) = (m.range, content) {
                let mut d = Vec::new();
                r.read_to_end(&mut d).unwrap();
                let (off, len) = (off as usize, len as usize);
                assert_eq!(d, blob[off..off + len], "{fmt:?} member {}", m.name);
                named += 1;
            }
            None::<()>
        };
        walk(fmt, &blob, &mut budget, &mut visit).unwrap();
        named
    }

    /// A member that names a range is those bytes of the source, wherever
    /// the format puts its members.
    #[cfg(all(feature = "zip", feature = "ar", feature = "rpm"))]
    #[test]
    fn a_member_range_is_the_member() {
        use std::io::Write;
        let zip = |prefix: &[u8]| {
            let mut w = crate::zip_write::ZipWriter::new(Cursor::new(Vec::new()));
            let stored =
                crate::zip_write::FileOptions::default().method(crate::zip_write::Method::Stored);
            for (name, body) in [("a", &b"first member"[..]), ("b", &[7u8; 5000][..])] {
                w.start_file(name, stored).unwrap();
                w.write_all(body).unwrap();
            }
            let deflated = crate::zip_write::FileOptions::default();
            w.start_file("c", deflated).unwrap();
            w.write_all(&[1u8; 4000]).unwrap();
            [prefix, &w.finish().unwrap().into_inner()].concat()
        };
        // Stored members only: a deflated one has no range.
        assert_eq!(ranges_hold_the_streams(&zip(b"")), 2);
        // Behind a stub, as a self-extractor has it.
        let stub = [b"MZ".as_slice(), &[0x90; 3000]].concat();
        let sfx = zip(&stub);
        let mut budget = Budget::new(Limits::default());
        let mut named = 0;
        let mut visit = |m: &MemberMeta, content: Option<Member<'_>>, _: &mut Budget| {
            if let (Some((off, len)), Some(Member::Stream(r))) = (m.range, content) {
                let mut d = Vec::new();
                r.read_to_end(&mut d).unwrap();
                assert_eq!(d, sfx[off as usize..(off + len) as usize]);
                named += 1;
            }
            None::<()>
        };
        walk(Format::Zip, &sfx.as_slice(), &mut budget, &mut visit).unwrap();
        assert_eq!(named, 2);
        let mut ar = b"!<arch>\n".to_vec();
        for (name, data) in [("a.txt/", &b"abc"[..]), ("b.bin/", b"xy")] {
            let mut hdr = [b' '; 60];
            hdr[..name.len()].copy_from_slice(name.as_bytes());
            let size = data.len().to_string();
            hdr[48..48 + size.len()].copy_from_slice(size.as_bytes());
            hdr[58..].copy_from_slice(b"`\n");
            ar.extend_from_slice(&hdr);
            ar.extend_from_slice(data);
            if data.len() % 2 == 1 {
                ar.push(b'\n');
            }
        }
        assert_eq!(ranges_hold_the_streams(&ar), 2);
        let rpm = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/rpm/hello.rpm"
        ))
        .unwrap();
        assert!(ranges_hold_the_streams(&rpm) > 0);
    }

    #[cfg(feature = "ar")]
    #[test]
    fn ar_members() {
        let mut blob = Vec::new();
        blob.extend_from_slice(b"!<arch>\n");
        let member = |name: &str, data: &[u8], out: &mut Vec<u8>| {
            let mut hdr = [b' '; 60];
            hdr[..name.len()].copy_from_slice(name.as_bytes());
            let size = format!("{}", data.len());
            hdr[48..48 + size.len()].copy_from_slice(size.as_bytes());
            hdr[58] = b'`';
            hdr[59] = b'\n';
            out.extend_from_slice(&hdr);
            out.extend_from_slice(data);
            if data.len() % 2 == 1 {
                out.push(b'\n'); // pad to even
            }
        };
        member("a.txt/", b"abc", &mut blob); // odd → padded
        member("b.bin/", b"xy", &mut blob);
        assert_members(Format::Ar, &blob, &[("a.txt", b"abc"), ("b.bin", b"xy")]);
    }

    #[cfg(feature = "cpio")]
    #[test]
    fn cpio_newc_members() {
        // SVR4 "new ASCII" cpio: 110-byte hex header, header+name and data each
        // padded to 4 bytes.
        fn member(name: &str, data: &[u8], out: &mut Vec<u8>) {
            let name_z = format!("{name}\0");
            let mut h = Vec::new();
            h.extend_from_slice(b"070701");
            let f = |v: usize| format!("{v:08x}");
            // 13 fields: ino, mode, uid, gid, nlink, mtime, FILESIZE, devmajor,
            // devminor, rdevmajor, rdevminor, NAMESIZE, check.
            for field in [0, 0, 0, 0, 0, 0, data.len(), 0, 0, 0, 0, name_z.len(), 0] {
                h.extend_from_slice(f(field).as_bytes());
            }
            assert_eq!(h.len(), 110);
            out.extend_from_slice(&h);
            out.extend_from_slice(name_z.as_bytes());
            while !out.len().is_multiple_of(4) {
                out.push(0);
            }
            out.extend_from_slice(data);
            while !out.len().is_multiple_of(4) {
                out.push(0);
            }
        }
        let mut blob = Vec::new();
        member("dir/a.txt", b"hello world", &mut blob);
        member("b.bin", b"\x00\x01\x02\x03\x04", &mut blob);
        // Trailer.
        member("TRAILER!!!", b"", &mut blob);
        assert_members(
            Format::Cpio,
            &blob,
            &[
                ("dir/a.txt", b"hello world"),
                ("b.bin", b"\x00\x01\x02\x03\x04"),
            ],
        );
    }

    #[cfg(feature = "machofat")]
    #[test]
    fn machofat_members() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes()); // FAT_MAGIC
        blob.extend_from_slice(&2u32.to_be_bytes()); // nfat_arch = 2
        let a0 = &b"ARCH-ZERO-DATA"[..];
        let a1 = &b"ARCH-ONE"[..];
        let a0_off = 48u32; // 8-byte header + 2 * 20-byte records
        let a1_off = a0_off + a0.len() as u32;
        for (off, data) in [(a0_off, a0), (a1_off, a1)] {
            blob.extend_from_slice(&0u32.to_be_bytes()); // cputype
            blob.extend_from_slice(&0u32.to_be_bytes()); // cpusubtype
            blob.extend_from_slice(&off.to_be_bytes());
            blob.extend_from_slice(&(data.len() as u32).to_be_bytes());
            blob.extend_from_slice(&0u32.to_be_bytes()); // align
        }
        blob.extend_from_slice(a0);
        blob.extend_from_slice(a1);
        assert_members(
            Format::Machofat,
            &blob,
            &[("macho-arch-0", a0), ("macho-arch-1", a1)],
        );
    }

    #[cfg(feature = "onenote")]
    #[test]
    fn onenote_members() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&crate::formats::onenote::ONENOTE_HEADER_GUID);
        blob.extend_from_slice(&[0u8; 16]); // filler
        let fds = [
            0xE7, 0x16, 0xE3, 0xBD, 0x65, 0x26, 0x11, 0x45, 0xA4, 0xC4, 0x8D, 0x4D, 0x0B, 0x7A,
            0x9E, 0xAC,
        ];
        let payload = &b"MZ...embedded executable payload..."[..];
        blob.extend_from_slice(&fds);
        blob.extend_from_slice(&(payload.len() as u64).to_le_bytes()); // cbLength
        blob.extend_from_slice(&0u32.to_le_bytes()); // unused
        blob.extend_from_slice(&0u64.to_le_bytes()); // reserved
        blob.extend_from_slice(payload);
        assert_members(Format::OneNote, &blob, &[("onenote-embedded-0", payload)]);
    }

    #[cfg(feature = "szdd")]
    #[test]
    fn szdd_member() {
        let payload = &b"HELLO SZDD WORLD -- literal-encoded body for the equivalence test"[..];
        let mut blob = Vec::new();
        blob.extend_from_slice(b"SZDD\x88\xF0\x27\x33"); // magic
        blob.push(b'A'); // compression mode
        blob.push(0); // last-char
        blob.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // declared size
        for chunk in payload.chunks(8) {
            // Flag with a set bit per literal in this group (set bit = literal).
            let flag = ((1u16 << chunk.len()) - 1) as u8;
            blob.push(flag);
            blob.extend_from_slice(chunk);
        }
        assert_members(Format::Szdd, &blob, &[("expanded.bin", payload)]);
    }

    /// Every `compress` fixture, at both code widths, decodes to the file it
    /// was made from, and cut short to a prefix of it. The fixtures cross width
    /// changes and table resets, and are larger than a source chunk.
    #[cfg(feature = "lzw")]
    #[test]
    fn lzw_member_is_the_compressed_file() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/lzw");
        let mut seen = 0;
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let path = e.path().to_string_lossy().into_owned();
            let Some(stem) = path.split(".b1").next().filter(|_| path.contains(".Z")) else {
                continue;
            };
            // `read_fixture` unmasks `<path>.xor` itself.
            let blob = crate::read_fixture(path.trim_end_matches(".xor")).unwrap();
            let plain = crate::read_fixture(&format!("{stem}.txt")).unwrap();
            assert!(blob.starts_with(&[0x1f, 0x9d]), "{path}");
            assert!(blob.len() > 4 * crate::source::CHUNK || !path.contains("bigreset"));
            assert_members(Format::Lzw, &blob, &[("lzw-content", &plain)]);
            let cut = &members(Format::Lzw, &blob[..blob.len() * 2 / 3])[0].1;
            assert!(!cut.is_empty() && plain.starts_with(cut), "{path}");
            seen += 1;
        }
        assert_eq!(seen, 10);
    }

    /// A linked frame whose matches reach back tens of KiB into earlier blocks,
    /// across a skippable frame and into a legacy one, decodes to what its
    /// sequences say; cut short, to a prefix of that.
    #[cfg(feature = "lz4")]
    #[test]
    fn lz4_matches_reach_back_across_blocks_and_frames() {
        // One LZ4 length field: the nibble, then 255s and the remainder.
        fn len_field(n: usize, nibble: &mut u8, tail: &mut Vec<u8>) {
            if n < 15 {
                *nibble = n as u8;
                return;
            }
            *nibble = 15;
            let mut rest = n - 15;
            while rest >= 255 {
                tail.push(255);
                rest -= 255;
            }
            tail.push(rest as u8);
        }
        fn sequence(lits: &[u8], offset: u16, mlen: usize, out: &mut Vec<u8>) {
            let (mut hi, mut lo) = (0u8, 0u8);
            let (mut lit_tail, mut match_tail) = (Vec::new(), Vec::new());
            len_field(lits.len(), &mut hi, &mut lit_tail);
            len_field(mlen - 4, &mut lo, &mut match_tail);
            out.push(hi << 4 | lo);
            out.extend_from_slice(&lit_tail);
            out.extend_from_slice(lits);
            out.extend_from_slice(&offset.to_le_bytes());
            out.extend_from_slice(&match_tail);
        }
        let mut seed = 0x2545_f491_u32;
        let mut noise = |n: usize| -> Vec<u8> {
            (0..n)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 17;
                    seed ^= seed << 5;
                    seed as u8
                })
                .collect()
        };
        // What the sequences decode to, built alongside them.
        let mut want: Vec<u8> = Vec::new();
        let copy_back = |want: &mut Vec<u8>, offset: usize, len: usize| {
            for _ in 0..len {
                let b = want[want.len() - offset];
                want.push(b);
            }
        };
        let mut linked = vec![0x04, 0x22, 0x4D, 0x18, 0x40, 0x70, 0xDF];
        // A stored block first, so the matches after it have 70 KB behind them.
        let first = noise(70_000);
        linked.extend_from_slice(&(first.len() as u32 | 0x8000_0000).to_le_bytes());
        linked.extend_from_slice(&first);
        want.extend_from_slice(&first);
        for _ in 0..40 {
            let mut body = Vec::new();
            let lits = noise(1000);
            sequence(&lits, 60_000, 5000, &mut body);
            want.extend_from_slice(&lits);
            copy_back(&mut want, 60_000, 5000);
            // A block ends with literals only.
            let tail = noise(5);
            body.push(5 << 4);
            body.extend_from_slice(&tail);
            want.extend_from_slice(&tail);
            linked.extend_from_slice(&(body.len() as u32).to_le_bytes());
            linked.extend_from_slice(&body);
        }
        linked.extend_from_slice(&0u32.to_le_bytes());
        // A skippable frame, then a legacy one reaching back into the first.
        linked.extend_from_slice(&[0x5A, 0x2A, 0x4D, 0x18, 3, 0, 0, 0, 1, 2, 3]);
        linked.extend_from_slice(&[0x02, 0x21, 0x4C, 0x18]);
        let mut body = Vec::new();
        sequence(b"legacy", 65_535, 3000, &mut body);
        want.extend_from_slice(b"legacy");
        copy_back(&mut want, 65_535, 3000);
        body.push(1 << 4);
        body.push(b'!');
        want.push(b'!');
        linked.extend_from_slice(&(body.len() as u32).to_le_bytes());
        linked.extend_from_slice(&body);

        assert_members(Format::Lz4, &linked, &[("lz4-content", &want)]);
        let cut = &members(Format::Lz4, &linked[..linked.len() * 2 / 3])[0].1;
        assert!(!cut.is_empty() && want.starts_with(cut));
    }

    /// Every DMG fixture, HFS+ and APFS, plain, compressed and encrypted,
    /// yields its one file.
    #[cfg(feature = "dmg")]
    #[test]
    fn dmg_members() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dmg");
        let mut seen = 0;
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let path = e.path().to_string_lossy().into_owned();
            if !path.ends_with(".dmg") {
                continue;
            }
            let blob = std::fs::read(&path).unwrap();
            let budget = Budget::with_passwords(Limits::default(), vec!["test123".to_string()]);
            let files = members_with(Format::Dmg, &blob, budget);
            seen += 1;
            if cfg!(not(feature = "decrypt")) && path.contains("encrypted") {
                assert!(files.is_empty(), "{path}");
                continue;
            }
            assert_eq!(
                files,
                [("/test.txt".to_string(), b"hello hfs+\n".to_vec())],
                "{path}"
            );
        }
        assert_eq!(seen, 8);
    }

    // Every codec decodes, including the solid multi-file case, where each file
    // is carved from one decompressed block by skip+take without buffering
    // the block.
    #[cfg(feature = "sevenz")]
    #[test]
    fn sevenz_codecs_decode() {
        for name in [
            "lzma2.7z",
            "lzma.7z",
            "copy.7z",
            "deflate.7z",
            "bzip2.7z",
            "lzma2_solid.7z",
        ] {
            let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/7z")
                .join(name);
            let files = members(Format::SevenZip, &std::fs::read(&p).unwrap());
            assert!(
                !files.is_empty() && files.iter().all(|(_, d)| !d.is_empty()),
                "{name}"
            );
        }
    }

    // No valid multi-file cab fixture ships (only fuzz cases), so we build a
    // minimal STORED (uncompressed) cab with files in one folder, exercising
    // FolderReader and the skip/window/offset logic in stream_cab.
    #[cfg(feature = "cab")]
    #[test]
    fn cab_stored_members() {
        fn build_stored_cab(files: &[(&str, &[u8])]) -> Vec<u8> {
            let folder_data: Vec<u8> = files.iter().flat_map(|(_, d)| d.iter().copied()).collect();
            let cffile_start = 36u32 + 8; // header + 1 CFFOLDER
            let mut cffile_len = 0u32;
            for (n, _) in files {
                cffile_len += 16 + n.len() as u32 + 1;
            }
            let cfdata_start = cffile_start + cffile_len;
            let mut out = Vec::new();
            out.extend_from_slice(b"MSCF");
            out.extend_from_slice(&0u32.to_le_bytes()); // reserved1
            out.extend_from_slice(&0u32.to_le_bytes()); // cbCabinet (unused by layout)
            out.extend_from_slice(&0u32.to_le_bytes()); // reserved2
            out.extend_from_slice(&cffile_start.to_le_bytes()); // coffFiles
            out.extend_from_slice(&0u32.to_le_bytes()); // reserved3
            out.push(3); // minor
            out.push(1); // major
            out.extend_from_slice(&1u16.to_le_bytes()); // cFolders
            out.extend_from_slice(&(files.len() as u16).to_le_bytes()); // cFiles
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // setID
            out.extend_from_slice(&0u16.to_le_bytes()); // iCabinet
            // CFFOLDER
            out.extend_from_slice(&cfdata_start.to_le_bytes()); // coffCabStart
            out.extend_from_slice(&1u16.to_le_bytes()); // cCFData
            out.extend_from_slice(&0u16.to_le_bytes()); // typeCompress = None (stored)
            // CFFILE table
            let mut off = 0u32;
            for (n, d) in files {
                out.extend_from_slice(&(d.len() as u32).to_le_bytes()); // cbFile
                out.extend_from_slice(&off.to_le_bytes()); // uoffFolderStart
                out.extend_from_slice(&0u16.to_le_bytes()); // iFolder
                out.extend_from_slice(&0u16.to_le_bytes()); // date
                out.extend_from_slice(&0u16.to_le_bytes()); // time
                out.extend_from_slice(&0u16.to_le_bytes()); // attribs
                out.extend_from_slice(n.as_bytes());
                out.push(0);
                off += d.len() as u32;
            }
            // Single CFDATA block (stored): csum, cbData, cbUncomp, data.
            out.extend_from_slice(&0u32.to_le_bytes()); // checksum
            out.extend_from_slice(&(folder_data.len() as u16).to_le_bytes()); // cbData
            out.extend_from_slice(&(folder_data.len() as u16).to_le_bytes()); // cbUncomp
            out.extend_from_slice(&folder_data);
            out
        }
        let two: [(&str, &[u8]); 2] = [
            ("readme.txt", b"hello cab world"),
            ("data.bin", b"\x00\x01\x02\x03\x04\x05"),
        ];
        assert_members(Format::Cab, &build_stored_cab(&two), &two);
        // Three files in one folder with a gap-free layout also exercises the
        // per-file skip/window/offset bookkeeping.
        let three: [(&str, &[u8]); 3] = [("x", b"AAAA"), ("y", b"BBBBBBBB"), ("z", b"C")];
        assert_members(Format::Cab, &build_stored_cab(&three), &three);
    }

    // MSZIP cab (via the `cab` crate) with a multi-block folder: exercises the
    // FolderReader over a real compressed folder whose 2nd+ blocks reference the
    // previous block's window (the MSZIP dictionary-priming fix).
    #[cfg(feature = "cab")]
    #[test]
    fn cab_mszip_members() {
        let mut builder = cab::CabinetBuilder::new();
        let folder = builder.add_folder(cab::CompressionType::MsZip);
        folder.add_file("big.bin");
        folder.add_file("tail.txt");
        let mut blob = Vec::new();
        let mut writer = builder.build(std::io::Cursor::new(&mut blob)).unwrap();
        let big: Vec<u8> = (0..100_000u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 24) as u8)
            .collect();
        let bodies: [&[u8]; 2] = [&big, b"the trailing file"];
        let mut i = 0;
        while let Some(mut w) = writer.next_file().unwrap() {
            std::io::Write::write_all(&mut w, bodies[i]).unwrap();
            i += 1;
        }
        writer.finish().unwrap();
        assert_members(
            Format::Cab,
            &blob,
            &[("big.bin", &big), ("tail.txt", bodies[1])],
        );
    }

    // A member past the cap: never delivers a byte beyond `cap`, and the read
    // past the cap is a hard error (never a silent EOF), flagged as overflow.
    #[test]
    fn budget_reader_errors_past_cap() {
        let data = vec![b'B'; 5000];
        let mut src = Cursor::new(data);
        let mut br = BudgetReader::new(&mut src, 1000);
        let mut out = Vec::new();
        let err = br.read_to_end(&mut out).unwrap_err();
        assert!(is_budget_overflow(&err));
        assert_eq!(out.len(), 1000, "must not deliver a byte past the cap");
        assert!(br.overflowed);
    }

    /// A reader of stretches, `(is a hole, length)`, that counts the bytes of
    /// holes it gives as a filesystem file does, and its calls.
    struct Stretches<'a> {
        left: std::iter::Copied<std::slice::Iter<'a, (bool, usize)>>,
        cur: (bool, usize),
        holes: &'a std::cell::Cell<u64>,
        calls: usize,
    }

    impl Read for Stretches<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.cur.1 == 0 {
                self.cur = self.left.next().unwrap_or((false, 0));
            }
            let n = out.len().min(self.cur.1);
            out[..n].fill(if self.cur.0 { 0 } else { 1 });
            self.cur.1 -= n;
            if self.cur.0 {
                self.holes.set(self.holes.get() + n as u64);
            }
            Ok(n)
        }
    }

    /// What a `BudgetReader` of `cap` over `stretches` delivers, the number
    /// of reads its `inner` was asked for, and how it ended.
    fn through_holes(cap: u64, stretches: &[(bool, usize)]) -> (usize, usize, io::Result<()>) {
        let holes = std::cell::Cell::new(0);
        let mut inner = Stretches {
            left: stretches.iter().copied(),
            cur: (false, 0),
            holes: &holes,
            calls: 0,
        };
        let mut delivered = 0;
        let end = {
            let mut br = BudgetReader::new(&mut inner, cap);
            br.holes = Some(&holes);
            br.hole_cap = u64::MAX;
            let mut buf = vec![0u8; 8192];
            loop {
                match br.read(&mut buf) {
                    Ok(0) => break Ok(()),
                    Ok(n) => delivered += n,
                    Err(e) => break Err(e),
                }
            }
        };
        (delivered, inner.calls, end)
    }

    /// A hole after the cap is reached goes out in reads as long as the
    /// caller's, not a byte at a time: reads are bounded by the bytes of the
    /// hole over the size of the buffer, not by the bytes of the hole.
    #[test]
    fn holes_past_the_cap_are_not_read_a_byte_at_a_time() {
        let hole = 4 << 20;
        // The cap reached exactly, and with a few bytes of room left.
        for cap in [100, 105] {
            let (delivered, calls, end) = through_holes(cap, &[(false, 100), (true, hole)]);
            end.unwrap();
            assert_eq!(delivered, 100 + hole, "cap {cap}");
            assert!(calls < hole / 8192 + 10, "{calls} reads at cap {cap}");
        }
    }

    /// Bytes that are not a hole still stop at the cap, and not one is
    /// delivered past it.
    #[test]
    fn data_past_the_cap_after_a_hole_is_still_an_overflow() {
        let (delivered, _, end) = through_holes(100, &[(false, 100), (true, 50_000), (false, 7)]);
        assert!(is_budget_overflow(&end.unwrap_err()));
        assert_eq!(delivered, 100 + 50_000);
        // Read along with a hole's bytes or alone, the cap holds.
        let (delivered, _, end) = through_holes(100, &[(false, 300)]);
        assert!(is_budget_overflow(&end.unwrap_err()));
        assert_eq!(delivered, 100);
        let (delivered, _, end) = through_holes(100, &[(true, 20_000), (false, 100)]);
        end.unwrap();
        assert_eq!(delivered, 20_100);
    }
}

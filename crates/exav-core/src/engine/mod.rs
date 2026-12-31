//! `.ndb` / `.ldb` signature matching.
//!
//! `.ndb` bodies are hex with wildcards (`??`, nibble `a?`/`?a`, `*`,
//! `{n}`/`{n-m}`/`{-m}`/`{n-}` and the `[n-m]`/`[n]` byte-range form,
//! `(aa|bb)` alternates, `!(...)` negation).
//! Pure-literal matching can't express those, so this engine compiles each
//! body to a token program, pre-filters with an index of one literal *anchor*
//! per signature ([`crate::grams`]), and verifies the full program at each candidate
//! position. A body whose offset pins it near a known place is checked there
//! instead ([`pins`]).
//!
//! Verification does not backtrack. A token program is run as a Thompson-style
//! simulation over a set of reachable position *intervals*
//! (`gap_split_match` forward, `gap_split_match_backward` for the start of a
//! `Prefix::Internal` body), so an unbounded gap costs one interval expansion
//! instead of a per-length loop and hostile, highly repetitive input cannot make
//! verification blow up combinatorially. The old recursive walk
//! (`match_forward` / `match_backward`) is kept in the tests, as the reference
//! the simulator is checked against.
//!
//! `.ldb` logical signatures compose subsignatures (each an `.ndb` body) with
//! a boolean expression.
//!
//! The scan runs over any [`ByteSource`]: a buffer held in memory, or an object
//! read through a block cache, with the same results. A check that needs the
//! object whole (a backreferencing PCRE, an image hash) reads it into memory
//! when it is small enough and otherwise marks the scan incomplete.
//!
//! Supported subsignature features: `EP`-, section- and version-info-relative
//! offsets (`EP`, `Sn`, `SL`, `SEn`, `VI`), and PCRE (via `fancy-regex` for
//! lookaround/backreferences). Not supported (counted, never silently
//! dropped): bytecode subsignatures, and patterns whose only literal run is
//! shorter than `MIN_ANCHOR` or sits behind a non-leading variable gap.

use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::cell::RefCell;

use crate::byte_source::{self, ByteSource, Lower};
use crate::filetype::FileType;
use crate::grams::{sweep, sweep_fed, GramStats, Grams, IndexAnchor, FOLD, SWEEP_WINDOW};
use crate::pass::Fed;
use crate::pe::PeLayout;
use crate::stream_regex::StreamRegex;

/// The byte at `i`, which the caller has checked is inside `b`.
#[inline]
fn byte_at<B: ByteSource + ?Sized>(b: &B, i: usize) -> u8 {
    b.window(i, 1).first().copied().unwrap_or(0)
}

/// Whether the object starts like an image `Target:5` (graphics) signatures
/// run on. Those clamscan 1.5.4 treats as graphics are PNG, GIF, JPEG, TIFF
/// and BMP; with `all_formats`, every format exav-imagehash hashes (WebP,
/// ICO, PNM, ..., JPEG 2000 and JBIG2) is too.
pub(crate) fn looks_like_image<B: ByteSource + ?Sized>(b: &B, all_formats: bool) -> bool {
    let d = b.window(0, 16);
    if d.len() < 12 {
        return false;
    }
    #[cfg(feature = "image-hash")]
    if all_formats {
        use exav_imagehash::{Format, Formats};
        return Format::detect(&d).is_some_and(|f| Formats::ALL.contains(f));
    }
    #[cfg(not(feature = "image-hash"))]
    let _ = all_formats;
    d.starts_with(b"\x89PNG\r\n\x1a\n")
        || d.starts_with(b"GIF87a")
        || d.starts_with(b"GIF89a")
        || d.starts_with(&[0xFF, 0xD8, 0xFF])
        || d.starts_with(b"II*\x00")
        || d.starts_with(b"MM\x00*")
        || d.starts_with(b"BM")
}

/// Why an image's `fuzzy_img#` signatures are undecided.
#[cfg(feature = "image-hash")]
const IMAGE_HASH_REASON: &str = "the image hash needs the object within --max-object-bytes and its decoded pixels, with their grey copy and resize, within twice --max-object-bytes";

/// The object's `fuzzy_img` hash, as ClamAV computes it, when it is an image
/// of the formats `limits` allows. Decoding needs the whole object, up to
/// `limits.materialize`, and the hash holds beside it twice that at most, at
/// any one time: the decoded pixels with the grey copy made beside them where
/// the layout is not greyed in place, then the grey pixels with the resize.
/// Past either bound its `fuzzy_img#` signatures are undecided. An image of
/// more than 512 MiB of pixels has no hash, as in ClamAV.
#[cfg(feature = "image-hash")]
fn image_hash(buf: &dyn ByteSource, limits: WholeLimits) -> Option<[u8; 8]> {
    use exav_imagehash::{Format, Formats, Hasher, Params};
    let formats = if limits.all_image_formats {
        Formats::ALL
    } else {
        Formats::CLAMAV_GRAPHICS
    };
    // Recognised from the first bytes before the object is read whole.
    if !Format::detect(&buf.window(0, 16)).is_some_and(|f| formats.contains(f)) {
        return None;
    }
    let hasher = Hasher::with_params(Params {
        formats,
        max_decode_bytes: (limits.materialize as u64).saturating_mul(2),
        ..Params::CLAMAV
    })
    .ok()?;
    decided(buf.materialize(limits.materialize).map(|bytes| hasher.hash(&bytes)))
}

/// What the scan makes of `hashed`, `None` for an object not held to be
/// hashed: a hash, or none, saying so where the signatures are undecided.
#[cfg(feature = "image-hash")]
fn decided(
    hashed: Option<Result<exav_imagehash::ImageHash, exav_imagehash::Error>>,
) -> Option<[u8; 8]> {
    use exav_imagehash::Error;
    match hashed {
        Some(Ok(h)) => h.to_bytes().try_into().ok(),
        None | Some(Err(Error::TooLarge)) => {
            mark_search_cut(|| {
                IMAGE_HASH_REASON.into()
            });
            None
        }
        // A damaged picture has no hash, as in ClamAV. A decoder that failed
        // says nothing of the picture: its signatures are undecided.
        Some(Err(Error::Panicked)) => {
            mark_unreadable(|| {
                "the picture was not read, its decoder failed: fuzzy_img# signatures are undecided"
                    .into()
            });
            None
        }
        Some(Err(_)) => None,
    }
}

/// Built without `image-hash`, `fuzzy_img#` subsignatures do not load.
#[cfg(not(feature = "image-hash"))]
fn image_hash(_: &dyn ByteSource, _: WholeLimits) -> Option<[u8; 8]> {
    None
}

// Signature-text parsing and the `.ldb` logical-expression evaluator live in
// sibling submodules; their items are `pub(super)` (internal to `engine`).
mod logic;
mod parse;
mod pcre;
#[cfg(feature = "_unstable-internals")]
#[doc(hidden)]
pub use pcre::{compare_engines, Compared};
mod pins;
use pins::Pins;
use logic::*;
use parse::*;
// Re-exported so crate-root matchers (e.g. `.cdb`) can gate signatures on the
// same engine feature-level window the pattern engine uses.
pub(crate) use parse::flevel_fields_ok;

/// The container types referenced by `Container:` and `Intermediates:` TDB
/// constraints that exav can determine provenance for. A signature with a
/// `Container:` constraint fires only when its *immediate* container is of this
/// type. Named after the `CL_TYPE_*` tokens of the signature format.
///
/// A type exav cannot determine is NOT silently left unenforced: that drops the
/// constraint and lets the signature fire on content it was never scoped to, the
/// same false-positive shape the unimplemented TDB attributes had. Such a
/// signature is refused at load and counted instead.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Debug)]
pub enum ClType {
    Zip,
    OoxmlWord,
    OoxmlXl,
    OoxmlPpt,
    Msole2,
    Mail,
    Pdf,
    Mscab,
    Rar,
    SevenZip,
    Iso,
    Lha,
    Tar,
    Gzip,
    Bzip,
    Xz,
    Cpio,
    Ar,
    Zstd,
    /// `CL_TYPE_MSCHM`: a compiled HTML Help file.
    Mschm,
    /// `CL_TYPE_DMG`: an Apple disk image.
    Dmg,
    /// `CL_TYPE_NULSFT`: an NSIS (Nullsoft) installer.
    Nulsft,
    /// `CL_TYPE_AUTOIT`: a compiled AutoIt3 script.
    Autoit,
    /// `CL_TYPE_MSEXE`: a Windows executable acting as a container: an SFX
    /// stub, a runtime-packed image, or an installer with an appended archive.
    MsExe,
    /// `CL_TYPE_RTF`: an RTF document (its `\objdata` embedded objects).
    Rtf,
    /// `CL_TYPE_HTML`: an HTML page, for content carried inside it (a `data:`
    /// URI image, an embedded object).
    Html,
    /// `CL_TYPE_XML_WORD`: a Word 2003 flat-XML document (not the zipped
    /// `.docx`, which is `OoxmlWord`).
    XmlWord,
    /// `CL_TYPE_XML_XL`: an Excel 2003 flat-XML workbook.
    XmlXl,
    /// `CL_TYPE_MHTML`: a saved web page (`.mht`): MIME with no mail envelope.
    Mhtml,
}

/// What a `Container:`/`Intermediates:` `CL_TYPE_*` token resolved to.
enum ClTypeToken {
    /// A type exav tracks.
    Known(ClType),
    /// `CL_TYPE_ANY`: a wildcard, verified rather than assumed. Probed with a
    /// `Container:CL_TYPE_ANY` signature, clamscan fires it on a bare file, on a
    /// ZIP member, and on a member two archives deep alike. (Reading the layer
    /// logic suggests it should mean "top level only", since a missing parent
    /// reports the same value. It does not behave that way.)
    Any,
    /// A type the signature format defines but whose provenance exav cannot
    /// determine. The signature is refused rather than run unconstrained.
    Unmodelled,
}

impl ClType {
    /// Resolve a `CL_TYPE_*` token (the value after `Container:`, or one link of
    /// an `Intermediates:` chain).
    fn from_cl_token(t: &str) -> ClTypeToken {
        use ClTypeToken::{Any, Known, Unmodelled};
        match t {
            "CL_TYPE_ANY" => Any,
            "CL_TYPE_ZIP" => Known(ClType::Zip),
            "CL_TYPE_OOXML_WORD" => Known(ClType::OoxmlWord),
            "CL_TYPE_OOXML_XL" => Known(ClType::OoxmlXl),
            "CL_TYPE_OOXML_PPT" => Known(ClType::OoxmlPpt),
            "CL_TYPE_MSOLE2" => Known(ClType::Msole2),
            "CL_TYPE_MAIL" => Known(ClType::Mail),
            "CL_TYPE_PDF" => Known(ClType::Pdf),
            "CL_TYPE_MSCAB" => Known(ClType::Mscab),
            "CL_TYPE_RAR" => Known(ClType::Rar),
            "CL_TYPE_7Z" => Known(ClType::SevenZip),
            "CL_TYPE_ISO9660" => Known(ClType::Iso),
            "CL_TYPE_LHA_LZH" => Known(ClType::Lha),
            "CL_TYPE_POSIX_TAR" | "CL_TYPE_OLD_TAR" | "CL_TYPE_GNU_TAR" => Known(ClType::Tar),
            "CL_TYPE_GZ" => Known(ClType::Gzip),
            "CL_TYPE_BZ" => Known(ClType::Bzip),
            "CL_TYPE_XZ" => Known(ClType::Xz),
            "CL_TYPE_CPIO_NEWC" | "CL_TYPE_CPIO_CRC" | "CL_TYPE_CPIO_ODC" | "CL_TYPE_CPIO_OLD" => {
                Known(ClType::Cpio)
            }
            "CL_TYPE_AR" => Known(ClType::Ar),
            "CL_TYPE_ZSTD" => Known(ClType::Zstd),
            "CL_TYPE_MSCHM" => Known(ClType::Mschm),
            "CL_TYPE_DMG" => Known(ClType::Dmg),
            "CL_TYPE_NULSFT" => Known(ClType::Nulsft),
            "CL_TYPE_AUTOIT" => Known(ClType::Autoit),
            "CL_TYPE_MSEXE" => Known(ClType::MsExe),
            "CL_TYPE_RTF" => Known(ClType::Rtf),
            "CL_TYPE_HTML" => Known(ClType::Html),
            "CL_TYPE_XML_WORD" => Known(ClType::XmlWord),
            "CL_TYPE_XML_XL" => Known(ClType::XmlXl),
            "CL_TYPE_MHTML" => Known(ClType::Mhtml),
            _ => Unmodelled,
        }
    }
}

/// The `Container:` constraint a signature carries.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Debug, Default)]
pub enum ContainerReq {
    /// No `Container:` attribute, or `CL_TYPE_ANY`: fires anywhere.
    #[default]
    Unconstrained,
    /// Fires only directly inside a container of this type.
    Inside(ClType),
}

/// Parse a `Container:CL_TYPE_*` TDB attribute. `Err(())` means the type is one
/// ClamAV enforces but exav cannot determine, so the caller refuses the
/// signature rather than running it with the constraint dropped.
fn parse_tdb_container(tdb: &str) -> Result<ContainerReq, ()> {
    for field in tdb.split(',') {
        if let Some(v) = field.trim().strip_prefix("Container:") {
            return match ClType::from_cl_token(v.trim()) {
                ClTypeToken::Known(c) => Ok(ContainerReq::Inside(c)),
                ClTypeToken::Any => Ok(ContainerReq::Unconstrained),
                ClTypeToken::Unmodelled => Err(()),
            };
        }
    }
    Ok(ContainerReq::Unconstrained)
}

/// Parse a `HandlerType:CL_TYPE_*` TDB attribute into its raw `CL_TYPE_*` token.
fn parse_tdb_handler_type(tdb: &str) -> Option<&str> {
    tdb.split(',')
        .find_map(|f| f.trim().strip_prefix("HandlerType:"))
        .map(str::trim)
}

/// Parse an `Intermediates:CL_TYPE_A>CL_TYPE_B` TDB attribute into the ancestry
/// chain it requires, outermost first, in the written order.
///
/// The format caps a chain at 16 links; a link naming a type exav cannot
/// determine refuses the signature, for the same reason `Container:` does.
///
/// `CL_TYPE_ANY` inside a chain is not a single-layer wildcard. Probing clamscan
/// with chains that differ only in that link shows it consumes a chain slot and
/// matches nothing, rather than standing in for one layer. That is the behaviour
/// a signature would have been written against, so dropping the link reproduces
/// it exactly.
fn parse_tdb_intermediates(tdb: &str) -> Result<Option<Vec<ClType>>, ()> {
    const MAX_LINKS: usize = 16;
    for field in tdb.split(',') {
        let Some(v) = field.trim().strip_prefix("Intermediates:") else {
            continue;
        };
        let mut chain = Vec::new();
        for (i, link) in v.trim().split('>').enumerate() {
            if i >= MAX_LINKS {
                return Err(());
            }
            match ClType::from_cl_token(link.trim()) {
                ClTypeToken::Known(c) => chain.push(c),
                ClTypeToken::Any => {}
                ClTypeToken::Unmodelled => return Err(()),
            }
        }
        return if chain.is_empty() {
            Err(())
        } else {
            Ok(Some(chain))
        };
    }
    Ok(None)
}

/// Parse `IconGroup1:<name>` / `IconGroup2:<name>` TDB attributes. Each is
/// optional; returns `(group1, group2)`. Group names are byte-exact (no hex
/// decoding) and case-sensitive.
fn parse_tdb_icongroups(tdb: &str) -> (Option<String>, Option<String>) {
    let mut g1 = None;
    let mut g2 = None;
    for field in tdb.split(',') {
        let f = field.trim();
        if let Some(v) = f.strip_prefix("IconGroup1:") {
            g1 = Some(v.to_string());
        } else if let Some(v) = f.strip_prefix("IconGroup2:") {
            g2 = Some(v.to_string());
        }
    }
    (g1, g2)
}

/// Minimum literal length usable as an anchor.
const MIN_ANCHOR: usize = 2;

thread_local! {
    /// Per-thread reusable LDB-subsig scratch (`counts` + first-match `offs`),
    /// grown to the largest engine seen and always stored in a clean state
    /// (all `0` / `u64::MAX`). Reused across scans so a scan pays only for the
    /// bodies it actually touches, not a full re-zero of every body each call.
    static LDB_SCRATCH: RefCell<(Vec<u32>, Vec<u64>)> =
        const { RefCell::new((Vec::new(), Vec::new())) };
}

/// RAII handle over the thread-local LDB scratch. On drop it resets only the
/// touched entries and returns the buffers to the thread-local, preserving the
/// clean-when-stored invariant across the scan functions' early returns.
struct Scratch {
    counts: Vec<u32>,
    offs: Vec<u64>,
    /// Body ids whose `counts`/`offs` were modified this scan (the reset set).
    touched: Vec<usize>,
}

impl Scratch {
    /// Acquire a clean scratch with at least `n` entries. `n == 0` (engine has
    /// no logical signatures) yields empty buffers without disturbing the
    /// cached ones. Grow-only, so two engines of different sizes sharing a
    /// thread don't thrash the allocation.
    fn acquire(n: usize) -> Self {
        if n == 0 {
            return Scratch {
                counts: Vec::new(),
                offs: Vec::new(),
                touched: Vec::new(),
            };
        }
        let (mut counts, mut offs) = LDB_SCRATCH.with(|s| s.replace((Vec::new(), Vec::new())));
        if counts.len() < n {
            counts.resize(n, 0);
            offs.resize(n, u64::MAX);
        }
        Scratch {
            counts,
            offs,
            touched: Vec::new(),
        }
    }

    /// Count `n` matches of body `bid`, the first starting at `start`, keeping
    /// its first offset.
    fn record(&mut self, bid: usize, start: u64, n: u64) {
        if self.counts[bid] == 0 {
            self.touched.push(bid);
        }
        self.counts[bid] = self.counts[bid].saturating_add(n.min(u32::MAX as u64) as u32);
        // Below the sentinel, so a real offset never reads as "no match".
        let s = start.min(u64::MAX - 1);
        if s < self.offs[bid] {
            self.offs[bid] = s;
        }
    }

    /// Where body `bid` first matched this scan.
    fn first_offset(&self, bid: usize) -> Option<u64> {
        (self.offs[bid] != u64::MAX).then_some(self.offs[bid])
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if self.counts.is_empty() {
            return; // the `n == 0` case never borrowed the thread-local
        }
        for &b in &self.touched {
            self.counts[b] = 0;
            self.offs[b] = u64::MAX;
        }
        let counts = std::mem::take(&mut self.counts);
        let offs = std::mem::take(&mut self.offs);
        LDB_SCRATCH.with(|s| *s.borrow_mut() = (counts, offs));
    }
}

thread_local! {
    /// Set true when a wildcard `verify` is skipped because the per-buffer
    /// step pool ([`matcher_bounds`]) was exhausted, or when another check marks
    /// itself short through [`mark_scan_truncated`]: the search did NOT fully
    /// complete. Per exav's cardinal rule (never a silent `Clean` on an
    /// incomplete scan), the top-level scan converts a would-be `Clean` into
    /// `LimitsExceeded` when this is set. Reset at the start of each top-level
    /// scan via [`reset_scan_truncated`].
    static SCAN_TRUNCATED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };

    /// Why a check did not run on an object too large to hold in memory, the
    /// first such reason this scan. Setting it also sets [`SCAN_TRUNCATED`].
    static SCAN_OVER_SIZE: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };

    /// Why carving left an embedded image or archive unscanned, the first such
    /// reason this scan. Setting it also sets [`SCAN_TRUNCATED`].
    static SCAN_CAPPED: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };

    /// Why a check could not read part of an object that is malformed, the
    /// first such reason this scan. Setting it also sets [`SCAN_TRUNCATED`].
    static SCAN_UNREADABLE: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };

    /// Why a signature search kept only part of its matches, the first such
    /// reason this scan. Setting it also sets [`SCAN_TRUNCATED`].
    static SCAN_SEARCH_CUT: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };

    /// Set by [`mark_search_cut`] and [`mark_scan_truncated`] alone: a search
    /// stopped short, whatever else set [`SCAN_TRUNCATED`].
    static SCAN_SHORT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Clear the per-scan verify-truncation flag. Call at the start of a top-level scan.
pub fn reset_scan_truncated() {
    SCAN_TRUNCATED.with(|c| c.set(false));
    SCAN_OVER_SIZE.with(|r| r.borrow_mut().take());
    SCAN_CAPPED.with(|r| r.borrow_mut().take());
    SCAN_UNREADABLE.with(|r| r.borrow_mut().take());
    SCAN_SEARCH_CUT.with(|r| r.borrow_mut().take());
    SCAN_SHORT.with(|c| c.set(false));
    CLEAN_SEEN.with(|m| m.borrow_mut().clear());
}

/// Most objects remembered as scanned clean in one scan.
const CLEAN_SEEN_MAX: usize = 4096;

thread_local! {
    /// Objects this scan has scanned to the end and found clean, by a digest of
    /// their bytes and of everything about where they sit that a scan reads,
    /// with the shallowest depth one was scanned at. Cleared with the
    /// truncation flags, at the start of each top-level scan.
    static CLEAN_SEEN: RefCell<std::collections::HashMap<[u8; 32], u32>> =
        RefCell::new(std::collections::HashMap::new());
}

/// Whether an object with this digest was already scanned clean at `depth` or
/// shallower. Deeper copies are not covered: the walk has fewer levels left
/// there, so the same bytes could be reported over the limit.
pub(crate) fn clean_seen(key: &[u8; 32], depth: u32) -> bool {
    let seen = CLEAN_SEEN.with(|m| m.borrow().get(key).is_some_and(|&d| d <= depth));
    #[cfg(test)]
    if seen {
        CLEAN_SKIPS.with(|c| c.set(c.get() + 1));
    }
    seen
}

#[cfg(test)]
thread_local! {
    /// How many objects [`clean_seen`] let a scan skip on this thread.
    pub(crate) static CLEAN_SKIPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Remember an object scanned clean at `depth`.
pub(crate) fn clean_seen_insert(key: [u8; 32], depth: u32) {
    CLEAN_SEEN.with(|m| {
        let mut m = m.borrow_mut();
        if m.len() < CLEAN_SEEN_MAX || m.contains_key(&key) {
            m.entry(key).and_modify(|d| *d = (*d).min(depth)).or_insert(depth);
        }
    });
}

/// Record that carving reached its cap with more to carve, and why. Unlike a
/// `Limits` outcome it does not stop the walk: the container's other members
/// are still scanned, and a detection in any of them wins.
pub(crate) fn mark_capped(reason: impl FnOnce() -> String) {
    SCAN_TRUNCATED.with(|c| c.set(true));
    SCAN_CAPPED.with(|r| {
        let mut r = r.borrow_mut();
        if r.is_none() {
            *r = Some(reason());
        }
    });
}

/// The reason recorded by [`mark_capped`] this scan, if any.
pub(crate) fn scan_capped() -> Option<String> {
    SCAN_CAPPED.with(|r| r.borrow().clone())
}

/// Record that a check did not run because the object is too large to hold
/// in memory, and why.
pub(crate) fn mark_over_size(reason: impl FnOnce() -> String) {
    SCAN_TRUNCATED.with(|c| c.set(true));
    SCAN_OVER_SIZE.with(|r| {
        let mut r = r.borrow_mut();
        if r.is_none() {
            *r = Some(reason());
        }
    });
}

/// The reason recorded by [`mark_over_size`] this scan, if any.
pub(crate) fn scan_over_size() -> Option<String> {
    SCAN_OVER_SIZE.with(|r| r.borrow().clone())
}

/// Record that a check could not run because part of the object it reads is
/// malformed (not a limit: no setting makes it readable), and why.
pub(crate) fn mark_unreadable(reason: impl FnOnce() -> String) {
    SCAN_TRUNCATED.with(|c| c.set(true));
    SCAN_UNREADABLE.with(|r| {
        let mut r = r.borrow_mut();
        if r.is_none() {
            *r = Some(reason());
        }
    });
}

/// The reason recorded by [`mark_unreadable`] this scan, if any.
pub(crate) fn scan_unreadable() -> Option<String> {
    SCAN_UNREADABLE.with(|r| r.borrow().clone())
}

/// Record that a signature search kept only part of its matches, and why.
pub(crate) fn mark_search_cut(reason: impl FnOnce() -> String) {
    mark_scan_truncated();
    SCAN_SEARCH_CUT.with(|r| {
        let mut r = r.borrow_mut();
        if r.is_none() {
            *r = Some(reason());
        }
    });
}

/// `n` in decimal with a comma between groups of three digits, for the reason
/// of a fixed bound: one reading for exav-unpack and the scan.
pub(crate) use crate::unpack::grouped;

/// The reason recorded by [`mark_search_cut`] this scan, if any.
pub(crate) fn scan_search_cut() -> Option<String> {
    SCAN_SEARCH_CUT.with(|r| r.borrow().clone())
}

/// Record that a check outside this module (YARA's condition step budget, the
/// JavaScript view's output cap, the phishing allow-list budget) stopped short,
/// so the scan is reported as incomplete.
pub(crate) fn mark_scan_truncated() {
    SCAN_TRUNCATED.with(|c| c.set(true));
    SCAN_SHORT.with(|c| c.set(true));
}

/// Did a search itself stop short this scan? Unlike [`scan_was_truncated`],
/// not set by a check that could not run.
pub(crate) fn search_stopped_short() -> bool {
    SCAN_SHORT.with(|c| c.get())
}

/// Did any check stop short this scan (see [`SCAN_TRUNCATED`])? If so the scan
/// was INCOMPLETE and must not be reported `Clean`.
pub fn scan_was_truncated() -> bool {
    SCAN_TRUNCATED.with(|c| c.get())
}

/// The default of `--max-matcher-steps`: simulator steps per MiB of an object.
pub(crate) const DEFAULT_MATCHER_STEPS: u64 = 2_000_000;

/// An object counts as at least this many bytes (the default
/// `--max-object-bytes`) when its step bounds are worked out.
const MATCHER_FLOOR_BYTES: u128 = 256 << 20;

/// One anchor group may draw this fraction of the pool.
const GROUP_SHARE: u64 = 32;

/// The simulator's bounds for an object of `len` bytes at `per_mib` steps per
/// MiB (`None` = no bound): the pool for the whole object and the cap for one
/// anchor group (see [`GroupCost`]). Both grow with the object, so a large one
/// gets the same room per byte as a small one, and objects under 256 MiB get
/// the room of one of 256 MiB. Computed wide and clamped, so no length or rate
/// overflows.
///
/// The pool is drawn by the gap-split simulator, which is polynomial and
/// FP-safe (a positive answer is always a real match). It is reached by
/// ordinary input too: an executable whose function prologues all hit one
/// anchor, or a spreadsheet whose unpacked XML repeats one shape, hits a short
/// anchor at a rate that grows with the object. A scan that spends the pool or
/// a group's cap reports `LimitsExceeded`, never `Clean`, as the search did not
/// finish. Raising the rate raises both bounds, and a rate of `None` lifts them.
fn matcher_bounds(len: u64, per_mib: Option<u64>) -> (u64, u64) {
    let Some(rate) = per_mib else {
        return (u64::MAX, u64::MAX);
    };
    let size = u128::from(len).max(MATCHER_FLOOR_BYTES);
    let pool = u64::try_from((size * u128::from(rate)) >> 20).unwrap_or(u64::MAX);
    (pool, pool / GROUP_SHARE)
}

/// Record that the verifier spent the pool of steps of the object.
fn mark_pool_spent() {
    mark_search_cut(|| "the body-signature verifier ran out of --max-matcher-steps".into());
}

/// Per-scan account of simulator steps drawn per anchor group: the bound on
/// concentrated repeated-boilerplate work. The cap is a 32nd of the object's
/// pool ([`matcher_bounds`]).
///
/// One anchor shared by many bodies (a mailing-list footer, an XML boilerplate
/// tag) can hit thousands of times per buffer, and every hit re-verifies every
/// body in the group over overlapping suffixes. The group whose cumulative
/// simulator draw passes the cap is skipped from then on, and the scan is
/// flagged truncated through the same [`SCAN_TRUNCATED`] channel as pool
/// exhaustion. A would-be `Clean` is then downgraded to `LimitsExceeded`, so
/// the cap is never a silent clean. Note the limit of that: only the `Clean`
/// arms consult [`scan_was_truncated`], so in `--all-matches` mode a capped
/// group leaves no trace once some other signature has matched.
///
/// Keyed on cost, not hit count, deliberately: a hit count cannot tell a benign
/// repetition from a pathological one, because the same shape produces both.
/// Measured against a live ClamAV set, one 12 MB spreadsheet relationships part
/// (112,084 hyperlinks) hits a single group 112,084 times, and the dearest
/// single verify behind those anchors ran 25-35 ms: it is this cap, not the
/// step pool, that ends that scan. The neighbouring 31 MB sheet part, with
/// comparable hit counts but cheap bodies, finishes clean and untouched. So the
/// discriminator has to be accumulated cost: hit counts alone rank these two
/// the same way round.
struct GroupCost {
    steps: rustc_hash::FxHashMap<u64, u64>,
    cap: u64,
    /// How many groups have passed the cap. While none has, every group is
    /// admitted without a lookup, which is nearly every scan: `admit` runs for
    /// every anchor hit.
    over: usize,
}

impl GroupCost {
    fn new(cap: u64) -> Self {
        Self {
            steps: rustc_hash::FxHashMap::default(),
            cap,
            over: 0,
        }
    }

    /// Whether partition `pidx`'s group `value` may still verify: false once
    /// its cumulative simulator draw passed the cap (the scan is then flagged
    /// truncated: the search did not complete).
    fn admit(&mut self, pidx: usize, value: u32) -> bool {
        if self.over == 0 {
            return true;
        }
        let key = ((pidx as u64) << 32) | value as u64;
        if self.steps.get(&key).is_some_and(|&s| s > self.cap) {
            mark_search_cut(|| {
                "a group of body signatures sharing an anchor passed its share of --max-matcher-steps".into()
            });
            return false;
        }
        true
    }

    /// Charge simulator steps drawn to partition `pidx`'s group `value`.
    fn charge(&mut self, pidx: usize, value: u32, drawn: u64) {
        if drawn == 0 {
            return;
        }
        let key = ((pidx as u64) << 32) | value as u64;
        let steps = self.steps.entry(key).or_insert(0);
        let was_over = *steps > self.cap;
        *steps = steps.saturating_add(drawn);
        if !was_over && *steps > self.cap {
            self.over += 1;
        }
    }
}

/// `count` hits of one anchor, at `start`, `start + 1`, and so on: one hit, or
/// part of a run of one repeated byte (see [`sweep`]).
#[derive(Clone, Copy)]
struct SweepHit {
    pidx: u32,
    value: u32,
    /// `start << 16 | (count - 1)`, keeping the entry at 16 bytes.
    packed: u64,
}

impl SweepHit {
    /// Most hits one entry stands for; a longer run takes several.
    const MAX_COUNT: usize = 1 << 16;

    fn new(pidx: u32, value: u32, start: usize, count: usize) -> Self {
        debug_assert!((1..=Self::MAX_COUNT).contains(&count));
        SweepHit {
            pidx,
            value,
            packed: (start as u64) << 16 | (count - 1) as u64,
        }
    }

    /// Push `count` hits at `start`, split into as many entries as that
    /// takes; consecutive ones are joined again when they are verified.
    fn push(hits: &mut Vec<SweepHit>, pidx: usize, value: u32, start: usize, count: usize) {
        let (mut at, mut left) = (start, count);
        while left > 0 {
            let n = left.min(Self::MAX_COUNT);
            hits.push(SweepHit::new(pidx as u32, value, at, n));
            at += n;
            left -= n;
        }
    }

    fn start(&self) -> usize {
        (self.packed >> 16) as usize
    }

    fn count(&self) -> usize {
        (self.packed & 0xffff) as usize + 1
    }
}

/// The largest object a case-insensitive verification copies lowercased; a
/// larger one is lowercased as it is read. In tests, small enough that the
/// suites cover both.
pub(crate) const LOWER_COPY_MAX: usize = if cfg!(test) { 64 } else { 16 << 20 };

/// An object held in memory, lowercased the first time it is read.
struct LazyLower<'a> {
    src: &'a [u8],
    low: std::cell::OnceCell<Vec<u8>>,
}

impl<'a> LazyLower<'a> {
    fn new(src: &'a [u8]) -> Self {
        LazyLower {
            src,
            low: std::cell::OnceCell::new(),
        }
    }

    fn get(&self) -> &[u8] {
        self.low.get_or_init(|| self.src.to_ascii_lowercase())
    }
}

impl ByteSource for LazyLower<'_> {
    fn len(&self) -> usize {
        self.src.len()
    }

    fn window(&self, off: usize, len: usize) -> std::borrow::Cow<'_, [u8]> {
        ByteSource::window(self.get(), off, len)
    }

    fn as_slice(&self) -> Option<&[u8]> {
        Some(self.get())
    }

    fn identity(&self) -> (usize, usize) {
        ByteSource::identity(self.src)
    }
}

/// Cap on buffered sweep entries (16 bytes each, so ~64 MiB). Past it the scan
/// drops the buffer and runs the direct inline path instead: no gate, no
/// speedup, no growing memory. A hostile hit-dense file costs what it costs
/// without any of this, plus the abandoned partial sweep.
const MAX_BUFFERED_HITS: usize = 4_000_000;

/// Hit count from which the gate is worth its own setup (a bitmap over every
/// body). Below it the sweep is replayed ungated: what gating would save could
/// not pay for zeroing the bitmap.
const GATE_MIN_HITS: usize = 50_000;

#[cfg(test)]
thread_local! {
    /// [`MAX_BUFFERED_HITS`] for the tests on this thread, so they can reach
    /// the path past it.
    static BUFFERED_HITS_CAP: std::cell::Cell<usize> = const { std::cell::Cell::new(MAX_BUFFERED_HITS) };
    /// [`GATE_MIN_HITS`] for the tests on this thread, so a small object can
    /// reach the gate.
    static GATE_HITS_MIN: std::cell::Cell<usize> = const { std::cell::Cell::new(GATE_MIN_HITS) };
}

fn max_buffered_hits() -> usize {
    #[cfg(test)]
    return BUFFERED_HITS_CAP.get();
    #[cfg(not(test))]
    MAX_BUFFERED_HITS
}

fn gate_min_hits() -> usize {
    #[cfg(test)]
    return GATE_HITS_MIN.get();
    #[cfg(not(test))]
    GATE_MIN_HITS
}

/// The container types above an object, outermost first: what `Intermediates:`
/// is evaluated against. A type of `None` marks an ancestor whose type exav
/// cannot name, which no chain can match through.
///
/// The scan links one [`Link`] on its stack for each level that extracts
/// objects (a container's members, the payloads decoded out of a text), and
/// every object below carries the chain.
#[derive(Clone, Copy)]
pub struct Ancestors<'a>(Option<&'a Link<'a>>);

/// One level of [`Ancestors`].
pub struct Link<'a> {
    above: Ancestors<'a>,
    parent: Option<ClType>,
}

impl<'a> Link<'a> {
    /// The level of a container of type `parent`, below `above`.
    pub fn new(above: Ancestors<'a>, parent: Option<ClType>) -> Self {
        Link { above, parent }
    }
}

impl<'a> Ancestors<'a> {
    /// The top level: nothing above.
    pub const NONE: Ancestors<'static> = Ancestors(None);

    /// The chain that ends at `link`.
    pub fn of(link: &'a Link<'a>) -> Self {
        Ancestors(Some(link))
    }

    /// The types, outermost first.
    pub(crate) fn snapshot(&self) -> Vec<Option<ClType>> {
        let mut out = Vec::new();
        let mut at = self.0;
        while let Some(link) = at {
            out.push(link.parent);
            at = link.above.0;
        }
        out.reverse();
        out
    }

    /// Whether `want` (outermost first) is the innermost run of the chain,
    /// that is, it ends at the immediate parent.
    fn ends_with(&self, want: &[ClType]) -> bool {
        let mut at = self.0;
        for w in want.iter().rev() {
            match at {
                Some(link) if link.parent == Some(*w) => at = link.above.0,
                _ => return false,
            }
        }
        true
    }
}

thread_local! {
    /// A pending re-type from a matched `HandlerType:` signature, tagged with
    /// the address AND length of the buffer it was decided for so it can never
    /// be applied to a different one. Address alone would be reusable: a freed
    /// buffer's allocation can come back at the same pointer, and a re-type
    /// applied to the wrong file is a wrong file type, not a missed one.
    static RETYPE: std::cell::Cell<Option<(usize, usize, FileType)>> =
        const { std::cell::Cell::new(None) };
}

/// Take the pending re-type for `buf`, if a `HandlerType:` signature decided one
/// for exactly this buffer. Clears it either way, so a decision is used once.
pub fn take_retype(buf: &[u8]) -> Option<FileType> {
    take_retype_of(ByteSource::identity(buf))
}

/// [`take_retype`] for any object.
pub(crate) fn take_retype_source(src: &dyn ByteSource) -> Option<FileType> {
    take_retype_of(src.identity())
}

fn take_retype_of((addr, len): (usize, usize)) -> Option<FileType> {
    RETYPE.with(|c| match c.take() {
        Some((a, l, ft)) if a == addr && l == len => Some(ft),
        _ => None,
    })
}

/// Record a re-type decided for `src`.
pub(crate) fn set_retype(src: &dyn ByteSource, ft: FileType) {
    let (addr, len) = src.identity();
    RETYPE.with(|c| c.set(Some((addr, len, ft))));
}

/// Whether a scan can tell file type `a` from `b`: only through the targets
/// signatures name.
pub(crate) fn same_view(a: FileType, b: FileType) -> bool {
    (0..=u8::MAX).all(|t| target_ok(t, a) == target_ok(t, b))
}

/// What a scan run before it is known to be needed marked, kept until it is:
/// [`deferred_flags`].
pub(crate) struct DeferredMarks {
    truncated: bool,
    short: bool,
    search_cut: Option<String>,
}

impl DeferredMarks {
    /// Mark the scan as the run did.
    pub(crate) fn apply(&self) {
        match &self.search_cut {
            Some(reason) => mark_search_cut(|| reason.clone()),
            None if self.short => mark_scan_truncated(),
            None if self.truncated => SCAN_TRUNCATED.with(|c| c.set(true)),
            None => {}
        }
    }
}

/// Run `f`, which sets the flag a scan reads at its end as it goes, with the
/// reason a search gave for it, and return what it set, leaving the flag and
/// the reason as they were. A scan that is run before it is known to be needed
/// reports it if it is.
pub(crate) fn deferred_flags<R>(f: impl FnOnce() -> R) -> (R, DeferredMarks) {
    let before = SCAN_TRUNCATED.with(|c| c.replace(false));
    let before_cut = SCAN_SEARCH_CUT.with(|r| r.borrow_mut().take());
    let before_short = SCAN_SHORT.with(|c| c.replace(false));
    let r = f();
    let truncated = SCAN_TRUNCATED.with(|c| c.replace(before));
    let short = SCAN_SHORT.with(|c| c.replace(before_short));
    let search_cut = SCAN_SEARCH_CUT.with(|r| r.replace(before_cut));
    (r, DeferredMarks { truncated, short, search_cut })
}

/// Run `f`, leaving every flag and reason a scan reads at its end as they
/// were: for a check that is made again, and marks the scan, where it is
/// needed.
pub(crate) fn unmarked<R>(f: impl FnOnce() -> R) -> R {
    let truncated = SCAN_TRUNCATED.with(|c| c.get());
    let over_size = SCAN_OVER_SIZE.with(|r| r.borrow().clone());
    let capped = SCAN_CAPPED.with(|r| r.borrow().clone());
    let unreadable = SCAN_UNREADABLE.with(|r| r.borrow().clone());
    let search_cut = SCAN_SEARCH_CUT.with(|r| r.borrow().clone());
    let short = SCAN_SHORT.with(|c| c.get());
    let r = f();
    SCAN_SHORT.with(|c| c.set(short));
    SCAN_TRUNCATED.with(|c| c.set(truncated));
    SCAN_OVER_SIZE.with(|r| *r.borrow_mut() = over_size);
    SCAN_CAPPED.with(|r| *r.borrow_mut() = capped);
    SCAN_UNREADABLE.with(|r| *r.borrow_mut() = unreadable);
    SCAN_SEARCH_CUT.with(|r| *r.borrow_mut() = search_cut);
    r
}

thread_local! {
    /// Diagnostic: (slowest token-verify microseconds, its body id).
    static DIAG_SLOW: std::cell::Cell<(u64, usize)> = const { std::cell::Cell::new((0, 0)) };
}

/// One element of a compiled body pattern.
#[derive(Debug, Clone, Serialize, Deserialize)]
enum Elem {
    Bytes(Vec<u8>),
    AnyByte,
    HiNibble(u8),
    LoNibble(u8),
    Gap { min: usize, max: Option<usize> },
    Alt { opts: Vec<Vec<u8>>, neg: bool },
    /// `(5?|b?)`, `(?4|?c)`, `(130?|0?)`: an alternation whose branches carry
    /// nibble wildcards, so a branch is a `(value, mask)` per byte rather than a
    /// literal. Kept separate from [`Elem::Alt`] so the all-literal case keeps
    /// its substring-search fast path, which a masked branch cannot use.
    /// Never negated: a negated masked alternation does not occur in any
    /// database tracked here, and refusing it stays counted rather than guessed.
    AltMasked { opts: Vec<Vec<(u8, u8)>> },
    /// `(B)`, `(L)`, `(W)` or their negation, as a condition on one byte: the
    /// one before the position for [`Side::Before`], the one at it otherwise.
    /// It consumes nothing. An end of the object is every kind of boundary.
    Edge { mark: Mark, side: Side, neg: bool },
}

/// The kind of boundary of a marker.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
enum Mark {
    /// `(B)`
    Word,
    /// `(L)`
    Line,
    /// `(W)`
    NonAlnum,
}

/// Where in its body a marker stands.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
enum Side {
    /// First: not part of the match.
    Before,
    /// Last: not part of the match.
    After,
    /// Between two elements: the byte is consumed by the element that follows.
    Mid,
}

impl Mark {
    /// Whether the byte `b` satisfies the marker, negation applied.
    fn holds(self, b: u8, side: Side, neg: bool) -> bool {
        let is = match self {
            // The word delimiters clamscan takes, which depend on the side.
            Mark::Word => match b {
                b'\t'..=b'\r' | b' ' | b'-' | b'/' | b'_' => true,
                b'.' | b'<' | b'@' => side != Side::After,
                b'"' | b'\'' | b'=' | b'>' => side != Side::Before || neg,
                _ => false,
            },
            // clamscan takes LF alone. A CR is a line's end too, but does not
            // fail a negated marker, which would lose what clamscan finds.
            Mark::Line => b == b'\n' || (b == b'\r' && !neg),
            Mark::NonAlnum => !b.is_ascii_alphanumeric(),
        };
        is != neg
    }
}

/// Whether a marker holds at `pos`.
fn edge_holds<B: ByteSource + ?Sized>(buf: &B, pos: usize, mark: Mark, side: Side, neg: bool) -> bool {
    let at = match side {
        Side::Before => pos.checked_sub(1),
        Side::After | Side::Mid => (pos < buf.len()).then_some(pos),
    };
    match at {
        Some(i) => mark.holds(byte_at(buf, i), side, neg),
        None => !neg,
    }
}

/// Whether a masked branch matches the window at `hay`, which must be the
/// branch's own length.
fn masked_eq(branch: &[(u8, u8)], hay: &[u8], nocase: bool) -> bool {
    branch.len() == hay.len()
        && branch.iter().zip(hay).all(|(&(v, m), &b)| {
            // Only a whole byte has a case: a nibble is compared with the raw
            // byte, as [`Elem::HiNibble`] is.
            if nocase && m == 0xff {
                b.eq_ignore_ascii_case(&v)
            } else {
                b & m == v & m
            }
        })
}

impl Elem {
    /// Fixed byte width, or `None` if variable.
    fn width(&self) -> Option<usize> {
        match self {
            Elem::Bytes(b) => Some(b.len()),
            Elem::AnyByte | Elem::HiNibble(_) | Elem::LoNibble(_) => Some(1),
            Elem::Edge { .. } => Some(0),
            Elem::Gap { min, max } => match max {
                Some(m) if m == min => Some(*min),
                _ => None,
            },
            Elem::Alt { opts, .. } => {
                let l = opts.first().map(|o| o.len()).unwrap_or(0);
                if opts.iter().all(|o| o.len() == l) {
                    Some(l)
                } else {
                    None
                }
            }
            Elem::AltMasked { opts } => {
                let l = opts.first().map(|o| o.len()).unwrap_or(0);
                if opts.iter().all(|o| o.len() == l) {
                    Some(l)
                } else {
                    None
                }
            }
        }
    }
}

/// Where a body's literal anchor sits relative to the pattern start.
#[derive(Debug, Clone, Serialize, Deserialize)]
enum Prefix {
    /// All elements before the anchor are fixed-width (sum = n).
    Fixed { anchor_idx: u32, len: u32 },
    /// A single leading variable gap precedes the anchor (start floats).
    Floating { anchor_idx: u32 },
    /// The anchor sits past one or more *variable* gaps from the pattern start
    /// (`elems[..anchor_idx]` contains a `Gap`/`Alt`). Verification matches both
    /// forward from the anchor and *backward* across the preceding gaps. Chosen
    /// only when a literal after a gap is markedly more selective than anything
    /// in the fixed prefix (e.g. a constant zero-run is the only pre-gap literal),
    /// and only for `Offset::Any` patterns, so the floating pattern start never
    /// needs to satisfy a fixed offset.
    Internal { anchor_idx: u32 },
}

impl Prefix {
    /// Index into `elems` of the literal serving as the anchor. The three
    /// variants differ in what precedes it, not in having one.
    fn anchor_idx(&self) -> u32 {
        match *self {
            Prefix::Fixed { anchor_idx, .. }
            | Prefix::Floating { anchor_idx }
            | Prefix::Internal { anchor_idx } => anchor_idx,
        }
    }
}

/// Offset constraint on where the pattern start may sit. The overwhelmingly
/// common case is [`Offset::Any`] (no constraint); the rare constrained kinds
/// are boxed so this enum stays one word, keeping `Body` small across the
/// millions of loaded signatures.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum Offset {
    Any,
    Constrained(Box<OffsetKind>),
}

/// A concrete offset constraint (boxed inside [`Offset::Constrained`]). `shift`
/// is the optional `,maxshift` window width.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum OffsetKind {
    /// start in [n, n+shift]
    Abs {
        n: u64,
        shift: u64,
    },
    /// start in [filelen-n, filelen-n+shift]
    Eof {
        n: u64,
        shift: u64,
    },
    /// relative to the entry point file offset: start ≈ EP + delta
    Ep {
        delta: i64,
        shift: u64,
    },
    /// relative to section `idx`'s file offset: start ≈ Sidx + delta
    Sec {
        idx: usize,
        delta: i64,
        shift: u64,
    },
    /// relative to the last section's file offset: start ≈ SL + delta
    SecLast {
        delta: i64,
        shift: u64,
    },
    /// `SEn`: the match must START inside section `idx`.
    SecIn {
        idx: usize,
    },
    /// `VI`: the match must START at a `VS_VERSION_INFO` string key.
    VersionInfo,
}

/// A compiled body plus where it came from. The literal anchor used to build
/// the index is kept separately (in `EngineBuilder`'s concatenated
/// `anchor_buf`) and dropped after the build: it is never needed during
/// scanning.
#[derive(Serialize, Deserialize)]
struct Body {
    /// The token program to verify at each anchor hit. `None` for a pure
    /// literal whose anchor IS the whole pattern: then an anchor hit is
    /// already a full match (subject only to the offset), so no per-body token
    /// allocation is kept. This is the common case and the main memory saver.
    elems: Option<Vec<Elem>>,
    prefix: Prefix,
    offset: Offset,
    target: u8,
    /// ASCII-case-insensitive match (the `i` subsig modifier).
    nocase: bool,
    /// `Some(len)` for the `f` (fullword) subsig modifier: the match must be
    /// bounded by non-alphanumeric characters, and `len` is how far the pattern
    /// reaches from its start so the trailing boundary can be found: the
    /// verifier reports where a match began, never where it ended. The wide form
    /// of a pattern has [`WIDE_WORD`] set. Read through [`Body::word`].
    fullword_len: Option<usize>,
    owner: Owner,
}

/// Set in [`Body::fullword_len`] when the pattern is of two-byte characters.
/// Beside the length and not in a field of its own, which would change the
/// format of the prebuilt database.
const WIDE_WORD: usize = 1 << 31;

impl Body {
    /// The length of a fullword pattern, and whether its characters are wide.
    fn word(&self) -> Option<(usize, bool)> {
        self.fullword_len.map(|n| (n & !WIDE_WORD, n & WIDE_WORD != 0))
    }
}

/// The `f` modifier of a compiled variant.
#[derive(Clone, Copy, PartialEq)]
enum Fullword {
    No,
    Ascii,
    Wide,
}

/// The exact byte width of a pattern, or `None` when it varies or is too large
/// for [`Body::fullword_len`].
fn fixed_width(elems: &[Elem]) -> Option<usize> {
    let mut total = 0usize;
    for e in elems {
        total = total.checked_add(e.width()?)?;
    }
    (total < WIDE_WORD).then_some(total)
}

/// Widths a fullword pattern is compiled at, one body each.
const MAX_FULLWORD_WIDTHS: usize = 16;

/// The fixed-width patterns that together match what `elems` does, one for each
/// length its bounded gaps can take. `None` when there are more than
/// [`MAX_FULLWORD_WIDTHS`], or a part other than a gap varies in width.
fn fixed_forms(elems: &[Elem]) -> Option<Vec<Vec<Elem>>> {
    let mut forms: Vec<Vec<Elem>> = vec![Vec::new()];
    for e in elems {
        let sizes = match e {
            Elem::Gap { min, max } => *min..=max.filter(|m| m >= min)?,
            _ => {
                e.width()?;
                forms.iter_mut().for_each(|f| f.push(e.clone()));
                continue;
            }
        };
        if sizes.end() - sizes.start() >= MAX_FULLWORD_WIDTHS / forms.len() {
            return None;
        }
        let gap = |n| Elem::Gap { min: n, max: Some(n) };
        forms = sizes
            .flat_map(|n| {
                forms.iter().map(move |f| {
                    let mut f = f.clone();
                    f.push(gap(n));
                    f
                })
            })
            .collect();
    }
    forms.iter().all(|f| fixed_width(f).is_some()).then_some(forms)
}

/// True if a pure literal whose anchor equals the whole pattern (an anchor hit
/// is already a full match, so no stored token program is needed).
fn is_literal_only(elems: &[Elem], prefix: &Prefix) -> bool {
    matches!(
        prefix,
        Prefix::Fixed {
            anchor_idx: 0,
            len: 0
        }
    ) && matches!(elems, [Elem::Bytes(_)])
}

#[derive(Serialize, Deserialize)]
enum Owner {
    /// A direct `.ndb` (or built-in literal) signature: its clean detection name
    /// plus whether it came from an unofficial (non-`.cvd`) database. The
    /// `.UNOFFICIAL` suffix is NEVER baked into `name`; the report layer appends
    /// it (gated on compat mode) using this `unofficial` bit. One database thus
    /// serves both compat and non-compat scans.
    Ndb { name: String, unofficial: bool },
    /// A logical-signature subsignature (its owning `Ldb` tracks body ids).
    LdbSub,
}

/// A logical signature: a boolean expression over its subsignatures.
#[derive(Serialize, Deserialize)]
struct Ldb {
    name: String,
    target: u8,
    /// The expression parsed once at load (not re-parsed per scan).
    expr: Node,
    /// Whether `expr` is satisfied by an all-zero count vector. Almost always
    /// false (a real sig needs a subsig to match), so when no subsig matched a
    /// file the whole logical-sig pass can be skipped for all but these.
    fires_on_empty: bool,
    /// One entry per subsignature number (positional: referenced by index in
    /// the logical expression and in trigger fields).
    subs: Vec<SubSig>,
    /// Optional `FileSize:min-max` TDB constraint (inclusive); the scanned
    /// object's length must fall within it for the signature to fire.
    file_size: Option<(u64, u64)>,
    /// The `Container:CL_TYPE_*` TDB constraint: the signature fires only when
    /// the object's *immediate* container is of this type, or (for
    /// `CL_TYPE_ANY`) only when it has no container at all.
    #[serde(default)]
    container: ContainerReq,
    /// The `Intermediates:A>B` TDB constraint: the ancestry chain, outermost
    /// first, that must sit immediately above this object. `None` =
    /// unconstrained.
    #[serde(default)]
    intermediates: Option<Vec<ClType>>,
    /// The `HandlerType:CL_TYPE_*` TDB action. This is not a match condition:
    /// when everything else about the signature holds, the object is *re-typed*
    /// to this type and rescanned as if it had been identified that way, and the
    /// signature itself never alerts.
    #[serde(default)]
    handler_type: Option<FileType>,
    /// Optional `EntryPoint:min-max` TDB constraint, against the PE entry
    /// point's FILE offset.
    entry_point: Option<(u64, u64)>,
    /// Optional `NumberOfSections:min-max` TDB constraint.
    num_sections: Option<(u64, u64)>,
    /// Optional `IconGroup1:`/`IconGroup2:` TDB constraint: when set, the
    /// signature additionally requires the scanned PE's icon to perceptually
    /// match an `.idb` entry whose group1/group2 names satisfy these (each
    /// `None` ⇒ `"*"` wildcard). Only meaningful on PE targets. `None`/`None` =
    /// no icon constraint.
    icon_group: Option<(Option<String>, Option<String>)>,
    /// Whether this logical signature came from an unofficial (non-`.cvd`)
    /// database. Carried as clean provenance; the `.UNOFFICIAL` suffix is applied
    /// only at report time (compat mode), never baked into `name`.
    #[serde(default)]
    unofficial: bool,
    /// The bytecode program this signature gates, when it is one's trigger:
    /// it then never alerts, and a match runs the program instead (see
    /// [`Fired`]).
    #[serde(default)]
    bytecode: Option<u32>,
}

/// A bytecode trigger that fired: the program it gates, and where each of
/// its subsignatures first matched (`u32::MAX` for none), which the program
/// reads as `__clambc_match_offsets`.
pub type Fired = (u32, Vec<u32>);

/// A logical-signature subsignature: a normal hex/pattern body group, a PCRE
/// regex, or a byte-compare. PCRE and byte-compare are evaluated *after* the
/// normal subsigs (they reference earlier subsigs' matches/offsets).
#[derive(Serialize, Deserialize)]
enum SubSig {
    /// Normal subsig: AC-anchored body ids (an `aw` modifier yields several);
    /// matched if any body matched. Count = sum of body match counts.
    Bodies(Vec<usize>),
    Pcre(Box<PcreSub>),
    Bcomp(BcompSub),
    /// `fuzzy_img#<hash>[#<dist>]`: matched if the scanned object is an image
    /// whose 64-bit perceptual hash is within Hamming distance `dist` of this one
    /// (`dist` = 0 → exact equality; a positive `dist` matches near-duplicate
    /// images, the point of a perceptual hash).
    Fuzzy([u8; 8], u32),
}

/// A `[Offset:]Trigger/PCRE/[flags]` subsignature. The compiled regexes are
/// built lazily and not serialized.
#[derive(Serialize, Deserialize)]
struct PcreSub {
    /// Logical expression over preceding subsigs that gates the regex.
    trigger: Node,
    /// Where in the file the match is looked for. `Offset::Any` (the common
    /// case) puts no constraint on it. Only [`Offset::Abs`] and [`Offset::Eof`]
    /// are accepted at parse time: those need nothing but the file length,
    /// whereas the `EP`/`Sx` kinds need a PE layout this path does not carry,
    /// and evaluating one without it would silently never match.
    offset: Offset,
    /// The pattern as [`pcre::translate`] writes it for the Rust engines, its
    /// `i`, `s`, `m`, `x`, `E` and `U` flags applied.
    pattern: String,
    /// `g`: every match is counted, not just the first.
    global: bool,
    /// `r`: with an offset and no shift, the match may start anywhere after
    /// the offset rather than at it.
    rolling: bool,
    /// `e`: with a shift, the match also ends within it.
    encompass: bool,
    /// `A`: the match starts where the searched part does.
    anchored: bool,
    #[serde(skip)]
    re: std::sync::OnceLock<Option<regex::bytes::Regex>>,
    /// Fast linear-engine *superset* prefilter for the backtracking path: the
    /// pattern with its zero-width lookarounds stripped, compiled in the DoS-safe
    /// `regex` engine. Since dropping a `(?=…)`/`(?!…)`/`(?<=…)`/`(?<!…)` assertion
    /// only *relaxes* the pattern, if this prefilter can't match neither can the
    /// real one, so a non-match lets us skip the expensive backtracking scan.
    /// `None` when the pattern can't be reduced to a linear superset (e.g. it
    /// uses backreferences). Built lazily.
    #[serde(skip)]
    prefilter: std::sync::OnceLock<Option<regex::bytes::Regex>>,
    /// Backtracking fallback (`fancy-regex`) for lookaround/backreference patterns
    /// the linear `regex` engine can't compile. Run over the bytes, with a
    /// bounded backtrack budget so a crafted pattern can't hang.
    #[serde(skip)]
    fancy: std::sync::OnceLock<Option<crate::fancy_regex::Regex>>,
    /// The linear regex as lazy DFAs, for an object read through the block
    /// cache. Built lazily.
    #[serde(skip)]
    stream_re: std::sync::OnceLock<Option<Box<StreamRegex>>>,
    /// `prefilter` as lazy DFAs. Built lazily.
    #[serde(skip)]
    stream_prefilter: std::sync::OnceLock<Option<Box<StreamRegex>>>,
}

/// NFA size a PCRE subsignature may compile to.
const PCRE_NFA_LIMIT: usize = 16 * 1024 * 1024;

/// A translated PCRE in the linear `regex` engine, or `None` when it refuses it.
fn build_linear(pattern: &str) -> Option<regex::bytes::Regex> {
    regex::bytes::RegexBuilder::new(pattern)
        .unicode(false)
        .size_limit(PCRE_NFA_LIMIT)
        .dfa_size_limit(16 * 1024 * 1024)
        .build()
        .ok()
}

/// A translated PCRE in the backtracking engine, or `None` when it refuses it.
fn build_backtracking(pattern: &str) -> Option<crate::fancy_regex::Regex> {
    crate::fancy_regex::RegexBuilder::new(pattern)
        .bytes_mode(crate::fancy_regex::BytesMode::Ascii)
        .build()
        .ok()
}

/// What the checks that need an object whole may do with it.
#[derive(Clone, Copy)]
pub(crate) struct WholeLimits {
    /// Largest object such a check (an image hash, a backtracking regex) may
    /// read into memory when it is not held there. An image hash may also
    /// hold twice this beside the object: its decoded pixels with their grey
    /// copy, and then the grey pixels with the resize.
    pub(crate) materialize: usize,
    /// Largest object PCRE subsignatures run on (`--max-pcre-bytes`); past it
    /// they do not match, as ClamAV's `PCREMaxFileSize` has it.
    pub(crate) pcre: usize,
    /// A PCRE subsignature not run past `pcre` makes the scan incomplete.
    /// Off under `--clamav-compat`, where clamscan says nothing of it.
    pub(crate) pcre_said: bool,
    /// Steps per MiB of an object that the search of one subsignature or
    /// pattern may make, for the regex engines that can be made to take long
    /// (`--max-regex-steps`), `None` for no bound; see [`Self::regex_budget`].
    /// A search that reaches its budget stops and the scan is incomplete.
    pub(crate) regex_steps: Option<u64>,
    /// An object under this many bytes counts as this many when
    /// `regex_steps` is applied; [`REGEX_FLOOR_BYTES`] outside the tests.
    pub(crate) regex_floor: u64,
    /// Backtrack branches the search of one PCRE subsignature may hold, a
    /// share of `--max-object-bytes` (one million at the default).
    pub(crate) pcre_stack: usize,
    /// Intervals one set of reachable positions of the body-signature
    /// verifier may hold, a share of `--max-object-bytes` (1 << 20 at the
    /// default).
    pub(crate) reach: usize,
    /// Steps the conditions of the YARA rules of one scan may take together
    /// (`--max-yara-steps`), `None` for no bound.
    pub(crate) yara_steps: Option<u64>,
    /// Steps per MiB of an object the body-signature verifier may take
    /// (`--max-matcher-steps`), `None` for no bound; see [`matcher_bounds`].
    pub(crate) matcher_steps: Option<u64>,
    /// `Target:5` and `fuzzy_img#` take every image format exav-imagehash
    /// decodes, not only the five clamscan treats as graphics. Off under
    /// `--clamav-compat`.
    pub(crate) all_image_formats: bool,
    /// For an object read through a block cache, how far around an anchor hit
    /// a body may read and still be verified where the hit is, while the
    /// blocks there are held. A body that reads further is set aside and
    /// verified, in the order of the hits, once the sweep has read the object.
    pub(crate) near_reach: usize,
    /// The memory the hits set aside until the sweep ends may take
    /// (`--object-cache-bytes`).
    pub(crate) deferred_bytes: usize,
    /// The memory the state tables of the regexp searches that follow the read
    /// of an object may take together (`--object-cache-bytes`). Searches that
    /// would take more are followed in further reads, as many as fit together
    /// in each; one that would take more alone is made on its own, after.
    pub(crate) search_bytes: usize,
}

/// The default of `--max-regex-steps`: steps per MiB of an object.
pub(crate) const DEFAULT_REGEX_STEPS: u64 = 2_000_000;

/// An object counts as at least this many bytes when the budget of a regex
/// search is worked out.
pub(crate) const REGEX_FLOOR_BYTES: u64 = 50 << 20;

/// The steps one regex search may make in an object of `len` bytes at
/// `per_mib` steps per MiB (`None` = no bound), an object under `floor` bytes
/// counting as `floor`. Computed wide and clamped, so no length or rate
/// overflows.
fn regex_budget_at(len: u64, per_mib: Option<u64>, floor: u64) -> usize {
    let Some(rate) = per_mib else {
        return usize::MAX;
    };
    let size = u128::from(len.max(floor));
    usize::try_from((size * u128::from(rate)) >> 20).unwrap_or(usize::MAX)
}

/// Backtrack branches a PCRE subsignature's search holds at the default
/// `--max-object-bytes`.
pub(crate) const DEFAULT_PCRE_STACK: usize = crate::fancy_regex::MAX_STACK;

/// Intervals a set of reachable positions holds at the default
/// `--max-object-bytes` (16 bytes each, so 16 MiB).
pub(crate) const DEFAULT_REACH: usize = 1 << 20;

/// The default of `--max-yara-steps`.
pub(crate) const DEFAULT_YARA_STEPS: u64 = 20_000_000;

impl WholeLimits {
    /// The steps one regex search may make in an object of `len` bytes, the
    /// whole object and not the part the search reads.
    pub(crate) fn regex_budget(&self, len: usize) -> usize {
        regex_budget_at(len as u64, self.regex_steps, self.regex_floor)
    }

    /// No bound on the size of an object. The step budgets, the stack and the
    /// reachable sets stay at their defaults: a search of a hostile pattern
    /// must end.
    pub(crate) const NONE: WholeLimits = WholeLimits {
        materialize: usize::MAX,
        pcre: usize::MAX,
        pcre_said: true,
        regex_steps: Some(DEFAULT_REGEX_STEPS),
        regex_floor: REGEX_FLOOR_BYTES,
        pcre_stack: DEFAULT_PCRE_STACK,
        reach: DEFAULT_REACH,
        yara_steps: Some(DEFAULT_YARA_STEPS),
        matcher_steps: Some(DEFAULT_MATCHER_STEPS),
        all_image_formats: true,
        near_reach: usize::MAX,
        deferred_bytes: usize::MAX,
        search_bytes: usize::MAX,
    };
}

/// The object the PCRE subsignatures of one scan run over, shared by all of
/// them so that one read whole is read once.
pub(super) struct Hay<'a> {
    src: &'a dyn ByteSource,
    limits: WholeLimits,
    /// The object read whole, done at most once.
    held: std::cell::OnceCell<Option<Vec<u8>>>,
}

impl<'a> Hay<'a> {
    #[inline]
    pub(super) fn new(src: &'a dyn ByteSource, limits: WholeLimits) -> Self {
        Self {
            src,
            limits,
            held: std::cell::OnceCell::new(),
        }
    }

    /// The object in memory: as it is held, or read whole when it is at most
    /// `limits.materialize` bytes.
    fn bytes(&self) -> Option<&[u8]> {
        if let Some(s) = self.src.as_slice() {
            return Some(s);
        }
        self.held
            .get_or_init(|| self.src.materialize(self.limits.materialize).map(|c| c.into_owned()))
            .as_deref()
    }
}

/// Where in an object a PCRE subsignature is matched, as ClamAV hands PCRE2
/// the part past the offset as the whole subject (so `^`, `\A` and a
/// lookbehind see it start there).
struct Window {
    /// The part searched, `[lo, hi)`.
    lo: usize,
    hi: usize,
    /// A match starts at the beginning of the part (or, for later matches
    /// under `g`, where the previous one ended).
    anchored: bool,
    /// The furthest into the part a match may start.
    max_start: Option<usize>,
}

/// The most matches counted for one subsignature under `g`.
const MAX_PCRE_COUNT: u32 = 1 << 20;

impl PcreSub {
    /// The part of an object of `len` bytes this subsignature is matched in,
    /// or `None` when the offset lies past it.
    ///
    /// Without an offset, the whole object. With one and no shift, the part
    /// from the offset, the match starting at it unless `r`. With a shift, the
    /// match starts at most that far in (`r` has no effect), and under `e`
    /// the part ends there too.
    fn window(&self, len: usize) -> Option<Window> {
        let (base, shift) = match &self.offset {
            Offset::Any => {
                return Some(Window {
                    lo: 0,
                    hi: len,
                    anchored: self.anchored,
                    max_start: None,
                })
            }
            Offset::Constrained(k) => match k.as_ref() {
                OffsetKind::Abs { n, shift } => (usize::try_from(*n).ok()?, *shift),
                OffsetKind::Eof { n, shift } => (len.checked_sub(usize::try_from(*n).ok()?)?, *shift),
                _ => return None,
            },
        };
        if base > len {
            return None;
        }
        let shift = usize::try_from(shift).unwrap_or(usize::MAX);
        Some(if shift > 0 {
            Window {
                lo: base,
                hi: if self.encompass { base.saturating_add(shift).min(len) } else { len },
                anchored: self.anchored,
                max_start: Some(shift),
            }
        } else {
            Window {
                lo: base,
                hi: len,
                anchored: self.anchored || !self.rolling,
                max_start: None,
            }
        })
    }

    /// The matches `find` reports in a part of `len` bytes, counted as ClamAV
    /// does: the first only without `g`, and with it each next one searched
    /// for from where the last ended. `find(pos)` is the leftmost match
    /// starting at or after `pos`, or `None` when the search gave up. A search
    /// that gave up ends the count with `Err`, the matches before it counted.
    fn count_matches(
        &self,
        w: &Window,
        len: usize,
        mut find: impl FnMut(usize) -> Option<Option<(usize, usize)>>,
    ) -> Result<u32, u32> {
        let mut n = 0;
        let mut pos = 0;
        while let Some((s, e)) = find(pos).ok_or(n)? {
            if (w.anchored && s != pos) || w.max_start.is_some_and(|m| s > m) {
                break;
            }
            n += 1;
            if !self.global || n == MAX_PCRE_COUNT {
                break;
            }
            pos = if e > s { e } else { e + 1 };
            if pos > len {
                break;
            }
        }
        Ok(n)
    }

    /// How many times this subsignature matches `hay`, for its logical
    /// expression: 0 or 1, or with `g` the number of matches.
    ///
    /// The linear-time `regex` engine runs most patterns. The few using
    /// lookaround or backreferences fall back to the backtracking
    /// `fancy-regex`, behind a linear superset prefilter and with a bounded
    /// backtrack budget. Both read the pattern [`pcre::translate`] wrote.
    fn count(&self, hay: &Hay) -> u32 {
        if hay.src.len() > hay.limits.pcre {
            if hay.limits.pcre_said {
                mark_search_cut(|| "PCRE subsignatures are not run on an object past --max-pcre-bytes".into());
            }
            return 0;
        }
        let Some(w) = self.window(hay.src.len()) else {
            return 0;
        };
        match hay.src.as_slice() {
            Some(buf) => self.count_in(&buf[w.lo..w.hi], &w, &hay.limits, hay.src.len()),
            None => self.count_streamed(hay, &w),
        }
    }

    /// `count` over an object read through the block cache: the linear
    /// regexes by lazy DFAs stepped through it, the backtracking ones in memory
    /// when the object is small enough to hold. Anything else is reported as
    /// an incomplete scan.
    fn count_streamed(&self, hay: &Hay, w: &Window) -> u32 {
        let part = Part {
            src: hay.src,
            lo: w.lo,
            len: w.hi - w.lo,
        };
        if self.compiled_re().is_some() {
            let sr = self
                .stream_re
                .get_or_init(|| StreamRegex::bytes_regex(&self.pattern, PCRE_NFA_LIMIT).map(Box::new));
            if let Some(sr) = sr.as_deref() {
                let mut caches = sr.caches();
                if let Ok(n) = self.count_matches(w, part.len, |pos| sr.find(&mut caches, &part, pos).ok()) {
                    return n;
                }
            }
        } else {
            let sr = self.stream_prefilter.get_or_init(|| {
                superset(&self.pattern)
                    .filter(|s| *s != self.pattern)
                    .and_then(|p| StreamRegex::bytes_regex(&p, PCRE_NFA_LIMIT))
                    .map(Box::new)
            });
            // The superset can only rule a match out.
            if sr.as_deref().is_some_and(|sr| sr.is_match(&part).is_ok_and(|m| !m)) {
                return 0;
            }
        }
        match hay.bytes() {
            Some(buf) => self.count_in(&buf[w.lo..w.hi], w, &hay.limits, hay.src.len()),
            None => {
                mark_search_cut(|| {
                    "a PCRE subsignature needs the object read whole, which is past --max-object-bytes".into()
                });
                0
            }
        }
    }

    fn compiled_re(&self) -> Option<&regex::bytes::Regex> {
        self.re.get_or_init(|| build_linear(&self.pattern)).as_ref()
    }

    /// Whether either engine builds the pattern. Both are built afresh and
    /// dropped: the lazily built ones are left as they are.
    fn builds(&self) -> bool {
        build_linear(&self.pattern).is_some() || build_backtracking(&self.pattern).is_some()
    }

    /// `count` over the part searched, held in memory. The backtracking
    /// searches of all its matches together give up after the steps
    /// `limits.regex_steps` allows for an object of `object_len` bytes (the
    /// whole object, not `part`), and none holds more than `limits.pcre_stack`
    /// branches.
    fn count_in(&self, part: &[u8], w: &Window, limits: &WholeLimits, object_len: usize) -> u32 {
        if let Some(r) = self.compiled_re() {
            return self
                .count_matches(w, part.len(), |pos| Some(r.find_at(part, pos).map(|m| (m.start(), m.end()))))
                .unwrap_or_else(|n| n);
        }
        // Backtracking path (lookaround / backreferences). First the fast
        // linear-engine superset prefilter: if the lookaround-stripped pattern
        // can't match, the real one can't either, so skip the backtracking scan.
        let prefilter = self.prefilter.get_or_init(|| build_prefilter(&self.pattern));
        if prefilter.as_ref().is_some_and(|pf| !pf.is_match(part)) {
            return 0;
        }
        let fre = self.fancy.get_or_init(|| build_backtracking(&self.pattern));
        let Some(r) = fre.as_ref() else {
            // Neither engine builds the pattern: it was not looked for, so the
            // scan is incomplete rather than clean.
            mark_search_cut(|| "a PCRE subsignature that neither regex engine compiles was not run".into());
            return 0;
        };
        // A search that ran out of its budget did not look at the rest of
        // the object: the scan is incomplete, and the matches found before it
        // still count.
        let work = std::cell::Cell::new(limits.regex_budget(object_len).saturating_mul(crate::fancy_regex::STEP_BYTES));
        let find = |pos| {
            r.find_input(
                crate::fancy_regex::RegexInput::new(part)
                    .from_pos(pos)
                    .work(&work)
                    .max_stack(limits.pcre_stack),
            )
        };
        self.count_matches(w, part.len(), |pos| match find(pos) {
            Ok(m) => Some(m.map(|m| (m.start(), m.end()))),
            Err(e) => {
                use crate::fancy_regex::{Error, RuntimeError};
                match e {
                    Error::RuntimeError(RuntimeError::BacktrackLimitExceeded) => {
                        mark_search_cut(|| "a PCRE subsignature ran out of --max-regex-steps".into());
                    }
                    Error::RuntimeError(RuntimeError::StackOverflow) => {
                        mark_search_cut(|| {
                            format!(
                                "a PCRE subsignature's backtracking stack is full ({} entries, a share of --max-object-bytes)",
                                grouped(limits.pcre_stack)
                            )
                        });
                    }
                    other => mark_search_cut(|| format!("a PCRE search ended with an error of the regex engine: {other}")),
                }
                None
            }
        })
        .unwrap_or_else(|n| n)
    }
}

/// Bytes `lo..lo+len` of an object, read as an object of their own.
struct Part<'a> {
    src: &'a dyn ByteSource,
    lo: usize,
    len: usize,
}

impl ByteSource for Part<'_> {
    fn len(&self) -> usize {
        self.len
    }

    fn window(&self, off: usize, len: usize) -> std::borrow::Cow<'_, [u8]> {
        let len = len.min(self.len.saturating_sub(off));
        if len == 0 {
            return std::borrow::Cow::Borrowed(&[]);
        }
        self.src.window(self.lo + off, len)
    }

    fn chunks(&self, from: usize, to: usize, f: &mut dyn FnMut(usize, &[u8]) -> bool) {
        let to = to.min(self.len);
        if from < to {
            let lo = self.lo;
            self.src
                .chunks(lo + from, lo + to, &mut |at, c| f(at - lo, c));
        }
    }

    fn find(&self, needle: &[u8], from: usize, to: usize) -> Option<usize> {
        let to = to.min(self.len);
        if from > to {
            return None;
        }
        self.src
            .find(needle, self.lo + from, self.lo + to)
            .map(|p| p - self.lo)
    }

    fn read_error(&self) -> Option<String> {
        self.src.read_error()
    }

    fn limit_hit(&self) -> Option<crate::unpack::LimitHit> {
        self.src.limit_hit()
    }

    fn identity(&self) -> (usize, usize) {
        let (id, _) = self.src.identity();
        (id.wrapping_add(self.lo), self.len)
    }
}

/// Build a fast linear-engine *superset* of `pattern` for prefiltering the backtracking
/// path: relax the pattern with [`superset`] and compile the result in the
/// DoS-safe `regex` engine. A non-match is a sound reason to skip the
/// backtracking scan. Returns `None` when no superset can be formed (nothing to
/// relax, a backreference that cannot be widened, or the reduced pattern still
/// won't compile), in which case the caller runs the full engine
/// unconditionally (correct, just without the speedup).
fn build_prefilter(pattern: &str) -> Option<regex::bytes::Regex> {
    let relaxed = superset(pattern)?;
    if relaxed == pattern {
        return None; // nothing was relaxed → no cheaper superset to gain
    }
    regex::bytes::RegexBuilder::new(&relaxed)
        .unicode(false)
        .size_limit(16 * 1024 * 1024)
        .dfa_size_limit(16 * 1024 * 1024)
        .build()
        .ok()
}

/// `pattern` relaxed to what the linear engine takes: its backreferences
/// replaced by what their groups match and its lookarounds removed. It matches
/// wherever `pattern` does.
fn superset(pattern: &str) -> Option<String> {
    strip_lookaround(&expand_backrefs(pattern)?)
}

/// Replace each `\k<N>` by the pattern of group `N`, matched in any case. A
/// backreference repeats text its group matched, so this only matches more.
/// `None` when a group's pattern cannot be written elsewhere (see
/// [`context_free`]) or a group is named, which [`pcre::translate`] never does.
fn expand_backrefs(pat: &str) -> Option<String> {
    let b = pat.as_bytes();
    // Capture groups by number, as `(first byte of the body, its end)`.
    let mut groups = Vec::new();
    let mut refs = Vec::new();
    let mut in_class = false;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => {
                if !in_class && b[i + 1..].starts_with(b"k<") {
                    let digits = b[i + 3..].iter().take_while(|c| c.is_ascii_digit()).count();
                    let end = i + 3 + digits;
                    if digits == 0 || b.get(end) != Some(&b'>') {
                        return None;
                    }
                    let n: usize = pat[i + 3..end].parse().ok()?;
                    refs.push((i, end + 1, n));
                    i = end;
                } else {
                    i += 1;
                }
            }
            b']' if in_class => in_class = false,
            _ if in_class => {}
            b'[' => in_class = true,
            // The number in `(?(N)` is no group.
            b'(' if b[i + 1..].starts_with(b"?(") && b.get(i + 3) != Some(&b'?') => i += 2,
            b'(' if b.get(i + 1) != Some(&b'?') => {
                groups.push((i + 1, matching_paren(b, i)?));
            }
            b'(' if matches!(b.get(i + 2), Some(b'P' | b'<'))
                && !matches!(b.get(i + 3), Some(b'=' | b'!')) =>
            {
                return None;
            }
            _ => {}
        }
        i += 1;
    }
    if refs.is_empty() {
        return Some(pat.to_string());
    }
    let mut out = String::with_capacity(pat.len());
    let mut at = 0;
    for (start, end, n) in refs {
        let &(lo, hi) = groups.get(n.checked_sub(1)?)?;
        let body = &pat[lo..hi];
        if !context_free(body) {
            return None;
        }
        out.push_str(&pat[at..start]);
        out.push_str("(?i:");
        out.push_str(body);
        out.push(')');
        at = end;
    }
    out.push_str(&pat[at..]);
    Some(out)
}

/// Whether a group's body matches at least the same text wherever it is
/// written and in any case: only bytes, classes, alternation, repetition and
/// `(?:` groups. Not a negated class, which matches less when case is ignored.
fn context_free(body: &str) -> bool {
    let b = body.as_bytes();
    let mut in_class = false;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => {
                // `\xNN` and escaped punctuation are bytes; a letter may assert.
                match b.get(i + 1) {
                    Some(b'x') => {}
                    Some(c) if c.is_ascii_punctuation() => {}
                    _ => return false,
                }
                i += 1;
            }
            b']' if in_class => in_class = false,
            _ if in_class => {}
            b'[' if b.get(i + 1) == Some(&b'^') => return false,
            b'[' => in_class = true,
            b'^' | b'$' => return false,
            b'(' if !b[i + 1..].starts_with(b"?:") => return false,
            _ => {}
        }
        i += 1;
    }
    true
}

/// Remove top-of-token lookaround groups (`(?=…)`, `(?!…)`, `(?<=…)`, `(?<!…)`)
/// from a regex, returning the relaxed pattern. Only these four exact forms are
/// removed (with their balanced parenthesis span); every other construct
/// (`(?:…)`, capturing/named groups, char classes, inline flags) is preserved
/// verbatim, so the result can only match *more* inputs than the original.
/// Returns `None` if a backreference (`\k<N>`, `\1`–`\9`) is present (can't soundly reduce)
/// or the parentheses are unbalanced.
fn strip_lookaround(pat: &str) -> Option<String> {
    let b = pat.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    let mut in_class = false; // inside a […] character class
    while i < b.len() {
        let c = b[i];
        if c == b'\\' {
            // Escape: a backreference (`\k<N>`, `\1`–`\9`) makes reduction unsound.
            if i + 1 < b.len() && (b[i + 1] == b'k' || (b[i + 1].is_ascii_digit() && b[i + 1] != b'0')) {
                return None;
            }
            out.push(c);
            if i + 1 < b.len() {
                out.push(b[i + 1]);
            }
            i += 2;
            continue;
        }
        if in_class {
            if c == b']' {
                in_class = false;
            }
            out.push(c);
            i += 1;
            continue;
        }
        if c == b'[' {
            in_class = true;
            out.push(c);
            i += 1;
            continue;
        }
        // Detect a lookaround opener: `(?=`, `(?!`, `(?<=`, `(?<!`.
        if c == b'(' && i + 2 < b.len() && b[i + 1] == b'?' {
            let is_look = b[i + 2] == b'='
                || b[i + 2] == b'!'
                || (b[i + 2] == b'<'
                    && i + 3 < b.len()
                    && (b[i + 3] == b'=' || b[i + 3] == b'!'));
            if is_look {
                // Skip the whole balanced group without emitting it.
                let end = matching_paren(b, i)?;
                i = end + 1;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    String::from_utf8(out).ok()
}

/// Index of the `)` matching the `(` at `open`, honoring escapes and character
/// classes. `None` if unbalanced.
fn matching_paren(b: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut i = open;
    let mut in_class = false;
    while i < b.len() {
        match b[i] {
            b'\\' => {
                i += 2;
                continue;
            }
            b'[' if !in_class => in_class = true,
            b']' if in_class => in_class = false,
            b'(' if !in_class => depth += 1,
            b')' if !in_class => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// A `trigger(offset#byte_options#comparisons)` byte-compare subsignature.
#[derive(Serialize, Deserialize)]
struct BcompSub {
    /// Subsig whose match start anchors the offset; evaluated only if it hit.
    trigger: usize,
    /// Signed byte offset from the trigger match start (`<<` negative).
    offset: i64,
    /// Numeric type: how to read the bytes at the offset.
    kind: BcompKind,
    /// Big-endian when reading raw binary (`il`/`ib`); ignored for text.
    big_endian: bool,
    /// Number of bytes to read/parse.
    num_bytes: usize,
    /// Require exactly `num_bytes` available (the `e` flag / implied for raw).
    exact: bool,
    /// One or two `(symbol, value)` comparisons (AND-ed).
    cmps: Vec<(Cmp, i64)>,
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq)]
enum BcompKind {
    Hex,
    Dec,
    Auto,
    Raw,
}

impl BcompSub {
    /// Extract the value at `trigger_off + offset` and test the comparisons.
    fn matches(&self, buf: &dyn ByteSource, trigger_off: u64) -> bool {
        let Some(pos) = i64::try_from(trigger_off)
            .ok()
            .and_then(|t| t.checked_add(self.offset))
            .and_then(|p| usize::try_from(p).ok())
            .filter(|&p| p <= buf.len())
        else {
            return false;
        };
        let rest = buf.window(pos, self.num_bytes);
        let rest: &[u8] = &rest;
        let val: i64 = match self.kind {
            BcompKind::Raw => {
                if rest.len() < self.num_bytes {
                    return false;
                }
                let mut v = 0u64;
                for (i, &byte) in rest.iter().take(self.num_bytes).enumerate() {
                    let b = byte as u64;
                    if self.big_endian {
                        v = (v << 8) | b;
                    } else {
                        v |= b << (8 * i);
                    }
                }
                v as i64
            }
            _ => {
                // Text: read up to num_bytes ASCII chars in the chosen base.
                let take = rest.len().min(self.num_bytes);
                let slice = &rest[..take];
                if self.exact && take < self.num_bytes {
                    return false;
                }
                let s: String = slice.iter().map(|&b| b as char).collect();
                let s = s.trim();
                let radix = match self.kind {
                    BcompKind::Hex => 16,
                    BcompKind::Dec => 10,
                    BcompKind::Auto => {
                        if s.starts_with("0x") || s.starts_with("0X") {
                            16
                        } else {
                            10
                        }
                    }
                    BcompKind::Raw => unreachable!(),
                };
                let s = s.trim_start_matches("0x").trim_start_matches("0X");
                let digits: String = s.chars().take_while(|c| c.is_digit(radix)).collect();
                match i64::from_str_radix(&digits, radix) {
                    Ok(v) => v,
                    Err(_) => return false,
                }
            }
        };
        self.cmps.iter().all(|&(c, x)| cmp_ok_signed(c, val, x))
    }
}

fn cmp_ok_signed(c: Cmp, v: i64, x: i64) -> bool {
    match c {
        Cmp::Eq => v == x,
        Cmp::Gt => v > x,
        Cmp::Lt => v < x,
    }
}

impl Ldb {
    /// Whether the scanned object's length satisfies the `FileSize:` TDB
    /// constraint (no constraint → always true).
    fn size_ok(&self, len: usize) -> bool {
        match self.file_size {
            Some((min, max)) => {
                let n = len as u64;
                n >= min && n <= max
            }
            None => true,
        }
    }

    /// Whether the PE layout satisfies the `EntryPoint:` and
    /// `NumberOfSections:` TDB constraints.
    ///
    /// A constrained signature needs a PE to check against: with no layout the
    /// constraint cannot be satisfied, so the signature must NOT fire. These
    /// attributes exist to narrow a pattern to a specific executable shape, and
    /// a missing layout narrows it to nothing.
    fn pe_shape_ok(&self, layout: Option<&PeLayout>) -> bool {
        if self.entry_point.is_none() && self.num_sections.is_none() {
            return true;
        }
        let Some(l) = layout else {
            return false;
        };
        if let Some((min, max)) = self.entry_point {
            match l.entry {
                Some(e) if e >= min && e <= max => {}
                _ => return false,
            }
        }
        if let Some((min, max)) = self.num_sections {
            let n = l.section_rawptrs.len() as u64;
            if n < min || n > max {
                return false;
            }
        }
        true
    }

    /// Whether the current container context satisfies the `Container:` TDB
    /// constraint. An unconstrained sig always passes. A type-constrained sig
    /// fires only when the immediate container matches, in particular never at
    /// the top level, since the format scopes such sigs to content extracted
    /// from a container of that type.
    fn container_ok(&self, cur: Option<ClType>) -> bool {
        match self.container {
            ContainerReq::Unconstrained => true,
            ContainerReq::Inside(req) => cur == Some(req),
        }
    }

    /// Whether the ancestry satisfies the `Intermediates:` TDB constraint.
    ///
    /// `ancestors` is the chain of container types above this object, outermost
    /// first, the same order the attribute is written in. The requirement is a
    /// contiguous run anchored at the *immediate* parent, so the chain's last
    /// link must be the innermost container and the run need not reach the top:
    /// `A>B` holds for `…>A>B>here` but not for `A>B>…>here`.
    fn intermediates_ok(&self, ancestors: Ancestors<'_>) -> bool {
        match &self.intermediates {
            None => true,
            Some(want) => ancestors.ends_with(want),
        }
    }

    /// Evaluate the logical expression for this signature. `body_count`/
    /// `body_off` give per-body match count and first-match file offset (for
    /// normal subsigs); PCRE and byte-compare subsigs are evaluated here over
    /// `buf`, after the normal subsig counts are known (their triggers
    /// reference earlier subsigs).
    fn eval(
        &self,
        buf: &Hay,
        body_count: &dyn Fn(usize) -> u32,
        body_off: &dyn Fn(usize) -> Option<u64>,
        img_hash: Option<[u8; 8]>,
        icon_ctx: Option<&IconCtx>,
    ) -> bool {
        let n = self.subs.len();
        let mut c = vec![0u32; n];
        // Pass 1: normal subsigs from AC body counts.
        for (i, s) in self.subs.iter().enumerate() {
            if let SubSig::Bodies(ids) = s {
                c[i] = ids.iter().fold(0u32, |a, &b| a.saturating_add(body_count(b)));
            }
        }
        // Satisfiability gate: PCRE/bcomp/fuzzy subsigs are expensive to evaluate,
        // yet a candidate lsig often can't fire regardless of their outcome because
        // a *body* subsig the boolean expression also requires is absent (common
        // with feeds whose PCREs anchor on ubiquitous literals). Skip Pass 2,
        // and the whole lsig, when no assignment of the not-yet-evaluated
        // (binary) expensive subsigs can satisfy `expr`. Over-approximate and
        // FN-safe: never prunes a satisfiable expression.
        let unknown = |i: usize| match self.subs.get(i) {
            Some(SubSig::Pcre(p)) => Some(if p.global { u32::MAX } else { 1 }),
            Some(SubSig::Bcomp(_) | SubSig::Fuzzy(..)) => Some(1),
            _ => None,
        };
        if !self.expr.can_be_true(&|i| c[i], &unknown) {
            return false;
        }
        // Pass 2: PCRE / byte-compare (reference earlier subsigs).
        for (i, s) in self.subs.iter().enumerate() {
            match s {
                SubSig::Pcre(p) => {
                    if p.trigger.eval(&|j| c.get(j).copied().unwrap_or(0)) {
                        c[i] = p.count(buf);
                    }
                }
                SubSig::Bcomp(b) => {
                    if b.trigger < n && c[b.trigger] > 0 {
                        // Offset anchored at the trigger subsig's first match.
                        if let SubSig::Bodies(ids) = &self.subs[b.trigger]
                            && let Some(off) = ids.iter().filter_map(|&id| body_off(id)).min()
                                && b.matches(buf.src, off) {
                                    c[i] = 1;
                                }
                    }
                }
                SubSig::Fuzzy(h, dist) => {
                    if let Some(ih) = img_hash
                        && hamming64(&ih, h) <= *dist {
                            c[i] = 1;
                        }
                }
                SubSig::Bodies(_) => {}
            }
        }
        if !self.expr.eval(&|i| c.get(i).copied().unwrap_or(0)) {
            return false;
        }
        // The structural condition holds. If the signature carries an
        // `IconGroup1/2` constraint, the PE's icon must additionally match an
        // `.idb` entry in the requested group(s); without an icon context (no
        // `.idb` loaded, or the input is not a PE) the constraint can't be
        // satisfied, so the sig does not fire.
        if let Some((g1, g2)) = &self.icon_group {
            match icon_ctx {
                Some(ctx) => ctx.matches(g1.as_deref(), g2.as_deref()),
                None => false,
            }
        } else {
            true
        }
    }
}

/// Per-scan icon-matching context: the loaded `.idb` database plus the PE's
/// icon metrics, made by `measure` the first time a signature asks, once. An
/// `IconGroup`-constrained logical signature fires only when `Self::matches`
/// confirms a perceptual icon match.
pub struct IconCtx<'a> {
    icons: &'a crate::icon::IconDb,
    measure: &'a dyn Fn() -> Vec<crate::icon::IconMetric>,
    metrics: std::cell::OnceCell<Vec<crate::icon::IconMetric>>,
}

impl<'a> IconCtx<'a> {
    pub fn new(
        icons: &'a crate::icon::IconDb,
        measure: &'a dyn Fn() -> Vec<crate::icon::IconMetric>,
    ) -> Self {
        IconCtx {
            icons,
            measure,
            metrics: std::cell::OnceCell::new(),
        }
    }
    fn matches(&self, g1: Option<&str>, g2: Option<&str>) -> bool {
        let metrics = self.metrics.get_or_init(|| (self.measure)());
        self.icons.match_pe(metrics, g1, g2).is_some()
    }
}

/// One compiled variant of a body: tokens, anchor, prefix, nocase flag, offset,
/// `f` modifier (then the tokens are of fixed width).
type Compiled = (Vec<Elem>, Vec<u8>, Prefix, bool, Offset, Fullword);

/// Builds a [`SigEngine`] from `.ndb` / `.ldb` text.
#[derive(Default)]
pub struct EngineBuilder {
    bodies: Vec<Body>,
    /// All anchor bytes concatenated, with a (start, len) range per body
    /// (parallel to `bodies`). One buffer instead of a million small Vecs;
    /// consumed at build time.
    anchor_buf: Vec<u8>,
    anchor_ranges: Vec<(u32, u32)>,
    ldbs: Vec<Ldb>,
    unsupported: usize,
    /// `unsupported`, broken down by cause (see `unsupported_reasons`).
    unsupported_by_reason: std::collections::HashMap<Cow<'static, str>, usize>,
    /// When false (the default, matching ClamAV's `DetectPUA off`), `PUA.*`
    /// signatures are dropped at load. Set true to include them.
    detect_pua: bool,
}

impl EngineBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Include `PUA.*` signatures (ClamAV `--detect-pua`). Off by default.
    pub fn set_detect_pua(&mut self, on: bool) {
        self.detect_pua = on;
    }

    fn push_anchor(&mut self, a: &[u8]) {
        let start = self.anchor_buf.len() as u32;
        self.anchor_buf.extend_from_slice(a);
        self.anchor_ranges.push((start, a.len() as u32));
    }

    /// Add a plain literal signature (no wildcards/offset): the built-in
    /// EICAR test pattern, and `.db` signatures.
    pub fn add_literal(&mut self, name: &str, bytes: &[u8]) {
        self.add_literal_prov(name, bytes, false);
    }

    /// As [`Self::add_literal`], with `unofficial` provenance (a loose `.db`).
    pub fn add_literal_prov(&mut self, name: &str, bytes: &[u8], unofficial: bool) {
        if bytes.len() < MIN_ANCHOR {
            self.skip("db: pattern too short");
            return;
        }
        self.push_anchor(bytes);
        self.bodies.push(Body {
            elems: None,
            prefix: Prefix::Fixed {
                anchor_idx: 0,
                len: 0,
            },
            offset: Offset::Any,
            target: 0,
            nocase: false,
            // `.ndb` bodies have no subsignature modifiers at all.
            fullword_len: None,
            owner: Owner::Ndb {
                name: name.to_string(),
                unofficial,
            },
        });
    }

    /// Add `.ndb` lines (`Name:Target:Offset:HexBody[:min[:max]]`). `unofficial`
    /// marks signatures from a non-`.cvd` database, so a compat-mode report
    /// suffixes them with `.UNOFFICIAL`.
    pub fn add_ndb(&mut self, text: &str, unofficial: bool) {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.splitn(4, ':');
            let name = parts.next().unwrap_or("").to_string();
            // PUA signatures are off by default in ClamAV (`DetectPUA`); skip to
            // match unless explicitly enabled.
            if is_pua(&name) && !self.detect_pua {
                continue;
            }
            let target = parts.next().map_or("", str::trim);
            // Keep the raw text so a rejected offset can be attributed to its
            // KIND rather than to an opaque "unparseable".
            let offset_text = parts.next();
            let offset = offset_text.map(parse_offset).unwrap_or(Some(Offset::Any));
            // The remainder is `HexBody[:minFL[:maxFL]]`. NDB hex bodies never
            // contain ':', so split it off; without this the flevel suffix is
            // folded into the body and fails to compile (~1k sigs lost as
            // "unsupported"). Enforce the flevel window like ClamAV does.
            let rest = parts.next();
            let (body, flevel_ok_here) = match rest {
                Some(r) => {
                    let mut it = r.splitn(3, ':');
                    let hex = it.next().unwrap_or("");
                    (Some(hex), parse::flevel_fields_ok(it.next(), it.next()))
                }
                None => (None, true),
            };
            if !flevel_ok_here {
                continue; // sig is for a different engine flevel: skip like ClamAV
            }
            // An empty one is 0, as in ClamAV.
            let Ok(target) = (if target.is_empty() { "0" } else { target }).parse::<u8>() else {
                self.skip("ndb: malformed target");
                continue;
            };
            match (offset, body) {
                (Some(offset), Some(hex)) => match compile_body(hex, matches!(offset, Offset::Any))
                {
                    Some((elems, anchor, prefix)) => {
                        let elems = if is_literal_only(&elems, &prefix) {
                            None
                        } else {
                            Some(elems)
                        };
                        self.push_anchor(&anchor);
                        self.bodies.push(Body {
                            elems,
                            prefix,
                            offset,
                            target,
                            nocase: false,
                            fullword_len: None,
                            owner: Owner::Ndb { name, unofficial },
                        });
                    }
                    None => {
                        self.skip("ndb: body has no usable literal anchor");
                    }
                },
                _ => {
                    self.skip("ndb: unparseable offset or hex body");
                }
            }
        }
    }

    /// Add `.ldb` lines (`Name;TDB;Expr;Sub0;Sub1;...`). `unofficial` marks
    /// signatures from a non-`.cvd` database (suffixed `.UNOFFICIAL` in compat).
    pub fn add_ldb(&mut self, text: &str, unofficial: bool) {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Err(reason) = self.add_ldb_line(line, unofficial) {
                self.skip(reason);
            }
        }
    }

    /// Split a logical-signature line into its `;`-delimited fields, putting back
    /// together any PCRE subsignature that contains a literal `;`.
    ///
    /// The format says a semicolon inside a regex must be written `\x3B`. Live
    /// signatures do not always comply: `Js.Trojan.Gootloader-10027796-0`
    /// matches `…{4,10};\s+…` and `Win.Phishing.VbsAgent-10036542-0` lists `;;`
    /// as one branch of an alternation of symbol pairs, and clamscan loads both,
    /// so a plain split drops two real detections over a punctuation rule the
    /// database itself does not keep.
    ///
    /// A field carrying a regex is unambiguous: subsignature bodies are hex and
    /// never contain `/`, and a complete PCRE subsignature is
    /// `Trigger/regex/flags`, so it holds two unescaped slashes. A field with an
    /// odd count is therefore a regex cut in half, and the pieces are glued back
    /// with the `;` that split them until the count is even again.
    fn split_ldb_fields(line: &str) -> Vec<String> {
        /// Unescaped `/` in a field: `\/` inside a regex does not delimit.
        fn slashes(s: &str) -> usize {
            let b = s.as_bytes();
            (0..b.len())
                .filter(|&i| b[i] == b'/' && (i == 0 || b[i - 1] != b'\\'))
                .count()
        }
        let mut out: Vec<String> = Vec::new();
        let mut pending: Option<String> = None;
        for field in line.split(';') {
            // Only subsignature fields can hold a regex. The name and the TDB
            // routinely contain `/` (third-party feeds ship names like
            // `TwinWave.EvilDoc.DOCXRSTRGOOD.CMDSPCE/.200402`), and counting
            // those slashes made the parity rule swallow the whole line into one
            // field, turning eight loadable signatures into "malformed line".
            if out.len() < 3 && pending.is_none() {
                out.push(field.to_string());
                continue;
            }
            match &mut pending {
                Some(acc) => {
                    acc.push(';');
                    acc.push_str(field);
                    if slashes(acc).is_multiple_of(2) {
                        out.push(pending.take().unwrap());
                    }
                }
                None => {
                    if slashes(field).is_multiple_of(2) {
                        out.push(field.to_string());
                    } else {
                        pending = Some(field.to_string());
                    }
                }
            }
        }
        // An unterminated regex at end of line is malformed; keep the fragment
        // so the line still fails loudly rather than vanishing a field.
        if let Some(acc) = pending {
            out.push(acc);
        }
        out
    }

    /// `Ok(())` when the line was loaded; `Err(reason)` names why it was not,
    /// so a coverage gap is attributable rather than just counted.
    fn add_ldb_line(&mut self, line: &str, unofficial: bool) -> Result<(), &'static str> {
        let parts: Vec<String> = Self::split_ldb_fields(line);
        let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
        if parts.len() < 4 {
            return Err("ldb: malformed line (fewer than 4 fields)");
        }
        // PUA (Potentially Unwanted Application) signatures are OFF by default in
        // ClamAV (DetectPUA); a drop-in must match that, so don't load them
        // unless explicitly enabled.
        if is_pua(parts[0]) && !self.detect_pua {
            return Err("ldb: PUA signature (off by default, like ClamAV)");
        }
        // An `IconGroup1:`/`IconGroup2:` TDB constraint gates the signature on a
        // PE-icon perceptual match (see [`crate::icon`]). We load the sig and
        // store the group-name constraint; at match time the structural part
        // must hold AND the PE's icon must match an `.idb` entry in the
        // requested group(s); otherwise the sig does not fire.
        let icon_group = {
            let (g1, g2) = parse_tdb_icongroups(parts[1]);
            if g1.is_some() || g2.is_some() {
                Some((g1, g2))
            } else {
                None
            }
        };
        // Engine flevel window: load only when our flevel is in range (skips
        // future-engine sigs and deprecated ones).
        let (emin, emax) = match parse::parse_tdb_range(parts[1], "Engine") {
            parse::TdbRange::Absent => (0, u64::MAX),
            parse::TdbRange::Range(min, max) => (min, max),
            parse::TdbRange::Malformed => return Err("ldb: malformed TDB range attribute"),
        };
        if !parse::flevel_ok(emin, emax) {
            return Err("ldb: engine flevel window excludes this build");
        }
        let name = parts[0].to_string();
        let target = parse_tdb_target(parts[1]).map_err(|()| "ldb: malformed Target: attribute")?;
        // A TDB attribute we cannot evaluate must not be quietly ignored: doing
        // so DROPS the constraint and the signature then fires more broadly than
        // intended. Refuse the signature instead, so the gap is counted and
        // attributable like every other unsupported construct.
        if let Some(attr) = parse::unsupported_tdb_attr(parts[1]) {
            return Err(match attr {
                a if a.starts_with("Sect") => "ldb: unsupported Sect*: TDB attribute",
                _ => "ldb: unknown TDB attribute",
            });
        }
        // Range attributes. `Malformed` means the attribute is there but
        // unreadable: refuse rather than run with the bound dropped.
        use parse::TdbRange;
        let range = |r| match r {
            TdbRange::Absent => Ok(None),
            TdbRange::Range(min, max) => Ok(Some((min, max))),
            TdbRange::Malformed => Err("ldb: malformed TDB range attribute"),
        };
        let file_size = range(parse_tdb_filesize(parts[1]))?;
        let entry_point = range(parse::parse_tdb_range(parts[1], "EntryPoint"))?;
        let num_sections = range(parse::parse_tdb_range(parts[1], "NumberOfSections"))?;
        let container = parse_tdb_container(parts[1])
            .map_err(|()| "ldb: Container: type exav cannot determine")?;
        let intermediates = parse_tdb_intermediates(parts[1])
            .map_err(|()| "ldb: Intermediates: type exav cannot determine")?;
        // `HandlerType:` re-types the object and rescans it; a type exav has no
        // `FileType` for cannot be acted on, so the signature is refused.
        let handler_type = match parse_tdb_handler_type(parts[1]) {
            None => None,
            Some(t) => Some(
                crate::filetype::cl_type_to_filetype(t)
                    .ok_or("ldb: HandlerType: type exav does not model")?,
            ),
        };
        let nsubs = parts.len() - 3;
        // Classify + parse every subsignature first; commit only if all parse.
        let mut parsed: Vec<ParsedSub> = Vec::with_capacity(nsubs);
        for sub in &parts[3..] {
            match classify_subsig(sub) {
                Some(p) => parsed.push(p),
                None => return Err(classify_failure_reason(sub)),
            }
        }
        // Parse the expression once, here, and keep the AST.
        let expr = match parse_expr(parts[2]) {
            Some(node) => node,
            None => return Err("ldb: unparseable logical expression"),
        };
        // Every referenced subsig (in the expr and in PCRE/bcomp triggers) must
        // be in range; bcomp/pcre triggers may only reference *normal* subsigs.
        if parsed.is_empty() || !expr.ids_within(nsubs) {
            return Err("ldb: expression references a subsignature that does not exist");
        }
        for p in &parsed {
            match p {
                ParsedSub::Pcre(ps) if !ps.trigger.ids_within(nsubs) => {
                    return Err("ldb: PCRE trigger references a subsignature that does not exist")
                }
                ParsedSub::Bcomp(bs) if bs.trigger >= nsubs => {
                    return Err("ldb: byte-compare trigger references a subsignature that does not exist")
                }
                _ => {}
            }
        }
        let fires_on_empty = expr.eval(&|_| 0);
        let mut subs = Vec::with_capacity(nsubs);
        for p in parsed {
            let sub = match p {
                ParsedSub::Bodies(variants) => {
                    let mut ids = Vec::with_capacity(variants.len());
                    for (elems, anchor, prefix, nocase, offset, fullword) in variants {
                        let fullword_len = match fullword {
                            Fullword::No => None,
                            Fullword::Ascii => fixed_width(&elems),
                            Fullword::Wide => fixed_width(&elems).map(|n| n | WIDE_WORD),
                        };
                        let elems = if is_literal_only(&elems, &prefix) {
                            None
                        } else {
                            Some(elems)
                        };
                        ids.push(self.bodies.len());
                        self.push_anchor(&anchor);
                        self.bodies.push(Body {
                            elems,
                            prefix,
                            offset,
                            target,
                            nocase,
                            fullword_len,
                            owner: Owner::LdbSub,
                        });
                    }
                    SubSig::Bodies(ids)
                }
                ParsedSub::Pcre(ps) => SubSig::Pcre(ps),
                ParsedSub::Bcomp(bs) => SubSig::Bcomp(bs),
                ParsedSub::Fuzzy(h, d) => SubSig::Fuzzy(h, d),
            };
            subs.push(sub);
        }
        self.ldbs.push(Ldb {
            name,
            target,
            expr,
            fires_on_empty,
            subs,
            file_size,
            entry_point,
            num_sections,
            container,
            intermediates,
            handler_type,
            icon_group,
            unofficial,
            bytecode: None,
        });
        Ok(())
    }

    /// Add bytecode program `program`'s trigger, the logical signature
    /// `line`. It is matched in the same sweep as every other signature, and
    /// never alerts: a scan hands its matches to the bytecode runtime.
    /// Returns whether it loaded; one that does not is not counted as a
    /// skipped signature, its program simply never runs.
    pub(crate) fn add_bytecode_trigger(&mut self, line: &str, program: u32) -> bool {
        let before = self.ldbs.len();
        if self.add_ldb_line(line, false).is_err() || self.ldbs.len() == before {
            return false;
        }
        self.ldbs[before].bytecode = Some(program);
        true
    }

    pub fn unsupported(&self) -> usize {
        self.unsupported
    }

    /// Why each skipped signature was skipped, most frequent first.
    ///
    /// `unsupported()` alone says *how many* signatures a database contributed
    /// that exav did not load, which satisfies "counted, never silently
    /// ignored", but is not actionable. This breaks the same total down by
    /// cause so a coverage gap can be attributed to a concrete missing feature
    /// rather than guessed at.
    pub fn unsupported_reasons(&self) -> Vec<(&str, usize)> {
        let mut v: Vec<(&str, usize)> = self
            .unsupported_by_reason
            .iter()
            .map(|(k, n)| (k.as_ref(), *n))
            .collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        v
    }

    /// Record `n` signatures another loader could not load, under `reason`.
    pub(crate) fn skip_unloadable(&mut self, reason: impl Into<Cow<'static, str>>, n: usize) {
        if n > 0 {
            self.unsupported += n;
            *self.unsupported_by_reason.entry(reason.into()).or_insert(0) += n;
        }
    }

    /// Record one skipped signature under `reason`.
    fn skip(&mut self, reason: &'static str) -> bool {
        self.unsupported += 1;
        *self.unsupported_by_reason.entry(reason.into()).or_insert(0) += 1;
        false
    }

    pub fn signature_count(&self) -> usize {
        self.bodies
            .iter()
            .filter(|b| matches!(b.owner, Owner::Ndb { .. }))
            .count()
            + self.ldbs.iter().filter(|l| l.bytecode.is_none()).count()
    }

    /// Every candidate anchor literal in the database, handed to `f` once per
    /// body that contains it. Bodies whose `elems` were dropped (a pure literal
    /// whose anchor IS the whole pattern) still contribute: their literal is in
    /// `anchor_buf`, and they are a large share of the set, so leaving them out
    /// would understate how common the commonest literals are.
    fn for_each_candidate_literal(
        bodies: &[Body],
        anchor_buf: &[u8],
        anchor_ranges: &[(u32, u32)],
        f: &mut dyn FnMut(&[u8]),
    ) {
        for (id, body) in bodies.iter().enumerate() {
            match &body.elems {
                Some(elems) => {
                    for e in elems {
                        if let Elem::Bytes(b) = e
                            && b.len() >= MIN_ANCHOR {
                                f(b);
                            }
                    }
                }
                None => {
                    let (s, l) = anchor_ranges[id];
                    f(&anchor_buf[s as usize..(s + l) as usize]);
                }
            }
        }
    }

    /// Re-choose every anchor now that the whole database is known.
    ///
    /// A body's anchor is picked while it is parsed, when the only thing
    /// available is the pattern itself, so the choice can only be structural
    /// (longest, most varied run). How *selective* a literal is depends on the
    /// rest of the set, which does not exist yet. This pass revisits the choice
    /// with that knowledge: see [`GramStats`].
    ///
    /// Cannot change what the engine matches. The anchor is a prefilter and
    /// verification re-checks the entire pattern whatever triggered it, so a
    /// different anchor changes only how often the check runs. Returns the
    /// statistics, which choose the windows the anchors are indexed by too.
    fn repick_anchors(&mut self) -> GramStats {
        let old_buf = std::mem::take(&mut self.anchor_buf);
        let old_ranges = std::mem::take(&mut self.anchor_ranges);
        let bodies = &mut self.bodies;
        let stats = GramStats::build_over(bodies.len(), |range, f| {
            Self::for_each_candidate_literal(&bodies[range.clone()], &old_buf, &old_ranges[range], f)
        });
        let mut buf = Vec::with_capacity(old_buf.len());
        let mut ranges = Vec::with_capacity(old_ranges.len());
        for (id, body) in bodies.iter_mut().enumerate() {
            let (s, l) = old_ranges[id];
            let old_anchor = &old_buf[s as usize..(s + l) as usize];
            // A pure literal has one candidate and it is already the anchor.
            let anchor: &[u8] = match &body.elems {
                None => old_anchor,
                Some(elems) => {
                    match parse::pick_anchor(
                        elems,
                        matches!(body.offset, Offset::Any),
                        Some(&stats),
                    ) {
                        // `pick_anchor` succeeded once with no statistics, so a
                        // `None` here would mean the scores changed which
                        // candidates are admissible at all. They cannot (the
                        // `MIN_ANCHOR` gate is on length), but keep the working
                        // anchor rather than drop a signature if it ever did.
                        Some(p) => match &elems[p.anchor_idx() as usize] {
                            Elem::Bytes(b) => {
                                body.prefix = p;
                                b
                            }
                            _ => old_anchor,
                        },
                        None => old_anchor,
                    }
                }
            };
            ranges.push((buf.len() as u32, anchor.len() as u32));
            buf.extend_from_slice(anchor);
        }
        self.anchor_buf = buf;
        self.anchor_ranges = ranges;
        stats
    }

    /// Build the engine.
    ///
    /// Anchors are partitioned by `(target, case)`: a scan then looks only for
    /// those of the partitions whose `target` matches the file type, so the
    /// per-body target check is implied by which partition a body lives in.
    /// Within a partition, identical anchors de-duplicate into one value that
    /// fans out to every body sharing it, and every partition's values are
    /// indexed together ([`Grams`]). A body its offset pins to a few places is
    /// in no partition ([`Pins`]).
    pub fn build(mut self) -> SigEngine {
        let (partitions, anchors, pins, stats) = self.partition();
        let index: Vec<IndexAnchor> = anchors
            .iter()
            .map(|(part, nocase, value, bytes)| IndexAnchor {
                part: *part,
                nocase: *nocase,
                value: *value,
                bytes,
            })
            .collect();
        let grams = Grams::build(&index, &stats);
        drop(stats);
        drop(index);
        drop(anchors);
        let (body_ldb, fires_empty) = ldb_indexes(self.bodies.len(), &self.ldbs);
        let fuzzy_ldbs = fuzzy_ldb_indices(&self.ldbs);
        let has_fuzzy = !fuzzy_ldbs.is_empty();
        let has_ooxml_container = any_ooxml_container(&self.ldbs);
        SigEngine {
            signatures: count_signatures(&self.bodies, &self.ldbs),
            partitions,
            grams,
            pins,
            bodies: self.bodies,
            ldbs: self.ldbs,
            unsupported: self.unsupported,
            body_ldb,
            fires_empty,
            has_fuzzy,
            fuzzy_ldbs,
            has_ooxml_container,
            reaches: std::sync::OnceLock::new(),
            pcres_checked: false,
        }
    }

    /// Choose the anchors, pin the bodies that can be, and partition the rest:
    /// the partitions, every value's anchor as `(partition, nocase, value,
    /// bytes)`, lowercased when case-insensitive, the pins, and the statistics
    /// the anchors were chosen by.
    #[allow(clippy::type_complexity)]
    fn partition(&mut self) -> (Vec<Partition>, Vec<(u32, bool, u32, Vec<u8>)>, Pins, GramStats) {
        let stats = self.repick_anchors();
        let anchor_buf = std::mem::take(&mut self.anchor_buf);
        let anchor_ranges = std::mem::take(&mut self.anchor_ranges);
        let anchor_of = |id: usize| {
            let (s, l) = anchor_ranges[id];
            &anchor_buf[s as usize..(s + l) as usize]
        };
        let (pins, pinned) = Pins::take(&mut self.bodies, |id| anchor_of(id).to_vec());
        // Case-sensitive anchors (the bulk) stay borrowed slices into
        // `anchor_buf`; case-insensitive anchors are stored lowercased (owned).
        let mut cs: std::collections::BTreeMap<u8, AnchorGroups<&[u8]>> =
            std::collections::BTreeMap::new();
        let mut ci: std::collections::BTreeMap<u8, AnchorGroups<Vec<u8>>> =
            std::collections::BTreeMap::new();
        for (id, b) in self.bodies.iter().enumerate() {
            if pinned[id] {
                continue;
            }
            let anchor = anchor_of(id);
            let b_target = b.target;
            if b.nocase {
                ci.entry(b_target)
                    .or_insert_with(AnchorGroups::new)
                    .add(anchor.to_ascii_lowercase(), id);
            } else {
                cs.entry(b_target)
                    .or_insert_with(AnchorGroups::new)
                    .add(anchor, id);
            }
        }
        let mut partitions = Vec::new();
        let mut anchors = Vec::new();
        let classes = cs
            .into_iter()
            .map(|(t, g)| (t, false, g.finish()))
            .chain(ci.into_iter().map(|(t, g)| (t, true, g.finish())));
        for (target, nocase, (groups, values)) in classes {
            let part = partitions.len() as u32;
            anchors.extend(values.into_iter().map(|(v, a)| (part, nocase, v, a)));
            partitions.push(Partition { target, nocase, groups });
        }
        (partitions, anchors, pins, stats)
    }
}

/// What [`AnchorGroups`] builds for one partition: the bodies behind every
/// value, and each value's anchor, for the [`Grams`] index.
type Built = (Groups, Vec<(u32, Vec<u8>)>);

/// Accumulates distinct anchors and the bodies that share each: each distinct
/// anchor is a value, whose group is those bodies. The key type `K` is a
/// borrowed slice for the (large) case-sensitive set and an owned `Vec<u8>` for
/// the lowercased case-insensitive set.
struct AnchorGroups<K> {
    index: std::collections::HashMap<K, u32>,
    patterns: Vec<K>,
    groups: Vec<Vec<usize>>,
}

impl<K: Eq + std::hash::Hash + Clone + AsRef<[u8]>> AnchorGroups<K> {
    fn new() -> Self {
        Self {
            index: std::collections::HashMap::new(),
            patterns: Vec::new(),
            groups: Vec::new(),
        }
    }

    fn add(&mut self, anchor: K, body: usize) {
        let g = match self.index.get(&anchor) {
            Some(&g) => g as usize,
            None => {
                let g = self.patterns.len();
                self.index.insert(anchor.clone(), g as u32);
                self.patterns.push(anchor);
                self.groups.push(Vec::new());
                g
            }
        };
        self.groups[g].push(body);
    }

    /// The groups, and each value's anchor.
    fn finish(self) -> Built {
        let anchors = self
            .patterns
            .iter()
            .zip(0u32..)
            .map(|(p, v)| (v, p.as_ref().to_vec()))
            .collect();
        (Groups::from_lists(self.groups), anchors)
    }
}

/// The anchors of the bodies sharing one `(target, case)` class, each a value
/// in the engine's [`Grams`]. `groups.get(value)` are the body ids that share
/// the anchor of `value`. A case-insensitive partition (`nocase`) matches the
/// object lowercased.
struct Partition {
    target: u8,
    nocase: bool,
    groups: Groups,
}

/// The body ids behind each value of an anchor, flat rather than one list
/// per value: one allocation, stored and loaded as a copy.
struct Groups {
    /// Value `v`'s bodies are `bodies[start[v]..start[v + 1]]`.
    start: Vec<u32>,
    bodies: Vec<u32>,
}

impl Groups {
    fn from_lists(lists: Vec<Vec<usize>>) -> Self {
        let mut start = Vec::with_capacity(lists.len() + 1);
        let mut bodies = Vec::with_capacity(lists.iter().map(Vec::len).sum());
        start.push(0);
        for list in lists {
            bodies.extend(list.into_iter().map(|b| b as u32));
            start.push(bodies.len() as u32);
        }
        Groups { start, bodies }
    }

    /// The bodies behind value `v`.
    fn get(&self, v: u32) -> &[u32] {
        let v = v as usize;
        &self.bodies[self.start[v] as usize..self.start[v + 1] as usize]
    }

    /// Whether `start` delimits `bodies`, and every body is below `n`.
    fn valid(&self, n: usize) -> bool {
        self.start.first() == Some(&0)
            && self.start.last().is_some_and(|&e| e as usize == self.bodies.len())
            && self.start.array_windows().all(|[a, b]| a <= b)
            && self.bodies.iter().all(|&b| (b as usize) < n)
    }
}

/// A compiled signature set: the anchors of every body, per `(target, case)`
/// partition, per-body verifiers, and logical-signature expressions.
pub struct SigEngine {
    /// One per `(target, case)` class. A scan looks only for the anchors of
    /// the partitions whose `target` matches the file type (`target_ok`), so
    /// the per-body target check is implied by which partition a body lives in.
    partitions: Vec<Partition>,
    /// The long anchors of every partition.
    grams: Grams,
    /// The bodies checked where their offset puts them, in no partition.
    pins: Pins,
    bodies: Vec<Body>,
    ldbs: Vec<Ldb>,
    pub unsupported: usize,
    /// [`Self::signature_count`], derived from `bodies` and `ldbs`.
    signatures: usize,
    /// For each body id, the index of the logical signature it belongs to (a
    /// subsignature body), or `u32::MAX` for `.ndb` bodies. Lets a scan evaluate
    /// only the logical sigs whose subsigs actually matched, instead of all of
    /// them (the dominant per-scan cost otherwise).
    body_ldb: Vec<u32>,
    /// Logical signatures whose expression is satisfied by an all-zero count
    /// vector (rare). These must be evaluated even when no subsignature matched.
    fires_empty: Vec<u32>,
    /// Whether any loaded logical sig has a `fuzzy_img#` subsig. When false (the
    /// common case), the per-scan image perceptual hash is never computed.
    /// Derived from `ldbs` (recomputed after a database load).
    has_fuzzy: bool,
    /// Indices of logical sigs containing a `fuzzy_img#` subsig. Such sigs may
    /// have no AC-anchored body subsig (nothing "touches" them), so they must be
    /// evaluated for image inputs regardless of which bodies matched. Empty in
    /// the common case. Derived from `ldbs`.
    fuzzy_ldbs: Vec<u32>,
    /// Whether any loaded logical sig carries a `Container:CL_TYPE_OOXML_*`
    /// constraint. When false, container scans can skip the OOXML sub-type probe
    /// (a leading-prefix read) entirely: nothing depends on the distinction.
    /// Derived from `ldbs` (recomputed after a database load).
    has_ooxml_container: bool,
    /// Per body, how many bytes around an anchor hit verifying it can read
    /// ([`reach`]'s `back + fwd`; `u32::MAX` when more than that or not
    /// bounded). Worked out the first time an object read through a cache is
    /// swept.
    reaches: std::sync::OnceLock<Vec<u32>>,
    /// Whether `unsupported` already counts the PCRE signatures no engine
    /// builds: true for an engine read from a database, which was written
    /// with them counted. Not stored.
    pcres_checked: bool,
}

/// Whether any logical signature is scoped to an OOXML container sub-type.
fn any_ooxml_container(ldbs: &[Ldb]) -> bool {
    ldbs.iter().any(|l| {
        matches!(
            l.container,
            ContainerReq::Inside(ClType::OoxmlWord | ClType::OoxmlXl | ClType::OoxmlPpt)
        )
    })
}

/// Hamming distance between two 64-bit perceptual hashes: the number of differing
/// bits (popcount of the XOR). Used to match a `fuzzy_img#<hash>#<dist>` subsig
/// against a scanned image within its distance tolerance.
fn hamming64(a: &[u8; 8], b: &[u8; 8]) -> u32 {
    (u64::from_le_bytes(*a) ^ u64::from_le_bytes(*b)).count_ones()
}

/// Indices of logical signatures carrying a `fuzzy_img#` subsignature.
fn fuzzy_ldb_indices(ldbs: &[Ldb]) -> Vec<u32> {
    ldbs.iter()
        .enumerate()
        .filter(|(_, l)| l.subs.iter().any(|s| matches!(s, SubSig::Fuzzy(..))))
        .map(|(i, _)| i as u32)
        .collect()
}

/// The `.ndb` bodies and the logical signatures that are not bytecode triggers.
fn count_signatures(bodies: &[Body], ldbs: &[Ldb]) -> usize {
    bodies
        .iter()
        .filter(|b| matches!(b.owner, Owner::Ndb { .. }))
        .count()
        + ldbs.iter().filter(|l| l.bytecode.is_none()).count()
}

/// Build the `body_ldb` reverse index and the `fires_empty` list from the parsed
/// logical signatures. Derived data (recomputed after a database load), so the
/// on-disk database format is unaffected.
fn ldb_indexes(n_bodies: usize, ldbs: &[Ldb]) -> (Vec<u32>, Vec<u32>) {
    let mut body_ldb = vec![u32::MAX; n_bodies];
    let mut fires_empty = Vec::new();
    for (li, ldb) in ldbs.iter().enumerate() {
        if ldb.fires_on_empty {
            fires_empty.push(li as u32);
        }
        for sub in &ldb.subs {
            if let SubSig::Bodies(ids) = sub {
                for &bid in ids {
                    if bid < n_bodies {
                        body_ldb[bid] = li as u32;
                    }
                }
            }
        }
    }
    (body_ldb, fires_empty)
}

impl SigEngine {
    pub fn is_empty(&self) -> bool {
        self.bodies.is_empty()
    }

    /// Per partition, whether a scan of file type `ft` looks for its anchors:
    /// those whose `target` matches (`target_ok`). A `Target:5` (graphics)
    /// partition is normally skipped, since exav doesn't model graphics as a
    /// `FileType`; but when the object IS an image its signatures apply (an
    /// image-scoped logical signature, e.g. a `Win.Phishing.*` raw-image sig,
    /// needs its subsignature anchors to match to become a candidate).
    fn active(&self, ft: FileType, is_image: bool) -> Vec<bool> {
        self.partitions
            .iter()
            .map(|p| target_ok(p.target, ft) || (p.target == 5 && is_image))
            .collect()
    }

    /// How far around an anchor hit verifying each body can read, in bytes,
    /// `u32::MAX` for a body that reads further than that or without bound.
    fn reaches(&self) -> &[u32] {
        self.reaches.get_or_init(|| {
            self.bodies
                .iter()
                .map(|b| {
                    reach(b).map_or(u32::MAX, |(back, fwd)| {
                        back.saturating_add(fwd).min(u32::MAX as usize - 1) as u32
                    })
                })
                .collect()
        })
    }

    /// The bodies behind value `value` of partition `pidx`; past the last
    /// partition, where the pinned bodies' candidates are, body `value`.
    fn group<'a>(&'a self, pidx: usize, value: &'a u32) -> &'a [u32] {
        match self.partitions.get(pidx) {
            Some(p) => p.groups.get(*value),
            None => std::slice::from_ref(value),
        }
    }

    /// Whether any active partition for `ft` is case-insensitive, that is,
    /// whether verification may read the object lowercased.
    fn needs_lower(&self, ft: FileType, is_image: bool) -> bool {
        self.pins.any_nocase()
            || self
                .partitions
                .iter()
                .zip(self.active(ft, is_image))
                .any(|(p, on)| on && p.nocase)
    }

    /// Every anchor hit a scan of `buf` as file type `ft` finds, handed to `f`
    /// as [`sweep`] does, the partition as the id.
    fn each_hit(&self, buf: &[u8], ft: FileType, f: &mut impl FnMut(usize, u32, usize, usize, usize) -> bool) {
        let active = self.active(ft, looks_like_image(buf, WholeLimits::NONE.all_image_formats));
        sweep(&self.grams, &active, &buf, f);
    }

    /// The logical signatures with a PCRE subsignature that neither the linear
    /// nor the backtracking engine builds ("PCRE: no engine builds the
    /// pattern"), each counted once. A scan that reaches one is incomplete.
    /// Each pattern the linear engine refuses is built once and dropped, so
    /// this is done when a database is written, not at load. Zero for an engine
    /// read from a database, which was written with them counted.
    fn unbuildable_pcre_sigs(&self) -> usize {
        if self.pcres_checked {
            return 0;
        }
        self.ldbs
            .iter()
            .filter(|l| l.subs.iter().any(|s| matches!(s, SubSig::Pcre(p) if !p.builds())))
            .count()
    }

    /// Serialize to the on-disk database: the index and the tables as binary
    /// blobs, the bodies and logical signatures as MessagePack.
    pub(crate) fn write_cache<W: std::io::Write>(&self, mut w: W) -> std::io::Result<()> {
        use crate::database::{enc, enc_bytes, enc_u32s, to_vec_indexed};
        // The bodies and logical signatures first, each encoded whole into a
        // blob: a load decodes them on threads of their own while it reads the
        // index behind them.
        enc_bytes(&to_vec_indexed(&self.bodies)?, &mut w)?;
        enc_bytes(&to_vec_indexed(&self.ldbs)?, &mut w)?;
        // Each partition: target, nocase, then its groups as binary blobs.
        enc(&(self.partitions.len() as u32), &mut w)?;
        for p in &self.partitions {
            enc(&p.target, &mut w)?;
            enc(&p.nocase, &mut w)?;
            enc_u32s(&p.groups.start, &mut w)?;
            enc_u32s(&p.groups.bodies, &mut w)?;
        }
        self.grams.write(&mut w)?;
        enc_bytes(&to_vec_indexed(&self.pins)?, &mut w)?;
        enc(&(self.unsupported + self.unbuildable_pcre_sigs()), &mut w)?;
        // What the build derived from those, stored so a load does not redo it.
        enc_u32s(&self.body_ldb, &mut w)?;
        enc_u32s(&self.fires_empty, &mut w)?;
        enc_u32s(&self.fuzzy_ldbs, &mut w)?;
        enc(&self.has_ooxml_container, &mut w)?;
        Ok(())
    }

    /// Reverse of [`write_cache`]. The bytes come from a database file this
    /// build wrote and validated (magic + version); the index checks its own
    /// tables as it reads them.
    ///
    /// `after` reads what follows the engine in `r`, on this thread while the
    /// bodies and logical signatures decode on others.
    pub(crate) fn read_cache<R: crate::database::PayloadRead, T>(
        mut r: R,
        after: impl FnOnce(&mut R) -> std::io::Result<T>,
    ) -> std::io::Result<(Self, T)> {
        use crate::database::{alongside, dec, dec_bytes, dec_u32s};
        let corrupt = |what: &str| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("corrupt signature database ({what})"),
            )
        };
        let (bodies, ldbs) = (dec_bytes(&mut r)?, dec_bytes(&mut r)?);
        // Each owns its bytes, so that they are freed when it is done.
        let decode_bodies = move || rmp_serde::from_slice::<Vec<Body>>(&bodies).map_err(std::io::Error::other);
        let decode_ldbs = move || rmp_serde::from_slice::<Vec<Ldb>>(&ldbs).map_err(std::io::Error::other);
        let read_parts = |mut r: &mut R| -> std::io::Result<(Vec<Partition>, Grams)> {
            let n_parts: u32 = dec(&mut r)?;
            // Not sized from `n_parts`: the checksum is checked after this
            // is read, and a damaged count would ask for gigabytes.
            let mut parts = Vec::new();
            for _ in 0..n_parts {
                let target: u8 = dec(&mut r)?;
                let nocase: bool = dec(&mut r)?;
                let groups = Groups {
                    start: dec_u32s(&mut r)?,
                    bodies: dec_u32s(&mut r)?,
                };
                parts.push(Partition { target, nocase, groups });
            }
            let values: Vec<usize> = parts.iter().map(|p| p.groups.start.len().saturating_sub(1)).collect();
            let grams = Grams::read(&mut r, &values)?;
            Ok((parts, grams))
        };
        let read_rest = move || {
            let (parts, grams) = read_parts(&mut r)?;
            let pins: Pins = rmp_serde::from_slice(&dec_bytes(&mut r)?).map_err(std::io::Error::other)?;
            let unsupported = dec(&mut r)?;
            let body_ldb = dec_u32s(&mut r)?;
            let fires_empty = dec_u32s(&mut r)?;
            let fuzzy_ldbs = dec_u32s(&mut r)?;
            let has_ooxml_container = dec(&mut r)?;
            let after = after(&mut r)?;
            std::io::Result::Ok((parts, grams, pins, unsupported, body_ldb, fires_empty, fuzzy_ldbs, has_ooxml_container, after))
        };
        // Three threads where there are: the bodies and the logical signatures
        // decode while this one reads the rest.
        let ((bodies, ldbs), rest) = alongside(|| alongside(decode_bodies, decode_ldbs), read_rest);
        let (bodies, ldbs) = (bodies?, ldbs?);
        let (parts, grams, pins, unsupported, body_ldb, fires_empty, fuzzy_ldbs, has_ooxml_container, after) = rest?;
        let pins = pins.load(&bodies).ok_or_else(|| corrupt("pinned bodies"))?;
        let n_ldbs = ldbs.len();
        if parts.iter().any(|p| !p.groups.valid(bodies.len()))
            || body_ldb.len() != bodies.len()
            || body_ldb.iter().any(|&l| l != u32::MAX && l as usize >= n_ldbs)
            || fires_empty.iter().chain(&fuzzy_ldbs).any(|&l| l as usize >= n_ldbs)
        {
            return Err(corrupt("indexes"));
        }
        let partitions = parts;
        let has_fuzzy = !fuzzy_ldbs.is_empty();
        let engine = SigEngine {
            signatures: count_signatures(&bodies, &ldbs),
            partitions,
            grams,
            pins,
            bodies,
            ldbs,
            unsupported,
            body_ldb,
            fires_empty,
            has_fuzzy,
            fuzzy_ldbs,
            has_ooxml_container,
            reaches: std::sync::OnceLock::new(),
            pcres_checked: true,
        };
        Ok((engine, after))
    }

    /// Number of loaded signatures (ndb bodies + logical signatures).
    pub fn signature_count(&self) -> usize {
        self.signatures
    }

    /// Whether any loaded logical sig is scoped to an OOXML container sub-type
    /// (`Container:CL_TYPE_OOXML_*`). When false, a container scan can skip the
    /// OOXML sub-type probe (a leading-prefix read) with no loss of coverage.
    pub fn has_ooxml_container_sigs(&self) -> bool {
        self.has_ooxml_container
    }

    /// Number of loaded logical sigs carrying a `fuzzy_img#` subsig (diagnostic).
    pub fn fuzzy_sig_count(&self) -> usize {
        self.fuzzy_ldbs.len()
    }

    /// Scan an in-memory buffer of the given type. Returns the first matching
    /// signature's clean name, the match offset, and whether the matched
    /// signature came from an unofficial database (the report layer appends
    /// `.UNOFFICIAL` in compat mode).
    pub fn scan(&self, buf: &[u8], ft: FileType) -> Option<(String, u64, bool)> {
        self.scan_with_layout(buf, ft, None, None)
    }

    /// Describe a body's compiled pattern with its literal bytes spelled out
    /// (diagnostic). [`describe_body`] reports literal *lengths*, which cannot
    /// answer "is a rarer literal available to anchor on instead?"; this can.
    pub fn describe_body_literals(&self, bid: usize) -> String {
        let b = &self.bodies[bid];
        let Some(elems) = &b.elems else {
            return "<literal-only: the anchor IS the whole body>".to_string();
        };
        elems
            .iter()
            .map(|x| match x {
                Elem::Bytes(v) => format!("{:?}", String::from_utf8_lossy(v)),
                Elem::AnyByte => "?".to_string(),
                Elem::HiNibble(_) | Elem::LoNibble(_) => "n".to_string(),
                Elem::Gap { min, max } => format!("G{{{min},{max:?}}}"),
                Elem::Edge { .. } => "E".to_string(),
                Elem::Alt { opts, neg } => {
                    format!("A{}{}", if *neg { "!" } else { "" }, opts.len())
                }
                Elem::AltMasked { opts } => format!("Am{}", opts.len()),
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Describe a body's compiled pattern (diagnostic).
    pub fn describe_body(&self, bid: usize) -> String {
        let b = &self.bodies[bid];
        let owner = match &b.owner {
            Owner::Ndb { name, .. } => name.clone(),
            Owner::LdbSub => "<ldbsub>".to_string(),
        };
        let elems = match &b.elems {
            None => "<literal-only>".to_string(),
            Some(e) => e
                .iter()
                .map(|x| match x {
                    Elem::Bytes(b) => format!("B{}", b.len()),
                    Elem::AnyByte => "?".to_string(),
                    Elem::HiNibble(_) | Elem::LoNibble(_) => "n".to_string(),
                    Elem::Gap { min, max } => format!("G{{{},{:?}}}", min, max),
                    Elem::Edge { .. } => "E".to_string(),
                    Elem::Alt { opts, neg } => {
                        format!("A{}{}", if *neg { "!" } else { "" }, opts.len())
                    }
                    Elem::AltMasked { opts } => format!("Am{}", opts.len()),
                })
                .collect::<Vec<_>>()
                .join(" "),
        };
        format!("{owner} :: {elems}")
    }

    /// Slowest token verify seen by the last `scan_diag` (microseconds, bid).
    pub fn diag_slowest(&self) -> (u64, usize) {
        DIAG_SLOW.with(|c| c.get())
    }

    /// Diagnostic census of the loaded bodies' prefix kinds, and (for the
    /// `Prefix::Internal` bodies, the only ones that still reach the
    /// backtracking `match_backward`) the shape of the pre-anchor context that
    /// walk has to cross. Used to size the remaining backtracking surface.
    ///
    /// Returns `(literal_only, fixed, floating, internal, internal_with_var_gap,
    /// max_pre_anchor_toks, worst_pre_anchor_product)`, where the product is the
    /// number of gap-length combinations the backward walk could enumerate for
    /// that body (`usize::MAX` when a pre-anchor gap is unbounded).
    pub fn diag_prefix_census(&self) -> [u64; 7] {
        let (mut lit, mut fixed, mut floating, mut internal, mut int_var) = (0, 0, 0, 0, 0);
        let (mut max_toks, mut worst_product) = (0u64, 0u64);
        for b in &self.bodies {
            let Some(elems) = &b.elems else {
                lit += 1;
                continue;
            };
            match b.prefix {
                Prefix::Fixed { .. } => fixed += 1,
                Prefix::Floating { .. } => floating += 1,
                Prefix::Internal { anchor_idx } => {
                    internal += 1;
                    let pre = &elems[..anchor_idx as usize];
                    max_toks = max_toks.max(pre.len() as u64);
                    let mut product = 1u64;
                    let mut has_var = false;
                    for e in pre {
                        match e {
                            Elem::Gap { min, max } => match max {
                                Some(m) if m > min => {
                                    has_var = true;
                                    product = product.saturating_mul((m - min + 1) as u64);
                                }
                                None => {
                                    has_var = true;
                                    product = u64::MAX;
                                }
                                _ => {}
                            },
                            Elem::Alt { opts, neg: false } if opts.len() > 1 => {
                                product = product.saturating_mul(opts.len() as u64);
                            }
                            _ => {}
                        }
                    }
                    if has_var {
                        int_var += 1;
                    }
                    worst_product = worst_product.max(product);
                }
            }
        }
        [
            lit,
            fixed,
            floating,
            internal,
            int_var,
            max_toks,
            worst_product,
        ]
    }

    /// Diagnostic breakdown of one scan's match work (no early return), for
    /// performance analysis: per-pass anchor hits, fan-out, and the verify
    /// split. `(cs_hits, ci_hits, fanout, target_reject, literal, token, ok)`.
    pub fn scan_diag(&self, buf: &[u8], ft: FileType, layout: Option<&PeLayout>) -> [u64; 7] {
        DIAG_SLOW.with(|c| c.set((0, 0)));
        let lower = if self.needs_lower(ft, looks_like_image(buf, WholeLimits::NONE.all_image_formats)) {
            buf.to_ascii_lowercase()
        } else {
            Vec::new()
        };
        let (mut cs_hits, mut ci_hits, mut fanout) = (0u64, 0u64, 0u64);
        // Partition membership implies the target match, so there is no per-body
        // target rejection any more; `treject` stays 0 (kept for the stable
        // tuple shape).
        let treject = 0u64;
        let (mut lit, mut tok, mut ok) = (0u64, 0u64, 0u64);
        let mut budget = matcher_bounds(buf.len() as u64, WholeLimits::NONE.matcher_steps).0;
        let mut occ = OccCache::new();
        self.each_hit(buf, ft, &mut |pidx, value, start, _, count| {
            let p = &self.partitions[pidx];
            for s in start..start + count {
                if p.nocase {
                    ci_hits += 1;
                } else {
                    cs_hits += 1;
                }
                let group = p.groups.get(value);
                fanout += group.len() as u64;
                for &bid in group {
                    let body = &self.bodies[bid as usize];
                    if body.elems.is_none() {
                        lit += 1;
                    } else {
                        tok += 1;
                    }
                    let t = std::time::Instant::now();
                    if verify(body, buf, s, layout, &lower[..], &mut budget, &mut occ).is_some() {
                        ok += 1;
                    }
                    let us = t.elapsed().as_micros() as u64;
                    if us > DIAG_SLOW.with(|c| c.get().0) {
                        DIAG_SLOW.with(|c| c.set((us, bid as usize)));
                    }
                }
            }
            true
        });
        [cs_hits, ci_hits, fanout, treject, lit, tok, ok]
    }

    /// Per-anchor-length fan-out histogram for one scan (diagnostic). Returns,
    /// indexed by anchor byte length (0..=15, last bucket = >=15), a tuple of
    /// (anchor_hits, total_fanout). Lets us see which anchor lengths drive the
    /// verify explosion on dense content.
    pub fn scan_diag_hist(&self, buf: &[u8], ft: FileType) -> Vec<(u64, u64)> {
        let mut hist = vec![(0u64, 0u64); 16];
        self.each_hit(buf, ft, &mut |pidx, value, _, len, count| {
            let g = self.partitions[pidx].groups.get(value).len() as u64;
            hist[len.min(15)].0 += count as u64;
            hist[len.min(15)].1 += g * count as u64;
            true
        });
        hist
    }

    /// Fixed literal-byte constraints of a body relative to its anchor start,
    /// reachable without crossing a variable-width element. `(rel_offset, byte)`.
    /// Used to evaluate secondary discriminators for over-large anchor groups.
    fn body_constraints(&self, bid: usize, out: &mut Vec<(i32, u8)>) {
        out.clear();
        let body = &self.bodies[bid];
        let Some(elems) = &body.elems else { return };
        let (start_idx, mut off) = match body.prefix {
            Prefix::Fixed { len, .. } => (0usize, -(len as i32)),
            Prefix::Floating { anchor_idx } | Prefix::Internal { anchor_idx } => {
                (anchor_idx as usize, 0i32)
            }
        };
        for e in &elems[start_idx..] {
            match e {
                Elem::Bytes(b) => {
                    for (j, &x) in b.iter().enumerate() {
                        out.push((off + j as i32, x));
                    }
                    off += b.len() as i32;
                }
                other => match other.width() {
                    Some(w) => off += w as i32,
                    None => break,
                },
            }
        }
    }

    /// Diagnostic: for one scan, the groups that contribute the most fan-out,
    /// each with its discriminability: the best single secondary byte offset and
    /// the fraction of bodies it constrains. Prints nothing; returns rows of
    /// `(anchor_len, group_size, hits, fanout_contrib, best_off, coverage_pct)`.
    pub fn scan_diag_groups(
        &self,
        buf: &[u8],
        ft: FileType,
    ) -> Vec<(usize, usize, u64, u64, i32, u32)> {
        // Count hits per group value (case-sensitive partitions only: they
        // dominate), keyed by `(partition index, value)`.
        let mut hits: std::collections::HashMap<(usize, u32), (u64, usize)> =
            std::collections::HashMap::new();
        self.each_hit(buf, ft, &mut |pidx, value, _, len, count| {
            if !self.partitions[pidx].nocase {
                hits.entry((pidx, value)).or_insert((0, len)).0 += count as u64;
            }
            true
        });
        let mut rows: Vec<(usize, usize, u64, u64, i32, u32)> = Vec::new();
        let mut cons = Vec::new();
        for ((pidx, val), (h, anchor_len)) in hits {
            let group = self.partitions[pidx].groups.get(val);
            let gsize = group.len();
            let fanout = h * gsize as u64;
            if fanout < 50_000 {
                continue;
            }
            // Best secondary discriminator: the relative offset (OUTSIDE the
            // anchor, which is identical across the group) whose byte-value split
            // minimizes the worst-case bucket = unconstrained + largest value
            // bucket. Lower max-bucket = more fan-out eliminated.
            // off -> (byte -> count), and per-off unconstrained count.
            let mut buckets: std::collections::HashMap<i32, [u32; 256]> =
                std::collections::HashMap::new();
            let mut constrained: std::collections::HashMap<i32, u32> =
                std::collections::HashMap::new();
            for &bid in group {
                self.body_constraints(bid as usize, &mut cons);
                let mut seen_off: std::collections::HashSet<i32> = std::collections::HashSet::new();
                for &(o, b) in &cons {
                    if o >= 0 && (o as usize) < anchor_len {
                        continue; // inside the shared anchor: no discrimination
                    }
                    if seen_off.insert(o) {
                        buckets.entry(o).or_insert([0; 256])[b as usize] += 1;
                        *constrained.entry(o).or_insert(0) += 1;
                    }
                }
            }
            let mut best_off = 0i32;
            let mut best_maxbucket = gsize as u32; // no discriminator => whole group
            for (&o, bk) in &buckets {
                let unconstrained = gsize as u32 - constrained[&o];
                let maxval = *bk.iter().max().unwrap();
                let mb = unconstrained + maxval;
                if mb < best_maxbucket {
                    best_maxbucket = mb;
                    best_off = o;
                }
            }
            // Report the worst-case post-discrimination group size as "coverage".
            rows.push((anchor_len, gsize, h, fanout, best_off, best_maxbucket));
        }
        rows.sort_by_key(|r| std::cmp::Reverse(r.3));
        rows.truncate(20);
        rows
    }

    /// Diagnostic: what an anchor-presence gate on logical signatures could
    /// prune. Returns `(fanout, prunable_fanout, ldbs_touched, ldbs_prunable)`.
    ///
    /// A body subsignature is only worth verifying if its logical signature can
    /// still fire; when a sibling subsig the expression requires has no anchor
    /// hit anywhere in the buffer, its count is certainly 0 and the whole lsig
    /// is dead. `prunable_fanout` is how many of the `(hit, body)` verifies that
    /// would remove: the ceiling on what such a gate can save, before paying
    /// for whatever pass computes it.
    pub fn scan_diag_gate(&self, buf: &[u8], ft: FileType) -> (u64, u64, usize, usize) {
        // Pass 1: which bodies have an anchor hit anywhere, and the hits.
        let mut hit = vec![false; self.bodies.len()];
        let mut hits = Vec::new();
        self.each_hit(buf, ft, &mut |pidx, value, _, _, count| {
            for &bid in self.partitions[pidx].groups.get(value) {
                hit[bid as usize] = true;
            }
            hits.push((pidx, value, count));
            true
        });
        // Which logical sigs are still satisfiable given that.
        let mut alive: std::collections::HashMap<u32, bool> = std::collections::HashMap::new();
        for (bid, &h) in hit.iter().enumerate() {
            if !h {
                continue;
            }
            let li = self.body_ldb[bid];
            if li == u32::MAX {
                continue;
            }
            alive.entry(li).or_insert_with(|| {
                let ldb = &self.ldbs[li as usize];
                let absent = |i: usize| match ldb.subs.get(i) {
                    // Only body subsigs are decided by anchor presence; a
                    // PCRE/bcomp/fuzzy subsig has no anchor, so it is never
                    // "certainly absent" and must stay free.
                    Some(SubSig::Bodies(ids)) => !ids.iter().any(|&b| hit[b]),
                    _ => false,
                };
                ldb.expr.can_be_true_absent(&absent)
            });
        }
        // Pass 2: count the fan-out a gate would skip.
        let (mut fanout, mut prunable) = (0u64, 0u64);
        for (pidx, value, count) in hits {
            for &bid in self.partitions[pidx].groups.get(value) {
                fanout += count as u64;
                let li = self.body_ldb[bid as usize];
                if li != u32::MAX && !alive.get(&li).copied().unwrap_or(true) {
                    prunable += count as u64;
                }
            }
        }
        let dead = alive.values().filter(|&&a| !a).count();
        (fanout, prunable, alive.len(), dead)
    }

    /// Diagnostic: total anchor hits, running the anchor search and nothing
    /// else. Isolates that pass from the verification that follows it, which is
    /// what says whether a scheme that trades an extra pass for fewer verifies
    /// can pay for itself.
    pub fn scan_diag_hits(&self, buf: &[u8], ft: FileType) -> u64 {
        let mut n = 0u64;
        self.each_hit(buf, ft, &mut |_, _, _, _, count| {
            n += count as u64;
            true
        });
        n
    }

    /// Diagnostic: the anchors that hit most in one scan, as `(anchor bytes,
    /// hits, group size)`, most fan-out first. `scan_diag_groups` reports an
    /// anchor's *length*; this reports its *bytes*, which is what shows whether
    /// a bad prefilter is bad because it is short or because it is ubiquitous in
    /// real content (`http`, `www.`) despite scoring well on byte variety.
    pub fn scan_diag_anchors(
        &self,
        buf: &[u8],
        ft: FileType,
    ) -> Vec<(Vec<u8>, u64, usize, Vec<usize>)> {
        let mut hits: std::collections::HashMap<(usize, u32), (u64, Vec<u8>)> =
            std::collections::HashMap::new();
        self.each_hit(buf, ft, &mut |pidx, value, start, len, count| {
            let e = hits
                .entry((pidx, value))
                .or_insert_with(|| (0, buf[start..start + len].to_vec()));
            e.0 += count as u64;
            true
        });
        let mut rows: Vec<(Vec<u8>, u64, usize, Vec<usize>)> = hits
            .into_iter()
            .map(|((pidx, val), (h, bytes))| {
                let g = self.partitions[pidx].groups.get(val);
                (bytes, h, g.len(), g.iter().take(4).map(|&b| b as usize).collect())
            })
            .collect();
        rows.sort_by_key(|(_, h, g, _)| std::cmp::Reverse(h * *g as u64));
        rows.truncate(25);
        rows
    }

    /// The scanned object's 64-bit image perceptual hash, computed once per scan
    /// and only when a `fuzzy_img#` subsig is loaded and the bytes look like an
    /// image (so non-image scans pay nothing). Used by `SubSig::Fuzzy`.
    fn maybe_img_hash(&self, buf: &dyn ByteSource, limits: WholeLimits) -> Option<[u8; 8]> {
        if !self.has_fuzzy {
            return None;
        }
        image_hash(buf, limits)
    }

    /// Logical sigs worth evaluating for this scan: those whose subsig bodies
    /// matched, plus the always-on `fires_empty` set, plus (when the object is
    /// an image, `include_fuzzy`) the `fuzzy_img#` sigs (which have no body to
    /// touch them).
    fn candidate_ldbs(&self, touched: &[usize], include_fuzzy: bool) -> Vec<u32> {
        let mut cand: Vec<u32> =
            Vec::with_capacity(touched.len() + self.fires_empty.len() + self.fuzzy_ldbs.len());
        for &b in touched {
            let l = self.body_ldb[b];
            if l != u32::MAX {
                cand.push(l);
            }
        }
        cand.extend_from_slice(&self.fires_empty);
        if include_fuzzy {
            cand.extend_from_slice(&self.fuzzy_ldbs);
        }
        cand.sort_unstable();
        cand.dedup();
        cand
    }

        /// Which logical signatures can still fire, indexed by ldb id, given the
        /// anchor `hits` of a whole sweep, which stand for `total` hits, and the
        /// `(partition, value)` of the anchors of the hits verified before they
        /// were buffered. `None` when gating is not worth setting up.
        ///
        /// A body subsignature is only worth verifying while its logical
        /// signature is still satisfiable. When a subsig the expression requires
        /// has no anchor hit anywhere in the buffer its count is certainly zero,
        /// which can kill the whole signature, and with it every verify its
        /// other subsigs would have drawn. On a spreadsheet relationships part
        /// that is 86% of the fan-out; on the sheet itself, all of it.
        ///
        /// FN-safe: [`Node::can_be_true_absent`] only reports "impossible" when
        /// no assignment of the free subsigs satisfies the expression, and a
        /// subsig with no anchor (PCRE/bcomp/fuzzy) is never treated as absent.
        fn ldb_alive(&self, hits: &[SweepHit], earlier: &[(u32, u32)], total: u64) -> Option<Vec<bool>> {
            if self.ldbs.is_empty() || total < gate_min_hits() as u64 {
                return None;
            }
            let mut hit_body = vec![false; self.bodies.len()];
            let anchors = hits.iter().map(|h| (h.pidx, h.value)).chain(earlier.iter().copied());
            for (pidx, value) in anchors {
                for &bid in self.group(pidx as usize, &value) {
                    hit_body[bid as usize] = true;
                }
            }
            let mut alive = vec![true; self.ldbs.len()];
            let mut seen = vec![false; self.ldbs.len()];
            for (bid, &h) in hit_body.iter().enumerate() {
                if !h {
                    continue;
                }
                let li = self.body_ldb[bid];
                if li == u32::MAX || seen[li as usize] {
                    continue;
                }
                seen[li as usize] = true;
                let ldb = &self.ldbs[li as usize];
                let absent = |i: usize| match ldb.subs.get(i) {
                    // Only body subsigs are decided by anchor presence; one
                    // without an anchor must stay free, never "absent".
                    Some(SubSig::Bodies(ids)) => !ids.iter().any(|&b| hit_body[b]),
                    _ => false,
                };
                alive[li as usize] = ldb.expr.can_be_true_absent(&absent);
            }
            Some(alive)
        }

        /// Verify every body reachable from this scan's anchor hits, calling
        /// `on_match` for each one that matches. Stops as soon as `on_match`
        /// returns `Break`.
        ///
        /// The one place the anchor sweep, the repeated-anchor cap, the step
        /// pools and the logical-signature gate are applied, so the first-match,
        /// all-match and logical-offset scans cannot drift apart.
        ///
        /// Held in memory, an object's hits are buffered rather than verified
        /// as they come, so the logical-signature gate ([`Self::ldb_alive`])
        /// can run between the sweep and verification: it needs to know which
        /// anchors hit anywhere in the object, which only the whole sweep
        /// settles, and sweeping twice costs more than the verification it
        /// saves. Past [`max_buffered_hits`] entries, the buffered hits are
        /// verified ungated and the rest as they come: memory stays bounded,
        /// and the object is still swept once.
        ///
        /// Read through a cache, an object is verified as it is swept, until
        /// [`GATE_MIN_HITS`] hits have been (a gate cannot save what it would
        /// have to buffer that many hits to find): what a verification reads
        /// around its hit is held then, and verifying after the sweep would
        /// read each block with a hit again. A body that reads further than
        /// `near` around its hit is set aside, so a search of the rest of the
        /// object does not evict what the sweep reads next, and verified after
        /// the sweep, in the order of its hits; the tokens it looks for are
        /// searched as the sweep goes by ([`Ahead`]).
        #[allow(clippy::too_many_arguments)]
        fn walk_candidates<B: ByteSource + ?Sized>(
            &self,
            buf: &B,
            ft: FileType,
            is_image: bool,
            layout: Option<&PeLayout>,
            lower: &dyn ByteSource,
            tap: Option<&mut Fed>,
            limits: WholeLimits,
            on_match: &mut OnMatch<'_>,
        ) {
            let streamed = buf.as_slice().is_none();
            let (pool, group_cap) = matcher_bounds(buf.len() as u64, limits.matcher_steps);
            let far = streamed.then(|| {
                let room = limits.deferred_bytes / std::mem::size_of::<Deferred>();
                (self.reaches(), limits.near_reach, room)
            });
            // Shared by the hits the sweep finds and the windows it passes,
            // which come one at a time.
            let v = RefCell::new(Verifier {
                eng: self,
                buf,
                layout,
                lower,
                budget: pool,
                occ: if streamed { OccCache::for_stream() } else { OccCache::new() }.with_reach(limits.reach),
                group_cost: GroupCost::new(group_cap),
                on_match,
                far,
                deferred: Vec::new(),
                ahead: Ahead::new(far.map_or(0, |f| f.2), buf.len()),
                noted: Default::default(),
                slot: 0,
                stopped_at: None,
            });
            let cap = max_buffered_hits();
            // Nothing to gate without logical signatures.
            let mut hits = match (self.ldbs.is_empty(), streamed) {
                (true, _) => Hits::Direct,
                (false, true) => Hits::Inline,
                (false, false) => Hits::Buffered(Vec::new()),
            };
            // What the hits verified before buffering began were of, which the
            // gate has to know too, and how many there were.
            let mut earlier: Vec<(u32, u32)> = Vec::new();
            let mut total = 0u64;
            let mut take = |pidx: usize, value: u32, start: usize, count: usize| {
                match &mut hits {
                    Hits::Buffered(buffered) => {
                        if buffered.len() + count.div_ceil(SweepHit::MAX_COUNT) <= cap {
                            SweepHit::push(buffered, pidx, value, start, count);
                            total += count as u64;
                            // Verified after the sweep, if the gate lets it
                            // be: what it looks for is searched as the sweep
                            // goes by.
                            v.borrow_mut().note_ahead(pidx, value, start, count);
                            return true;
                        }
                        let full = std::mem::take(buffered);
                        hits = Hits::Direct;
                        if v.borrow_mut().replay(&full, None) {
                            return false;
                        }
                    }
                    Hits::Inline => {
                        earlier.push((pidx as u32, value));
                        total += count as u64;
                        if total >= gate_min_hits() as u64 {
                            hits = Hits::Buffered(Vec::new());
                        }
                    }
                    Hits::Direct => {}
                }
                !v.borrow_mut().hit(pidx, value, start, count, None)
            };
            // The pinned bodies first, each a group of its own in the
            // partition past the last: a few checks where their offsets put
            // them.
            let allowed = (0..32)
                .filter(|&t| target_ok(t, ft) || (t == 5 && is_image))
                .fold(0, |set, t| set | pins::target_bit(t));
            let pinned = self.partitions.len();
            let whole = self.pins.visit(&self.bodies, buf, lower, layout, allowed, &mut |bid, at| {
                take(pinned, bid as u32, at, 1)
            });
            let active = self.active(ft, is_image);
            // What the bodies set aside look for is searched in the windows
            // as the sweep reads them.
            let mut swept = |at: usize, w: &[u8], end: usize| v.borrow_mut().swept(at, w, end);
            let after = streamed.then_some(&mut swept as &mut dyn FnMut(usize, &[u8], usize));
            let whole = whole
                && sweep_fed(&self.grams, &active, buf, tap, after, &mut |pidx, value, start, _, count| {
                    take(pidx, value, start, count)
                });
            let mut v = v.into_inner();
            if let (true, Hits::Buffered(buffered)) = (whole, hits) {
                let alive = self.ldb_alive(&buffered, &earlier, total);
                v.replay(&buffered, alive.as_deref());
            }
            v.verify_deferred();
        }

    /// Scan `buf`, returning the first matching signature as
    /// `(clean_name, offset, unofficial)`.
    pub fn scan_with_layout(
        &self,
        buf: &[u8],
        ft: FileType,
        layout: Option<&PeLayout>,
        container: Option<ClType>,
    ) -> Option<(String, u64, bool)> {
        self.scan_with_icons(buf, ft, layout, container, None)
    }

    /// As [`Self::scan_with_layout`] but with a per-scan icon-matching context so
    /// `IconGroup1/2`-constrained logical signatures can be evaluated.
    pub fn scan_with_icons(
        &self,
        buf: &[u8],
        ft: FileType,
        layout: Option<&PeLayout>,
        container: Option<ClType>,
        icon_ctx: Option<&IconCtx>,
    ) -> Option<(String, u64, bool)> {
        self.scan_first(buf, ft, layout, container, icon_ctx, &|_, _| false)
    }

    /// As [`Self::scan_with_icons`], passing over every signature for which
    /// `skip(clean_name, unofficial)` holds and carrying on to the next match.
    ///
    /// This is how an ignore list (`.ign`/`.ign2`) takes effect. Filtering the
    /// result afterwards is not enough: a first-match scan stops at the ignored
    /// signature, so a real one matching later in the same buffer is never
    /// looked for.
    pub(crate) fn scan_first(
        &self,
        buf: &[u8],
        ft: FileType,
        layout: Option<&PeLayout>,
        container: Option<ClType>,
        icon_ctx: Option<&IconCtx>,
        skip: &dyn Fn(&str, bool) -> bool,
    ) -> Option<(String, u64, bool)> {
        self.scan_first_in(buf, &buf, ft, layout, container, Ancestors::NONE, icon_ctx, skip, WholeLimits::NONE, None, None)
    }

    /// As [`Self::scan_first`], over any object, within `limits`. The bytecode triggers
    /// that fire go to `fired`, when given, up to the detection that ends the
    /// scan.
    #[allow(clippy::too_many_arguments)]
    #[cfg(test)]
    pub(crate) fn scan_first_source(
        &self,
        src: &dyn ByteSource,
        ft: FileType,
        layout: Option<&PeLayout>,
        container: Option<ClType>,
        icon_ctx: Option<&IconCtx>,
        skip: &dyn Fn(&str, bool) -> bool,
        limits: WholeLimits,
        fired: Option<&mut Vec<Fired>>,
    ) -> Option<(String, u64, bool)> {
        self.scan_first_fed(src, ft, layout, container, Ancestors::NONE, icon_ctx, skip, limits, fired, None)
    }

    /// As `scan_first`, over any object, handing `tap` every byte of `src` the
    /// sweep reads, once and in order: the other searches over the object
    /// are fed from the read the sweep makes. A scan that ends at a detection
    /// has not read the rest. `ancestors` are the containers above the
    /// object, for `Intermediates:`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn scan_first_fed(
        &self,
        src: &dyn ByteSource,
        ft: FileType,
        layout: Option<&PeLayout>,
        container: Option<ClType>,
        ancestors: Ancestors<'_>,
        icon_ctx: Option<&IconCtx>,
        skip: &dyn Fn(&str, bool) -> bool,
        limits: WholeLimits,
        fired: Option<&mut Vec<Fired>>,
        tap: Option<&mut Fed>,
    ) -> Option<(String, u64, bool)> {
        match src.as_slice() {
            Some(buf) => self.scan_first_in(buf, &buf, ft, layout, container, ancestors, icon_ctx, skip, limits, fired, tap),
            None => self.scan_first_in(src, src, ft, layout, container, ancestors, icon_ctx, skip, limits, fired, tap),
        }
    }

    /// Verify every candidate body.
    /// `on_match(slot, bid, start, n)` gets `n` matches of body `bid`, at
    /// `start`, `start + 1`, and so on; `slot` is the place of the
    /// verification in the order they come in (see [`Verifier`]), which is not
    /// the order `on_match` is called in for an object read through a cache,
    /// where a body that reads far from its hit is verified last.
    #[allow(clippy::too_many_arguments)]
    fn walk<B: ByteSource + ?Sized>(
        &self,
        buf: &B,
        ft: FileType,
        is_image: bool,
        layout: Option<&PeLayout>,
        tap: Option<&mut Fed>,
        limits: WholeLimits,
        on_match: &mut OnMatch<'_>,
    ) {
        // Verifying a case-insensitive body reads the object lowercased, at
        // the same positions (ASCII lowercasing preserves length). Held in
        // memory and small, the object is lowercased whole the first time one
        // is verified, which most scans never do; larger, or read through the
        // cache, it is a view that lowercases what is read, so no second copy
        // of a large object is held.
        if !self.needs_lower(ft, is_image) {
            let none: &[u8] = &[];
            return self.walk_candidates(buf, ft, is_image, layout, &none, tap, limits, on_match);
        }
        match buf.as_slice() {
            Some(s) if s.len() <= LOWER_COPY_MAX => {
                self.walk_candidates(buf, ft, is_image, layout, &LazyLower::new(s), tap, limits, on_match)
            }
            _ => self.walk_candidates(buf, ft, is_image, layout, &Lower(buf), tap, limits, on_match),
        }
    }

    /// The body of [`Self::scan_first`]. `buf` and `src` are the same object:
    /// `buf` typed for the matchers' inner loops, `src` for the checks that
    /// take any object.
    #[allow(clippy::too_many_arguments)]
    fn scan_first_in<B: ByteSource + ?Sized>(
        &self,
        buf: &B,
        src: &dyn ByteSource,
        ft: FileType,
        layout: Option<&PeLayout>,
        container: Option<ClType>,
        ancestors: Ancestors<'_>,
        icon_ctx: Option<&IconCtx>,
        skip: &dyn Fn(&str, bool) -> bool,
        limits: WholeLimits,
        mut fired: Option<&mut Vec<Fired>>,
        tap: Option<&mut Fed>,
    ) -> Option<(String, u64, bool)> {
        // Per-LDB-subsig match counts; only allocated when there are logical
        // signatures (otherwise no LdbSub body exists and counts is unused).
        let mut sc = Scratch::acquire(if self.ldbs.is_empty() {
            0
        } else {
            self.bodies.len()
        });
        let is_image = looks_like_image(buf, limits.all_image_formats);

        // An anchor hit fans out to every body sharing that anchor (the group).
        // A verified NDB body is an immediate detection; an LDB subsignature
        // accumulates a per-body count and first-match offset (the latter
        // anchors byte-compare subsigs). The partition already guarantees each
        // body's target matches `ft`, so no per-body target check is needed.
        // The first by the order bodies are verified in, which a body that was
        // set aside until the sweep ended may precede.
        let mut ndb_hit: Option<(u64, String, u64, bool)> = None;
        self.walk(buf, ft, is_image, layout, tap, limits, &mut |slot, bid, start, n| {
            match &self.bodies[bid].owner {
                Owner::Ndb { name, unofficial } => {
                    if skip(name, *unofficial) {
                        return std::ops::ControlFlow::Continue(());
                    }
                    if ndb_hit.as_ref().is_none_or(|h| slot < h.0) {
                        ndb_hit = Some((slot, name.clone(), start, *unofficial));
                    }
                    return std::ops::ControlFlow::Break(());
                }
                // counts is non-empty whenever LdbSub bodies exist.
                Owner::LdbSub => sc.record(bid, start, n),
            }
            std::ops::ControlFlow::Continue(())
        });
        if let Some((_, name, start, unofficial)) = ndb_hit {
            return Some((name, start, unofficial));
        }

        // If no subsignature matched, only logical sigs that fire on an empty
        // count vector (vanishingly rare) can hit: skip the rest entirely.
        let img_hash = self.maybe_img_hash(src, limits);
        let hay = Hay::new(src, limits);
        for li in self.candidate_ldbs(&sc.touched, img_hash.is_some()) {
            let ldb = &self.ldbs[li as usize];
            // `Target:5` (graphics) signatures, perceptual `fuzzy_img#` hashes
            // and raw-byte image matches alike, are dropped by `target_ok(5)`,
            // since exav does not model graphics as a `FileType`. But when the
            // scanned object IS an image, Target:5 is in fact satisfied, so let
            // such a signature through the target gate; its actual fire is still
            // gated by the subsignature match and the size/container constraints
            // (a benign image only trips a sig whose exact bytes/hash it carries).
            // Matches clamd, which runs Target:5 signatures on graphics.
            if !(target_ok(ldb.target, ft) || ldb.target == 5 && is_image)
                || !ldb.size_ok(buf.len())
                || !ldb.pe_shape_ok(layout)
                || !ldb.container_ok(container)
                || !ldb.intermediates_ok(ancestors)
            {
                continue;
            }
            let body_off = |b: usize| sc.first_offset(b);
            if let Some(program) = ldb.bytecode {
                if let Some(fired) = fired.as_deref_mut()
                    && ldb.eval(&hay,&|b| sc.counts[b], &body_off, img_hash, icon_ctx) {
                        fired.push((program, sub_offsets(ldb, &sc)));
                    }
                continue;
            }
            if ldb.eval(&hay,&|b| sc.counts[b], &body_off, img_hash, icon_ctx) {
                // `HandlerType:` is an action, not an alert: the object is
                // re-typed and rescanned as that type, and this signature stays
                // silent. Record the decision for the caller (tagged with this
                // buffer) and keep looking for a real detection.
                if let Some(ft) = ldb.handler_type {
                    set_retype(src, ft);
                    continue;
                }
                if skip(&ldb.name, ldb.unofficial) {
                    continue;
                }
                return Some((ldb.name.clone(), 0, ldb.unofficial));
            }
        }
        None
    }

    /// Collect *every* matching signature (NDB bodies + logical sigs), not just
    /// the first, for `--all-matches`. Names are de-duplicated.
    pub fn scan_all_with_layout(
        &self,
        buf: &[u8],
        ft: FileType,
        layout: Option<&PeLayout>,
        container: Option<ClType>,
        out: &mut Vec<(String, u64, bool)>,
    ) {
        self.scan_all_with_icons(buf, ft, layout, container, None, out)
    }

    /// As [`Self::scan_all_with_layout`] with a per-scan icon-matching context.
    pub fn scan_all_with_icons(
        &self,
        buf: &[u8],
        ft: FileType,
        layout: Option<&PeLayout>,
        container: Option<ClType>,
        icon_ctx: Option<&IconCtx>,
        out: &mut Vec<(String, u64, bool)>,
    ) {
        self.scan_all_in(buf, &buf, ft, layout, container, Ancestors::NONE, icon_ctx, out, WholeLimits::NONE, None, None)
    }

    /// As [`Self::scan_all_with_icons`], over any object; `limits` and
    /// `fired` as for [`Self::scan_first_source`].
    #[allow(clippy::too_many_arguments)]
    #[cfg(test)]
    pub(crate) fn scan_all_source(
        &self,
        src: &dyn ByteSource,
        ft: FileType,
        layout: Option<&PeLayout>,
        container: Option<ClType>,
        icon_ctx: Option<&IconCtx>,
        out: &mut Vec<(String, u64, bool)>,
        limits: WholeLimits,
        fired: Option<&mut Vec<Fired>>,
    ) {
        self.scan_all_fed(src, ft, layout, container, Ancestors::NONE, icon_ctx, out, limits, fired, None)
    }

    /// As [`Self::scan_all_with_icons`], over any object, handing `tap` every
    /// byte of `src` the sweep reads, as [`Self::scan_first_fed`] does; `limits`,
    /// `fired` and `ancestors` as for it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn scan_all_fed(
        &self,
        src: &dyn ByteSource,
        ft: FileType,
        layout: Option<&PeLayout>,
        container: Option<ClType>,
        ancestors: Ancestors<'_>,
        icon_ctx: Option<&IconCtx>,
        out: &mut Vec<(String, u64, bool)>,
        limits: WholeLimits,
        fired: Option<&mut Vec<Fired>>,
        tap: Option<&mut Fed>,
    ) {
        match src.as_slice() {
            Some(buf) => self.scan_all_in(buf, &buf, ft, layout, container, ancestors, icon_ctx, out, limits, fired, tap),
            None => self.scan_all_in(src, src, ft, layout, container, ancestors, icon_ctx, out, limits, fired, tap),
        }
    }

    /// The bytecode triggers that fire on `buf`, for driving the bytecode
    /// runtime outside a scan (tests, tools).
    pub fn bytecode_triggers(&self, buf: &[u8], ft: FileType, layout: Option<&PeLayout>) -> Vec<Fired> {
        let mut fired = Vec::new();
        self.scan_all_in(buf, &buf, ft, layout, None, Ancestors::NONE, None, &mut Vec::new(), WholeLimits::NONE, Some(&mut fired), None);
        fired
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_all_in<B: ByteSource + ?Sized>(
        &self,
        buf: &B,
        src: &dyn ByteSource,
        ft: FileType,
        layout: Option<&PeLayout>,
        container: Option<ClType>,
        ancestors: Ancestors<'_>,
        icon_ctx: Option<&IconCtx>,
        out: &mut Vec<(String, u64, bool)>,
        limits: WholeLimits,
        mut fired: Option<&mut Vec<Fired>>,
        tap: Option<&mut Fed>,
    ) {
        let mut sc = Scratch::acquire(if self.ldbs.is_empty() {
            0
        } else {
            self.bodies.len()
        });
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let is_image = looks_like_image(buf, limits.all_image_formats);
        // Each name with the first match of it by the order bodies are
        // verified in, which a body that was set aside until the sweep ended
        // may precede.
        let mut named: std::collections::HashMap<String, (u64, u64, bool)> = std::collections::HashMap::new();
        // Partition membership implies the target match.
        self.walk(buf, ft, is_image, layout, tap, limits, &mut |slot, bid, start, n| {
            match &self.bodies[bid].owner {
                Owner::Ndb { name, unofficial } => {
                    named
                        .entry(name.clone())
                        .and_modify(|e| {
                            if slot < e.0 {
                                *e = (slot, start, *unofficial);
                            }
                        })
                        .or_insert((slot, start, *unofficial));
                }
                Owner::LdbSub => sc.record(bid, start, n),
            }
            std::ops::ControlFlow::Continue(())
        });
        let mut named: Vec<_> = named.into_iter().collect();
        named.sort_unstable_by_key(|(_, (slot, ..))| *slot);
        for (name, (_, start, unofficial)) in named {
            seen.insert(name.clone());
            out.push((name, start, unofficial));
        }
        let body_off = |b: usize| sc.first_offset(b);
        let img_hash = self.maybe_img_hash(src, limits);
        let hay = Hay::new(src, limits);
        for li in self.candidate_ldbs(&sc.touched, img_hash.is_some()) {
            let ldb = &self.ldbs[li as usize];
            // `Target:5` (graphics) signatures, perceptual `fuzzy_img#` hashes
            // and raw-byte image matches alike, are dropped by `target_ok(5)`,
            // since exav does not model graphics as a `FileType`. But when the
            // scanned object IS an image, Target:5 is in fact satisfied, so let
            // such a signature through the target gate; its actual fire is still
            // gated by the subsignature match and the size/container constraints
            // (a benign image only trips a sig whose exact bytes/hash it carries).
            // Matches clamd, which runs Target:5 signatures on graphics.
            if !(target_ok(ldb.target, ft) || ldb.target == 5 && is_image)
                || !ldb.size_ok(buf.len())
                || !ldb.pe_shape_ok(layout)
                || !ldb.container_ok(container)
                || !ldb.intermediates_ok(ancestors)
            {
                continue;
            }
            if let Some(program) = ldb.bytecode {
                if let Some(fired) = fired.as_deref_mut()
                    && ldb.eval(&hay,&|b| sc.counts[b], &body_off, img_hash, icon_ctx) {
                        fired.push((program, sub_offsets(ldb, &sc)));
                    }
                continue;
            }
            // A `HandlerType:` signature re-types rather than alerts, so it has
            // no name to collect, but the re-type itself must still be recorded,
            // or `--all-matches` runs a different signature set than a normal scan.
            if ldb.handler_type.is_some() {
                if let Some(ft) = ldb.handler_type
                    && ldb.eval(&hay,&|b| sc.counts[b], &body_off, img_hash, icon_ctx) {
                        set_retype(src, ft);
                    }
                continue;
            }
            if ldb.eval(&hay,&|b| sc.counts[b], &body_off, img_hash, icon_ctx)
                && seen.insert(ldb.name.clone())
            {
                out.push((ldb.name.clone(), 0, ldb.unofficial));
            }
        }
    }

    /// For each matching logical signature, return its name and the per-subsig
    /// match offsets: `offsets[i]` is the file offset where subsignature `i`
    /// first matched, or `u32::MAX` (`CLI_OFF_NONE`) if it didn't. What a
    /// bytecode trigger hands its program (see [`Fired`]), for any logical
    /// signature.
    pub fn scan_logical_offsets(
        &self,
        buf: &[u8],
        ft: FileType,
        layout: Option<&PeLayout>,
        container: Option<ClType>,
        out: &mut Vec<(String, Vec<u32>)>,
    ) {
        self.scan_logical_offsets_in(buf, &buf, ft, layout, container, Ancestors::NONE, out, WholeLimits::NONE)
    }

    /// As [`Self::scan_logical_offsets`], over any object; `limits` as for
    /// [`Self::scan_first_source`].
    #[cfg(test)]
    pub(crate) fn scan_logical_offsets_source(
        &self,
        src: &dyn ByteSource,
        ft: FileType,
        layout: Option<&PeLayout>,
        container: Option<ClType>,
        out: &mut Vec<(String, Vec<u32>)>,
        limits: WholeLimits,
    ) {
        match src.as_slice() {
            Some(buf) => self.scan_logical_offsets_in(buf, &buf, ft, layout, container, Ancestors::NONE, out, limits),
            None => self.scan_logical_offsets_in(src, src, ft, layout, container, Ancestors::NONE, out, limits),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_logical_offsets_in<B: ByteSource + ?Sized>(
        &self,
        buf: &B,
        src: &dyn ByteSource,
        ft: FileType,
        layout: Option<&PeLayout>,
        container: Option<ClType>,
        ancestors: Ancestors<'_>,
        out: &mut Vec<(String, Vec<u32>)>,
        limits: WholeLimits,
    ) {
        if self.ldbs.is_empty() {
            return;
        }
        let mut sc = Scratch::acquire(self.bodies.len());
        let is_image = looks_like_image(buf, limits.all_image_formats);
        // Partition membership implies the target match.
        self.walk(buf, ft, is_image, layout, None, limits, &mut |_, bid, start, n| {
            if let Owner::LdbSub = &self.bodies[bid].owner {
                sc.record(bid, start, n);
            }
            std::ops::ControlFlow::Continue(())
        });
        let body_off = |b: usize| sc.first_offset(b);
        let img_hash = self.maybe_img_hash(src, limits);
        let hay = Hay::new(src, limits);
        for li in self.candidate_ldbs(&sc.touched, img_hash.is_some()) {
            let ldb = &self.ldbs[li as usize];
            // `Target:5` (graphics) signatures, perceptual `fuzzy_img#` hashes
            // and raw-byte image matches alike, are dropped by `target_ok(5)`,
            // since exav does not model graphics as a `FileType`. But when the
            // scanned object IS an image, Target:5 is in fact satisfied, so let
            // such a signature through the target gate; its actual fire is still
            // gated by the subsignature match and the size/container constraints
            // (a benign image only trips a sig whose exact bytes/hash it carries).
            // Matches clamd, which runs Target:5 signatures on graphics.
            if !(target_ok(ldb.target, ft) || ldb.target == 5 && is_image)
                || !ldb.size_ok(buf.len())
                || !ldb.pe_shape_ok(layout)
                || !ldb.container_ok(container)
                || !ldb.intermediates_ok(ancestors)
                || ldb.handler_type.is_some()
            {
                continue;
            }
            if ldb.eval(&hay,&|b| sc.counts[b], &body_off, img_hash, None) {
                out.push((ldb.name.clone(), sub_offsets(ldb, &sc)));
            }
        }
    }
}

/// Where each of `ldb`'s subsignatures first matched this scan: the earliest
/// match among a normal subsig's bodies (its `aw`-style variants), and
/// `CLI_OFF_NONE` (`u32::MAX`) for one that did not match or is a
/// PCRE/byte-compare (no anchor point). The bytecode ABI carries 32 bits: an
/// offset past 4 GiB is clamped below the sentinel rather than read as "no
/// match".
fn sub_offsets(ldb: &Ldb, sc: &Scratch) -> Vec<u32> {
    ldb.subs
        .iter()
        .map(|s| match s {
            SubSig::Bodies(ids) => ids
                .iter()
                .filter_map(|&b| sc.first_offset(b))
                .min()
                .map_or(u32::MAX, |o| o.min(u32::MAX as u64 - 1) as u32),
            _ => u32::MAX,
        })
        .collect()
}

fn target_ok(target: u8, ft: FileType) -> bool {
    match target {
        0 => true,
        1 => ft == FileType::Pe,
        2 => ft == FileType::Ole, // OLE2 (legacy MS Office / MSI)
        6 => ft == FileType::Elf,
        9 => ft == FileType::MachO,
        10 => ft == FileType::Pdf,
        // HTML(3) and text(7) signatures match the normalised view of an HTML
        // or a text object, never raw bytes; mail(4) ones match a mail's raw
        // bytes. As clamscan does, probed with each target over text, HTML,
        // RTF, mail, script, XML and CSV files, in their own case and
        // lowercased: an HTML signature on an RTF or on plain JavaScript, or a
        // text one on raw bytes, is a match clamscan cannot make. The scripts
        // of a page are matched by both, as clamscan 1.4.3 matches them.
        3 => matches!(ft, FileType::HtmlView | FileType::ScriptView),
        4 => ft == FileType::Email,
        7 => matches!(ft, FileType::TextView | FileType::ScriptView),
        // Java(12): gate on a positively-typed `.class` (the `cafebabe` magic,
        // with Mach-O fat binaries (same first four bytes) already rejected by
        // `identify`). The earlier blanket skip predated `FileType::JavaClass`
        // and cost real detections: a log4shell logical signature
        // (`FileSize:500-5000,Target:12`) never ran, so a JAR whose payload
        // classes were hidden behind trailing-slash names scanned clean. The
        // false positives that motivated the skip came from running Java sigs on
        // *untyped* apk/zip members, which typing on the magic prevents.
        12 => ft == FileType::JavaClass,
        // Flash(11): every SWF variant is positively typed (`CWS`/`ZWS` by
        // `unpack::detect`, `FWS` by `identify`), so the gate is exact. Both the
        // compressed container and the `FWS` body exav rebuilds from it are
        // typed `Swf`, which matches clamscan: probed with a `Target:11`
        // signature, it fires on an uncompressed movie, on a compressed one, and
        // on a compressed one whose stream is corrupt (the container is scanned
        // raw regardless), but on neither an untyped binary nor a PE.
        // A large body of official signatures keys on this target, so getting
        // the gate right is the difference between them running and not.
        11 => ft == FileType::Swf,
        // Graphics(5): reached two ways. A buffer that *looks* like an image is
        // let through by the caller's `looks_like_image` special case; this arm
        // covers the other route, a file a `HandlerType:CL_TYPE_GRAPHICS`
        // signature has re-typed. Content detection never yields `Graphics`, so
        // the arm cannot widen anything on its own.
        5 => ft == FileType::Graphics,
        // internal(13)/other(14)/...: exav can't positively identify these
        // content types, so running a target-N sig would false-positive on
        // unrelated content. Skip until those types are modelled.
        _ => false,
    }
}

/// A byte that can be part of a word, for the `f` (fullword) subsig modifier.
///
/// Alphanumeric only. A match bounded by punctuation, whitespace, a NUL or the
/// edge of the buffer is a whole word; one bounded by a letter or digit is a
/// fragment of a longer one.
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

/// Where the hits of one sweep go: verified as they come, buffered for the
/// logical-signature gate, or, once the buffer is full, verified as they come
/// with no gate.
enum Hits {
    Direct,
    /// Verified as they come until enough have been for a gate to be worth it.
    Inline,
    Buffered(Vec<SweepHit>),
}

/// A hit on a body that reads far around it, set aside by a [`Verifier`]. The
/// memory they may take, [`WholeLimits::deferred_bytes`], bounds how many are
/// set aside: past it a body that reads far is verified where its hit is,
/// like any other.
struct Deferred {
    /// Where it comes in the order the bodies are verified in.
    slot: u64,
    start: usize,
    count: usize,
    bid: u32,
    pidx: u32,
    value: u32,
}

/// The tokens that the bodies set aside by a [`Verifier`] look for in the
/// object, searched into the occurrence memo as the sweep goes by, block by
/// block, all together by one pass over the bytes ([`TokenIndex`]): those
/// from the hit on, and those before an anchor when the range they are asked
/// about for lies in what the sweep still holds. What they are asked about
/// after the sweep is then held, and the walk over the object that would have
/// searched it is not made.
///
/// A block is searched once the sweep has read up to the end of the longest
/// token that starts in it. The bytes of the window and of the blocks not yet
/// searched are kept to search from, with those of the block before the
/// window, so that a hit near its start has its own block; a block the sweep
/// did not read in one piece, because a run of one byte longer than a window
/// lay across a window's end, is left to the walk after the sweep.
struct Ahead<'e> {
    tokens: Vec<AheadToken<'e>>,
    index: std::collections::HashMap<(&'e [u8], bool), usize>,
    /// Tokens not done.
    live: usize,
    /// Most tokens: as many as hits may be set aside.
    room: usize,
    /// The length of the object.
    n: usize,
    /// What looks for the live tokens in the bytes, built again when there
    /// are tokens it does not know.
    finder: Option<TokenIndex>,
    stale: bool,
    /// The swept bytes from `from`: the blocks some token has not searched,
    /// and the one before the last window.
    kept: Vec<u8>,
    from: usize,
    /// What a window found, per token, and which tokens it found any for.
    found: Vec<Vec<OccRun>>,
    frequent: Vec<bool>,
    touched: Vec<usize>,
}

struct AheadToken<'e> {
    needle: &'e [u8],
    nocase: bool,
    /// The next block to search.
    block: usize,
    /// The first block searched that the memo does not know of: a token that
    /// is not found in a window is put in the memo with the next that is.
    flushed: usize,
    /// The last block it is asked about in.
    last: usize,
    /// Nothing more to search for now: its last block is reached, the memo
    /// refused the token, or the sweep gave up.
    done: bool,
    /// Done for good: refused, or given up.
    dead: bool,
}

impl AheadToken<'_> {
    /// The block past the last it is asked about, in an object of `n` bytes;
    /// `None` when the object has no room for it.
    fn stop(&self, n: usize) -> Option<usize> {
        Some(self.last.min(n.checked_sub(self.needle.len())? / OCC_BLOCK) + 1)
    }

    /// The blocks `self.block..end` that can be searched, in an object of `n`
    /// bytes of which `complete` blocks are read; `None` when the token has
    /// no block left, which makes it done.
    fn upto(&self, n: usize, complete: usize) -> Option<usize> {
        let stop = self.stop(n)?;
        (self.block < stop).then(|| stop.min(complete))
    }
}

impl<'e> Ahead<'e> {
    fn new(room: usize, n: usize) -> Self {
        Ahead {
            tokens: Vec::new(),
            index: Default::default(),
            live: 0,
            room,
            n,
            finder: None,
            stale: false,
            kept: Vec::new(),
            from: 0,
            found: Vec::new(),
            frequent: Vec::new(),
            touched: Vec::new(),
        }
    }

    /// `needle` is asked about for the starts `lo..=hi`: to the end of the
    /// object when `hi` is past it. A token asked about for fewer, in a range
    /// that starts before what is kept, is not noted: what is searched of it
    /// would be a part of the range.
    fn note(&mut self, needle: &'e [u8], nocase: bool, lo: usize, hi: usize) {
        let (block, last) = (lo / OCC_BLOCK, hi / OCC_BLOCK);
        if hi < self.n && block * OCC_BLOCK < self.from {
            return;
        }
        match self.index.get(&(needle, nocase)) {
            Some(&i) => {
                let t = &mut self.tokens[i];
                let before = t.last;
                t.last = t.last.max(last);
                // One that has searched the blocks it was asked about goes on
                // with those it is asked about now.
                if t.done && !t.dead && t.last > before && t.block.max(block) <= t.last {
                    t.block = t.block.max(block);
                    t.flushed = t.block;
                    t.done = false;
                    self.live += 1;
                    self.stale = true;
                }
            }
            None => {
                if self.tokens.len() >= self.room {
                    return;
                }
                self.index.insert((needle, nocase), self.tokens.len());
                self.tokens.push(AheadToken {
                    needle,
                    nocase,
                    block,
                    flushed: block,
                    last,
                    done: false,
                    dead: false,
                });
                self.live += 1;
                self.stale = true;
            }
        }
    }

    /// Nothing more is searched.
    fn give_up(&mut self, to: usize) {
        self.tokens.iter_mut().for_each(|t| (t.done, t.dead) = (true, true));
        self.live = 0;
        self.kept.clear();
        self.from = to;
    }

    /// The sweep of an object has read `w`, which starts at `at`, and passed
    /// over what lies up to `end`, a run of its last byte: search the blocks
    /// of every token that it completes into `occ`.
    fn window(&mut self, occ: &mut OccCache, at: usize, w: &[u8], end: usize) {
        if self.from + self.kept.len() != at {
            self.kept.clear();
            self.from = at;
        }
        self.kept.extend_from_slice(w);
        // A run of one byte the sweep passed over is held with the rest, up
        // to a window of it: a longer one leaves a block to the walk.
        let skipped = end.saturating_sub(at + w.len());
        if let Some(&last) = w.last()
            && skipped <= SWEEP_WINDOW
        {
            self.kept.resize(self.kept.len() + skipped, last);
        }
        let to = self.from + self.kept.len();
        if self.live > 0 {
            // Half of the memo is left to the tokens asked about: the
            // biggest give way for the rest.
            occ.shed_over_half();
            if occ.total >= occ.cap / 2 {
                self.give_up(to);
            } else {
                self.search(occ, to);
            }
        }
        let behind = (to / OCC_BLOCK).saturating_sub(1) * OCC_BLOCK;
        let keep = self.tokens.iter().filter(|t| !t.done).map(|t| t.block * OCC_BLOCK).min();
        let k = keep.map_or(behind, |k| k.min(behind)).max(self.from);
        if k < to {
            self.kept.drain(..k - self.from);
            self.from = k;
        } else {
            self.kept.clear();
            self.from = to;
        }
    }

    /// Search the blocks that the bytes up to `to` complete.
    fn search(&mut self, occ: &mut OccCache, to: usize) {
        let n = self.n;
        if self.stale {
            let live = self.tokens.iter().enumerate().filter(|(_, t)| !t.done);
            self.finder = Some(TokenIndex::new(live.map(|(i, t)| (i, t.needle, t.nocase))));
            self.stale = false;
        }
        let Some(longest) = self.finder.as_ref().map(|f| f.longest) else {
            return;
        };
        // The blocks every start of which has its whole needle read.
        let complete = match to >= n {
            true => n.div_ceil(OCC_BLOCK),
            false => (to + 1).saturating_sub(longest) / OCC_BLOCK,
        };
        let first_kept = self.from.div_ceil(OCC_BLOCK);
        let mut lo = usize::MAX;
        for t in &mut self.tokens {
            if t.done {
                continue;
            }
            // What the sweep passed before it was kept is searched by the
            // walk after it.
            if t.block * OCC_BLOCK < self.from {
                if t.flush(occ) {
                    (t.done, t.dead) = (true, true);
                    self.live -= 1;
                    continue;
                }
                t.block = first_kept;
                t.flushed = first_kept;
            }
            match t.upto(n, complete) {
                None => {
                    t.done = true;
                    self.live -= 1;
                }
                Some(end) if t.block < end => lo = lo.min(t.block),
                Some(_) => {}
            }
        }
        if lo == usize::MAX {
            return;
        }
        let Some(finder) = &self.finder else {
            return;
        };
        let (s, e) = (lo * OCC_BLOCK, (complete * OCC_BLOCK + longest.max(1) - 1).min(to));
        let hay = &self.kept[s - self.from..e - self.from];
        self.found.resize_with(self.tokens.len(), Vec::new);
        self.frequent.resize(self.tokens.len(), false);
        let budget = (occ.cap / 2).saturating_sub(occ.total);
        let (mut units, mut over) = (0, false);
        let (tokens, found, frequent, touched) =
            (&self.tokens, &mut self.found, &mut self.frequent, &mut self.touched);
        finder.find(hay, s, &mut |i, first, last| {
            let t = &tokens[i];
            let Some(end) = t.upto(n, complete).filter(|_| !t.done) else {
                return true;
            };
            let (first, last) = (first.max(t.block * OCC_BLOCK), last.min(end * OCC_BLOCK - 1));
            if first > last || frequent[i] {
                return true;
            }
            if found[i].is_empty() {
                touched.push(i);
            }
            let before = found[i].len();
            // A token that occurs more often than the memo allows one.
            if !OccRun::push(&mut found[i], occ.share, first, last) {
                frequent[i] = true;
                units -= before;
                found[i] = Vec::new();
                return true;
            }
            units += found[i].len() - before;
            over = units > budget;
            !over
        });
        if over {
            self.give_up(to);
        } else {
            self.put(occ, complete);
        }
        for i in self.touched.drain(..) {
            self.found[i] = Vec::new();
            self.frequent[i] = false;
        }
    }

    /// Put into `occ` what the first `complete` blocks hold of each token. A
    /// token that is found in none of the blocks searched is put with the
    /// next that holds it, with its last block, or by [`Self::flush`].
    fn put(&mut self, occ: &mut OccCache, complete: usize) {
        let n = self.n;
        for (i, t) in self.tokens.iter_mut().enumerate() {
            let Some(end) = t.upto(n, complete).filter(|_| !t.done) else {
                continue;
            };
            if t.block >= end {
                continue;
            }
            let (found, stop) = (&self.found[i], t.stop(n).unwrap_or(0));
            let of = stop - t.block;
            if self.frequent[i] || occ.frequent(found.len(), end - t.block, of) {
                occ.refuse(t.needle, t.nocase);
                (t.done, t.dead) = (true, true);
                self.live -= 1;
                // What it matches is no longer of use to the search.
                self.stale = true;
                continue;
            }
            let refused = (!found.is_empty() || end == stop)
                && occ.put(t.needle, t.nocase, t.flushed, end, found) == Fill::Refused;
            if refused {
                (t.done, t.dead) = (true, true);
                self.live -= 1;
                self.stale = true;
                continue;
            }
            if !found.is_empty() || end == stop {
                t.flushed = end;
            }
            t.block = end;
            if t.upto(n, complete).is_none() {
                t.done = true;
                self.live -= 1;
            }
        }
    }

    /// Put what the tokens were searched in into `occ`, wherever it has not
    /// yet: the sweep is over, or its blocks are asked about.
    fn flush(&mut self, occ: &mut OccCache) {
        for t in self.tokens.iter_mut().filter(|t| !t.dead) {
            if t.flush(occ) {
                self.live -= !t.done as usize;
                (t.done, t.dead) = (true, true);
            }
        }
    }
}

impl AheadToken<'_> {
    /// Put the blocks searched, and not known to the memo, into it. `true`
    /// when the memo refuses the token.
    fn flush(&mut self, occ: &mut OccCache) -> bool {
        if self.flushed >= self.block {
            return false;
        }
        let fill = occ.put(self.needle, self.nocase, self.flushed, self.block, &[]);
        self.flushed = self.block;
        fill == Fill::Refused
    }
}

/// A set of literals looked for together in bytes in hand, by the index the
/// anchors of the signatures are looked for with.
struct TokenIndex {
    /// The index, for more literals than [`DIRECT_TOKENS`].
    grams: Option<Grams>,
    /// A few literals are looked for one after the other: `(number, bytes,
    /// case-insensitive)`, the bytes lowercased when it is.
    direct: Vec<(usize, Vec<u8>, bool)>,
    /// The length of the longest literal.
    longest: usize,
}

/// Most literals that are looked for one by one: a pass of the index over the
/// bytes costs what it costs whatever it looks for, a search for one literal
/// costs less, and the sum of them does up to about this many.
const DIRECT_TOKENS: usize = 32;

impl TokenIndex {
    /// Index `tokens`, each as `(its number, bytes, case-insensitive)`. None
    /// is empty.
    fn new<'a>(tokens: impl Iterator<Item = (usize, &'a [u8], bool)>) -> Self {
        let anchors: Vec<IndexAnchor> = tokens
            .map(|(i, bytes, nocase)| IndexAnchor {
                part: 0,
                nocase,
                value: i as u32,
                bytes,
            })
            .collect();
        let longest = anchors.iter().map(|a| a.bytes.len()).max().unwrap_or(0);
        if anchors.len() <= DIRECT_TOKENS {
            let lowered = |a: &IndexAnchor| match a.nocase {
                true => a.bytes.to_ascii_lowercase(),
                false => a.bytes.to_vec(),
            };
            let direct = anchors.iter().map(|a| (a.value as usize, lowered(a), a.nocase)).collect();
            return TokenIndex { grams: None, direct, longest };
        }
        let stats = GramStats::build(anchors.len(), |each| anchors.iter().for_each(|a| each(a.bytes)));
        TokenIndex {
            grams: Some(Grams::build(&anchors, &stats)),
            direct: Vec::new(),
            longest,
        }
    }

    /// Hand `f` every occurrence of a literal in `hay`, which lies at `at` in
    /// the object, as `f(number, first, last)`: the literal starts at each
    /// position of `first..=last`, which are positions of the object. Stops
    /// when `f` returns `false`.
    fn find(&self, hay: &[u8], at: usize, f: &mut dyn FnMut(usize, usize, usize) -> bool) -> bool {
        if let Some(grams) = &self.grams {
            return sweep(grams, &[true], hay, &mut |_, value, start, _, count| {
                f(value as usize, at + start, at + start + count - 1)
            });
        }
        let mut lower: Option<Vec<u8>> = None;
        for (i, pat, nocase) in &self.direct {
            let Some(qmax) = hay.len().checked_sub(pat.len()) else {
                continue;
            };
            let hay: &[u8] = match nocase {
                true => lower.get_or_insert_with(|| hay.to_ascii_lowercase()),
                false => hay,
            };
            if !for_each_occurrence(hay, pat, 0, qmax, |q, last| f(*i, at + q, at + last)) {
                return false;
            }
        }
        true
    }
}

/// What a walk tells of each body that matches, `(slot, body, start, n)`: see
/// [`Verifier`]. It runs once per match, so it is a `dyn` call, and the walk is
/// compiled for the type of the object, not again for each scan that asks.
type OnMatch<'a> = dyn FnMut(u64, usize, u64, u64) -> std::ops::ControlFlow<()> + 'a;

/// What verifying the candidates of one scan carries from one anchor hit to
/// the next: the step pool, the occurrence memo and the group costs.
///
/// `on_match(slot, body, start, n)` hears of each match with its `slot`, the
/// place of the body's verification in the order a scan verifies them in
/// whether it ran where its hit is or after the sweep, so that what a scan
/// reports first or reports in order does not depend on which.
struct Verifier<'s, B: ?Sized> {
    eng: &'s SigEngine,
    buf: &'s B,
    layout: Option<&'s PeLayout>,
    lower: &'s dyn ByteSource,
    budget: u64,
    occ: OccCache,
    group_cost: GroupCost,
    on_match: &'s mut OnMatch<'s>,
    /// For an object read through a cache, each body's reach, the most a
    /// body verified at its hit may have (the rest are set aside), and the
    /// most that may be.
    far: Option<(&'s [u32], usize, usize)>,
    deferred: Vec<Deferred>,
    /// What the sweep searches for the bodies set aside as it goes by.
    ahead: Ahead<'s>,
    /// The block of the last hit [`Self::note_ahead`] was told of, per group.
    noted: std::collections::HashMap<(u32, u32), usize>,
    /// The slot of the last body verified or set aside.
    slot: u64,
    /// The slot of the verification `on_match` stopped the scan at.
    stopped_at: Option<u64>,
}

impl<'s, B: ByteSource + ?Sized> Verifier<'s, B> {
    /// The sweep has read `w`, which starts at `at`, and the run of one byte
    /// it ended in, to `end`.
    fn swept(&mut self, at: usize, w: &[u8], end: usize) {
        self.ahead.window(&mut self.occ, at, w, end);
    }

    /// Tell [`Ahead`] what the bodies that read far around the hits of an
    /// anchor group, a hit that is verified after the sweep, look for.
    fn note_ahead(&mut self, pidx: usize, value: u32, start: usize, count: usize) {
        let Some((reaches, near, _)) = self.far else {
            return;
        };
        // One group asks for the same in the blocks of a hit.
        if self.noted.insert((pidx as u32, value), start / OCC_BLOCK) == Some(start / OCC_BLOCK) {
            return;
        }
        let (eng, ahead, n) = (self.eng, &mut self.ahead, self.buf.len());
        for &bid in eng.group(pidx, &value) {
            if reaches[bid as usize] as usize > near {
                far_tokens(&eng.bodies[bid as usize], start, count, n, &mut |needle, nocase, lo, hi| {
                    ahead.note(needle, nocase, lo, hi)
                });
            }
        }
    }

    /// Verify the bodies behind `count` hits of partition `pidx`'s anchor
    /// group `value`, from `start`, but those of logical signatures `alive`
    /// rules out; `true` when `on_match` asks to stop.
    fn hit(&mut self, pidx: usize, value: u32, start: usize, count: usize, alive: Option<&[bool]>) -> bool {
        if !self.group_cost.admit(pidx, value) {
            return false;
        }
        let eng = self.eng;
        for &bid in eng.group(pidx, &value) {
            let bid = bid as usize;
            if let Some(alive) = alive {
                let li = eng.body_ldb[bid];
                if li != u32::MAX && !alive[li as usize] {
                    continue;
                }
            }
            self.slot += 1;
            if let Some((reaches, near, room)) = self.far
                && reaches[bid] as usize > near
                && self.deferred.len() < room
            {
                self.deferred.push(Deferred {
                    slot: self.slot,
                    start,
                    count,
                    bid: bid as u32,
                    pidx: pidx as u32,
                    value,
                });
                let ahead = &mut self.ahead;
                far_tokens(&eng.bodies[bid], start, count, self.buf.len(), &mut |needle, nocase, lo, hi| {
                    ahead.note(needle, nocase, lo, hi)
                });
                continue;
            }
            if self.body(bid, start, count, (pidx, value), self.slot) {
                return true;
            }
        }
        false
    }

    /// Verify, in the order of their hits, the bodies set aside that come
    /// before the verification the scan stopped at, if it did. One that
    /// matches ends the scan, as it would have where its hit is.
    fn verify_deferred(&mut self) {
        let before = self.stopped_at.unwrap_or(u64::MAX);
        self.ahead.flush(&mut self.occ);
        self.wish(before);
        for d in std::mem::take(&mut self.deferred) {
            if d.slot >= before {
                break;
            }
            if self.body(d.bid as usize, d.start, d.count, (d.pidx as usize, d.value), d.slot) {
                break;
            }
        }
    }

    /// Tell the occurrence memo what the bodies set aside before `before`
    /// will look for. Each of them may search the rest of the object for a
    /// token, a read of it each; the first to do so searches the others'
    /// tokens in the blocks it passes, and the read serves them all. The
    /// blocks [`Ahead`] searched as the sweep went by are held, and are not
    /// read again.
    fn wish(&mut self, before: u64) {
        let eng = self.eng;
        let n = self.buf.len();
        let mut wanted: std::collections::HashMap<(&[u8], bool), (usize, usize)> =
            std::collections::HashMap::new();
        for d in self.deferred.iter().take_while(|d| d.slot < before) {
            let body = &eng.bodies[d.bid as usize];
            far_tokens(body, d.start, d.count, n, &mut |needle, nocase, lo, hi| {
                let span = wanted.entry((needle, nocase)).or_insert((lo, hi));
                span.0 = span.0.min(lo);
                span.1 = span.1.max(hi);
            });
        }
        let mut wanted: Vec<_> = wanted.into_iter().collect();
        // The same order whatever the hash map made of it, so what the memo's
        // cap refuses does not change from one scan to the next.
        wanted.sort_unstable_by_key(|&((needle, nocase), (lo, _))| (lo, needle, nocase));
        self.occ.wish(
            wanted
                .into_iter()
                .map(|((needle, nocase), (lo, hi))| (needle.into(), nocase, lo, hi)),
        );
    }

    /// Verify body `bid` at `count` anchor hits from `start`, charging the
    /// steps to `group`; `true` when `on_match` asks to stop. `slot` is its
    /// place in the order the bodies are verified in.
    fn body(&mut self, bid: usize, start: usize, count: usize, group: (usize, u32), slot: u64) -> bool {
        let body = &self.eng.bodies[bid];
        let pool_before = self.budget;
        let on_match = &mut self.on_match;
        let (budget, occ) = (&mut self.budget, &mut self.occ);
        let stop = if count == 1 {
            verify(body, self.buf, start, self.layout, self.lower, budget, occ)
                .is_some_and(|s| on_match(slot, bid, s, 1).is_break())
        } else {
            let mut report = |s, n| on_match(slot, bid, s, n).is_break();
            verify_run(body, self.buf, start, count, self.layout, self.lower, budget, occ, &mut report)
        };
        let drawn = pool_before - self.budget;
        self.group_cost.charge(group.0, group.1, drawn);
        if stop {
            self.stopped_at.get_or_insert(slot);
        }
        stop
    }

    /// [`Self::hit`] for each of the buffered `hits`, in order; `true` when
    /// `on_match` asks to stop.
    fn replay(&mut self, hits: &[SweepHit], alive: Option<&[bool]>) -> bool {
        let mut next = 0;
        while let Some(h) = hits.get(next) {
            let (value, start) = (h.value, h.start());
            // A run longer than one entry holds was pushed as consecutive
            // entries: verified as one, its interior is not cut into pieces
            // with edges of their own. A pinned body's candidates are no run.
            let mut count = h.count();
            next += 1;
            let pinned = h.pidx as usize == self.eng.partitions.len();
            while let Some(g) = hits.get(next).filter(|_| !pinned) {
                if (g.pidx, g.value, g.start()) != (h.pidx, value, start + count) {
                    break;
                }
                count += g.count();
                next += 1;
            }
            if self.hit(h.pidx as usize, value, start, count, alive) {
                return true;
            }
        }
        false
    }
}

/// The literals `e` stands for, each handed to `f` as `f(token, nocase, lo,
/// hi)` with the start positions `lo..=hi` it is asked about.
fn each_token<'b>(
    e: &'b Elem,
    nocase: bool,
    lo: usize,
    hi: usize,
    f: &mut impl FnMut(&'b [u8], bool, usize, usize),
) {
    match e {
        Elem::Bytes(b) if !b.is_empty() => f(b, nocase, lo, hi),
        Elem::Alt { opts, neg: false } => {
            for o in opts.iter().filter(|o| !o.is_empty()) {
                f(o, nocase, lo, hi);
            }
        }
        _ => {}
    }
}

/// What verifying `body` at the `count` anchor hits from `anchor` may
/// search an object of `n` bytes for: its tokens, those before the anchor
/// included. `f(token, nocase, lo, hi)` is told each with the start positions
/// `lo..=hi` it may be asked about, or a superset of them. A token is
/// searched only where what lies before it matches.
fn far_tokens<'b>(
    body: &'b Body,
    anchor: usize,
    count: usize,
    n: usize,
    f: &mut impl FnMut(&'b [u8], bool, usize, usize),
) {
    let Some(elems) = &body.elems else {
        return;
    };
    // Where the elements the verification starts with start: the pattern's
    // start for a fixed prefix, the anchor otherwise.
    let (start, from) = match body.prefix {
        Prefix::Fixed { len, .. } => (0, anchor.saturating_sub(len as usize)),
        Prefix::Floating { anchor_idx } | Prefix::Internal { anchor_idx } => (anchor_idx as usize, anchor),
    };
    // The most the elements before the one that comes take.
    let mut width = Some(0usize);
    for e in &elems[start..] {
        let hi = width.map_or(n, |w| from.saturating_add(count).saturating_add(w));
        each_token(e, body.nocase, from, hi.min(n), f);
        width = width.and_then(|w| w.checked_add(max_total_width(std::slice::from_ref(e))?));
    }
    if let Prefix::Internal { anchor_idx } = body.prefix {
        let before = &elems[..anchor_idx as usize];
        // The positions the part before the anchor starts at, and from them
        // on as the elements before the token take.
        let lo = max_total_width(before).map_or(0, |w| anchor.saturating_sub(w));
        let mut width = Some(0usize);
        for e in before {
            let hi = width.map_or(n, |w| anchor.saturating_add(count).saturating_add(w));
            each_token(e, body.nocase, lo, hi.min(n), f);
            width = width.and_then(|w| w.checked_add(max_total_width(std::slice::from_ref(e))?));
        }
    }
}

fn verify<B: ByteSource + ?Sized, L: ByteSource + ?Sized>(
    body: &Body,
    buf: &B,
    anchor_start: usize,
    layout: Option<&PeLayout>,
    lower: &L,
    budget: &mut u64,
    occ: &mut OccCache,
) -> Option<u64> {
    let start = verify_inner(body, buf, anchor_start, layout, lower, budget, occ)?;
    let Some((len, wide)) = body.word() else {
        return Some(start);
    };
    // `::f`: the match must not be glued to a longer word on either side.
    //
    // Dropping this modifier silently is not a smaller version of implementing
    // it: it makes every `::f` subsignature match as a plain substring, so the
    // signature fires on strictly more than its author asked for. Measured on
    // one live sample, `Win.Trojan.APT_Trojan_Win_REDFLARE_1` matched a 25 MB Go
    // binary where `VirtualAllocEx` occurs only ever as `FuncVirtualAllocEx` and
    // `fini` only ever inside longer identifiers. Under the real semantics its
    // `0&1&2&3&4&5` expression is false, and ClamAV agrees.
    let s = start as usize;
    let word_at = |i: usize| i < buf.len() && is_word_byte(byte_at(buf, i));
    let end = s + len;
    // A wide character is a word one when its high byte is zero. One cut off
    // by the end of the object is taken for it, as clamscan does.
    let zero_at = |i: usize| i >= buf.len() || byte_at(buf, i) == 0;
    let glued = if wide {
        (s >= 2 && word_at(s - 2) && zero_at(s - 1)) || (word_at(end) && zero_at(end + 1))
    } else {
        (s >= 1 && word_at(s - 1)) || word_at(end)
    };
    (!glued).then_some(start)
}

/// How far around an anchor hit [`verify`] can read: `(back, fwd)` with every
/// byte it reads in `anchor - back .. anchor + fwd`. `None` when a gap is
/// unbounded.
fn reach(body: &Body) -> Option<(usize, usize)> {
    let (mut back, mut fwd) = match &body.elems {
        None => (0, 0),
        Some(elems) => match body.prefix {
            Prefix::Fixed { len, .. } => {
                let len = len as usize;
                (len, max_total_width(elems)?.saturating_sub(len))
            }
            Prefix::Floating { anchor_idx } => (0, max_total_width(&elems[anchor_idx as usize..])?),
            Prefix::Internal { anchor_idx } => (
                max_total_width(&elems[..anchor_idx as usize])?,
                max_total_width(&elems[anchor_idx as usize..])?,
            ),
        },
    };
    // A marker at either end reads one byte outside the match.
    for e in body.elems.iter().flatten() {
        match e {
            Elem::Edge { side: Side::Before, .. } => back = back.saturating_add(1),
            Elem::Edge { side: Side::After, .. } => fwd = fwd.saturating_add(1),
            _ => {}
        }
    }
    // `::f` reads the character before the match and the one after its end.
    if let Some((len, wide)) = body.word() {
        let char_len = 1 + usize::from(wide);
        back += char_len;
        fwd = fwd.max(len + char_len);
    }
    Some((back, fwd))
}

/// Whether a case-insensitive body has a nibble, which is compared with the
/// raw byte, not the lowercased one the rest of the body is compared with.
fn reads_raw_nibble(body: &Body) -> bool {
    let raw = |e: &Elem| {
        matches!(
            e,
            Elem::HiNibble(_) | Elem::LoNibble(_) | Elem::AltMasked { .. }
        )
    };
    body.nocase && body.elems.iter().flatten().any(raw)
}

/// Whether the bytes `from..to` of `buf` are all one value.
fn one_value<B: ByteSource + ?Sized>(buf: &B, from: usize, to: usize) -> bool {
    let mut first = None;
    let mut same = true;
    buf.chunks(from, to, &mut |_, chunk| {
        let b = *first.get_or_insert(chunk[0]);
        same = chunk.iter().all(|&x| x == b);
        same
    });
    same
}

/// [`verify`] at every anchor hit `start..start + count` of one run of hits,
/// which [`sweep`] reports only inside a run of one byte value (lowercased,
/// for a case-insensitive anchor).
/// `on_match(first, n)` gets the matches at `first..first + n`, in order, and
/// stops the walk by returning `true`; so does a `true` return.
///
/// A hit whose whole [`reach`] lies inside the run reads the same bytes as
/// every other such hit, and passes the same offset check when the offset
/// allows it at all, so one verify answers for all of them. The hits near the
/// run's edges, and every hit of a body whose reach is unbounded, are verified
/// one by one; a body pinned to an offset only where the offset allows.
#[allow(clippy::too_many_arguments)]
fn verify_run<B: ByteSource + ?Sized, L: ByteSource + ?Sized>(
    body: &Body,
    buf: &B,
    start: usize,
    count: usize,
    layout: Option<&PeLayout>,
    lower: &L,
    budget: &mut u64,
    occ: &mut OccCache,
    on_match: &mut dyn FnMut(u64, u64) -> bool,
) -> bool {
    let end = start + count;
    // Verify the hit at `s`, and report a match as `n` of them.
    let mut one = |s: usize, n: usize| {
        verify(body, buf, s, layout, lower, budget, occ).is_some_and(|m| on_match(m, n as u64))
    };
    // The hits the offset allows, as ranges of anchor positions.
    let mut allowed: Vec<(usize, usize)> = Vec::new();
    match &body.offset {
        Offset::Any => allowed.push((start, end)),
        Offset::Constrained(_) => {
            // The pattern start sits `len` bytes before a fixed-prefix anchor
            // and at a floating one. An internal anchor has no fixed distance
            // to it (and is only chosen for unpinned bodies anyway).
            let len = match body.prefix {
                Prefix::Fixed { len, .. } => len as u64,
                Prefix::Floating { .. } => 0,
                Prefix::Internal { .. } => return (start..end).any(|s| one(s, 1)),
            };
            let clip = |lo: u64, hi: u64| {
                let lo = lo.saturating_add(len).max(start as u64);
                let hi = hi.saturating_add(len).saturating_add(1).min(end as u64);
                (lo < hi).then_some((lo as usize, hi as usize))
            };
            match start_set(&body.offset, buf.len() as u64, layout) {
                None => return false,
                Some(StartSet::Anywhere) => allowed.push((start, end)),
                Some(StartSet::Range(lo, hi)) => allowed.extend(clip(lo, hi)),
                Some(StartSet::Points(points)) => {
                    let mut points = points.to_vec();
                    points.sort_unstable();
                    points.dedup();
                    allowed.extend(points.into_iter().filter_map(|p| clip(p, p)));
                }
            }
        }
    }
    let interior = reach(body).and_then(|(back, fwd)| {
        let lo = start.checked_add(back)?;
        let hi = (end + 1).checked_sub(fwd)?;
        (lo < hi).then_some((lo, hi))
    });
    // A run of hits of a case-insensitive anchor may be uniform only once
    // lowercased, and a nibble is read from the raw byte: the interior hits
    // then read different bytes. They are verified one by one unless the raw
    // bytes of the run are one value too. Lowercasing changes letters only,
    // so any other byte of a run is that byte in the raw bytes as well.
    let interior = interior.filter(|_| {
        !reads_raw_nibble(body)
            || !lower.window(start, 1).first().is_none_or(u8::is_ascii_lowercase)
            || one_value(buf, start, end)
    });
    for (lo, hi) in allowed {
        // The interior hits within this range, or none at all.
        let (ilo, ihi) = match interior {
            Some((a, b)) if a.clamp(lo, hi) < b.clamp(lo, hi) => (a.clamp(lo, hi), b.clamp(lo, hi)),
            _ => (hi, hi),
        };
        if (lo..ilo).any(|s| one(s, 1)) || (ilo < ihi && one(ilo, ihi - ilo)) || (ihi..hi).any(|s| one(s, 1)) {
            return true;
        }
    }
    false
}

fn verify_inner<B: ByteSource + ?Sized, L: ByteSource + ?Sized>(
    body: &Body,
    buf: &B,
    anchor_start: usize,
    layout: Option<&PeLayout>,
    lower: &L,
    budget: &mut u64,
    occ: &mut OccCache,
) -> Option<u64> {
    // Pure literal: the anchor hit is already the full match; only the
    // offset constraint remains, so no budget is drawn.
    let elems = match &body.elems {
        None => {
            return offset_ok(&body.offset, anchor_start as u64, buf.len() as u64, layout)
                .then_some(anchor_start as u64);
        }
        Some(e) => e,
    };
    let filelen = buf.len() as u64;
    let off_at = |start: usize| offset_ok(&body.offset, start as u64, filelen, layout);

    // Gap-split anchored matching: no backtracking anywhere. Both directions
    // are decided by the interval simulator, which yields the identical answer in
    // polynomial time.
    //
    //  - Fixed / Floating: the pattern start is fixed by the anchor position
    //    alone, so `gap_split_match`'s boolean is the whole decision and the
    //    reported offset (hence a scan's per-body count and first-match offset)
    //    is unchanged.
    //  - Internal: the anchor sits past variable gaps, so the *forward* suffix is
    //    decided by `gap_split_match` (existence only) and the *start* by
    //    `gap_split_match_backward`, which reconstructs the byte-for-byte same
    //    start the backtracking walk returned.
    //
    // The offset constraint is checked before the simulator wherever the start
    // is known up front: an offset-pinned body whose only anchor is a common
    // run hits thousands of times per file, and all but the pinned hit are
    // rejected without running it.
    macro_rules! sim {
        ($toks:expr_2021, $at:expr_2021) => {{
            if *budget == 0 {
                mark_pool_spent();
                return None;
            }
            gap_split_match($toks, buf, $at, body.nocase, lower, budget, occ)
        }};
    }
    match body.prefix {
        Prefix::Fixed { len, .. } => {
            if anchor_start < len as usize {
                return None;
            }
            let start = anchor_start - len as usize;
            if !off_at(start) {
                return None;
            }
            sim!(elems, start).then_some(start as u64)
        }
        Prefix::Floating { anchor_idx } => {
            if !off_at(anchor_start) {
                return None;
            }
            sim!(&elems[anchor_idx as usize..], anchor_start).then_some(anchor_start as u64)
        }
        // The start is only known once the backward simulator has found it,
        // so the offset check runs last.
        Prefix::Internal { anchor_idx } => {
            if !sim!(&elems[anchor_idx as usize..], anchor_start) {
                return None;
            }
            if *budget == 0 {
                mark_pool_spent();
                return None;
            }
            gap_split_match_backward(
                &elems[..anchor_idx as usize],
                buf,
                anchor_start,
                body.nocase,
                lower,
                budget,
                occ,
            )
            .filter(|&start| off_at(start))
            .map(|start| start as u64)
        }
    }
}

fn bytes_eq(a: &[u8], b: &[u8], nocase: bool) -> bool {
    if nocase {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

fn offset_ok(off: &Offset, start: u64, filelen: u64, layout: Option<&PeLayout>) -> bool {
    match start_set(off, filelen, layout) {
        None => false,
        Some(StartSet::Anywhere) => true,
        Some(StartSet::Range(lo, hi)) => start >= lo && start <= hi,
        Some(StartSet::Points(points)) => points.contains(&start),
    }
}

/// Where an offset constraint lets a pattern start.
enum StartSet<'a> {
    Anywhere,
    /// `lo..=hi`.
    Range(u64, u64),
    /// Exactly these offsets.
    Points(&'a [u64]),
}

/// The pattern starts `off` allows in a file of `filelen` bytes; `None` when
/// it allows none.
fn start_set<'a>(off: &Offset, filelen: u64, layout: Option<&'a PeLayout>) -> Option<StartSet<'a>> {
    let window = |base: u64, shift: u64| Some(StartSet::Range(base, base.saturating_add(shift)));
    let kind = match off {
        Offset::Any => return Some(StartSet::Anywhere),
        Offset::Constrained(k) => k.as_ref(),
    };
    match *kind {
        OffsetKind::Abs { n, shift } => window(n, shift),
        // `EOF-n` anchors `n` bytes before end of file. If `n` exceeds the
        // file length the anchor is before offset 0, which is no match;
        // without this guard `saturating_sub` collapses it to offset 0 and a
        // pattern at the start of a short file would falsely match.
        OffsetKind::Eof { n, shift } => (n <= filelen).then(|| window(filelen - n, shift))?,
        OffsetKind::Ep { delta, shift } => window(add_delta(layout?.entry?, delta)?, shift),
        OffsetKind::Sec { idx, delta, shift } => {
            window(add_delta(*layout?.section_rawptrs.get(idx)?, delta)?, shift)
        }
        OffsetKind::SecLast { delta, shift } => {
            window(add_delta(*layout?.section_rawptrs.last()?, delta)?, shift)
        }
        // `SEn` constrains where the match STARTS, not where it ends: probed
        // with a two-section PE, a signature anchored `SE0:` fires on a pattern
        // that begins at the last byte of section 0 and runs on into section 1.
        // The upper bound is inclusive for the same reason: a match starting at
        // exactly `ptr + size`, i.e. the first byte of the next section, is
        // accepted. That looks like an off-by-one and reproducing it is
        // deliberate: being stricter here would drop a detection ClamAV makes.
        // `VI` is an anchor set, not a window: the match must begin exactly at
        // a version-info key. See `icon::version_info_anchors`.
        OffsetKind::VersionInfo => Some(StartSet::Points(&layout?.version_info)),
        OffsetKind::SecIn { idx } => {
            let l = layout?;
            let (p, n) = (*l.section_rawptrs.get(idx)?, *l.section_rawsizes.get(idx)?);
            Some(StartSet::Range(p, p.saturating_add(n)))
        }
    }
}

fn add_delta(base: u64, delta: i64) -> Option<u64> {
    if delta >= 0 {
        base.checked_add(delta as u64)
    } else {
        base.checked_sub(delta.unsigned_abs())
    }
}

/// Match the token program against `buf` at `pos`. Backtracks over gaps and
/// alternations; `budget` bounds total work. `nocase` folds ASCII case on
/// literal comparisons (the `i` subsig modifier). The reference the tests hold
/// [`gap_split_match`] to.
#[cfg(test)]
fn match_forward<B: ByteSource + ?Sized>(
    toks: &[Elem],
    buf: &B,
    pos: usize,
    nocase: bool,
    budget: &mut u64,
) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget -= 1;
    let (head, rest) = match toks.split_first() {
        None => return true,
        Some(x) => x,
    };
    match head {
        Elem::Bytes(b) => {
            buf.len() >= pos + b.len()
                && bytes_eq(&buf.window(pos, b.len()), b, nocase)
                && match_forward(rest, buf, pos + b.len(), nocase, budget)
        }
        Elem::AnyByte => pos < buf.len() && match_forward(rest, buf, pos + 1, nocase, budget),
        Elem::AltMasked { opts } => opts.iter().any(|o| {
            pos + o.len() <= buf.len()
                && masked_eq(o, &buf.window(pos, o.len()), nocase)
                && match_forward(rest, buf, pos + o.len(), nocase, budget)
        }),
        Elem::HiNibble(h) => {
            pos < buf.len()
                && byte_at(buf, pos) >> 4 == *h
                && match_forward(rest, buf, pos + 1, nocase, budget)
        }
        Elem::LoNibble(l) => {
            pos < buf.len()
                && byte_at(buf, pos) & 0x0f == *l
                && match_forward(rest, buf, pos + 1, nocase, budget)
        }
        &Elem::Edge { mark, side, neg } => {
            edge_holds(buf, pos, mark, side, neg) && match_forward(rest, buf, pos, nocase, budget)
        }
        Elem::Gap { min, max } => {
            let avail = buf.len().saturating_sub(pos);
            let hi = max.unwrap_or(avail).min(avail);
            if *min > hi {
                return false;
            }
            // Fast path: a gap followed by a literal. Instead of testing every
            // gap length byte-by-byte (O(gap), and budget-burning when the
            // literal is absent: the dominant cost on type-matched fan-out),
            // SIMD-search for each occurrence of that literal within the gap
            // window and recurse only there. Case-sensitive only (memmem can't
            // fold case); the `nocase` path keeps the scalar fallback.
            if !nocase
                && let Some((Elem::Bytes(lit), tail)) = rest.split_first()
                    && !lit.is_empty() {
                        let lo = pos + *min;
                        let last_start = pos + hi; // literal may start up to here
                        if lo > last_start || lo >= buf.len() {
                            return false;
                        }
                        let end = (last_start + lit.len()).min(buf.len());
                        // Greedy fast path for an UNBOUNDED gap (`*`) whose
                        // literal is itself followed by another unbounded gap (or
                        // the pattern end): the first occurrence is optimal, so no
                        // backtracking over occurrences is needed. This collapses
                        // the combinatorial blow-up of `lit*lit*lit…` chains
                        // (polymorphic-malware sigs) from exponential to linear,
                        // with identical results: if the tail can't match after
                        // the first occurrence, a later occurrence (further right,
                        // less room) can't either.
                        let greedy = max.is_none()
                            && matches!(tail.first(), None | Some(Elem::Gap { max: None, .. }));
                        if greedy {
                            return match buf.find(lit, lo, end) {
                                Some(q) => {
                                    *budget = budget.saturating_sub(1);
                                    match_forward(tail, buf, q + lit.len(), nocase, budget)
                                }
                                None => false,
                            };
                        }
                        // Non-overlapping occurrences, as `memmem::find_iter`
                        // yields them.
                        let mut from = lo;
                        while let Some(q) = buf.find(lit, from, end) {
                            if *budget == 0 {
                                return false;
                            }
                            *budget -= 1;
                            if match_forward(tail, buf, q + lit.len(), nocase, budget) {
                                return true;
                            }
                            from = q + lit.len();
                        }
                        return false;
                    }
            for g in *min..=hi {
                if match_forward(rest, buf, pos + g, nocase, budget) {
                    return true;
                }
                if *budget == 0 {
                    return false;
                }
            }
            false
        }
        Elem::Alt { opts, neg } => {
            if *neg {
                let l = opts.first().map(|o| o.len()).unwrap_or(0);
                if l == 0 || pos + l > buf.len() {
                    return false;
                }
                let cur = buf.window(pos, l);
                !opts.iter().any(|o| bytes_eq(o, &cur, nocase))
                    && match_forward(rest, buf, pos + l, nocase, budget)
            } else {
                opts.iter().any(|o| {
                    buf.len() >= pos + o.len()
                        && bytes_eq(&buf.window(pos, o.len()), o, nocase)
                        && match_forward(rest, buf, pos + o.len(), nocase, budget)
                })
            }
        }
    }
}

/// Match a token program *backward* so it ends exactly at `end`, returning the
/// start position (where the first token begins). The mirror of [`match_forward`]
/// for verifying an [`Prefix::Internal`] anchor's preceding context across
/// variable gaps. `budget` bounds backtracking work. The reference the tests
/// hold [`gap_split_match_backward`] to.
#[cfg(test)]
fn match_backward<B: ByteSource + ?Sized>(
    toks: &[Elem],
    buf: &B,
    end: usize,
    nocase: bool,
    budget: &mut u64,
) -> Option<usize> {
    if *budget == 0 {
        return None;
    }
    *budget -= 1;
    let (last, rest) = match toks.split_last() {
        None => return Some(end), // no preceding context: pattern starts at `end`
        Some(x) => x,
    };
    match last {
        Elem::Bytes(b) => {
            if end < b.len() || !bytes_eq(&buf.window(end - b.len(), b.len()), b, nocase) {
                return None;
            }
            match_backward(rest, buf, end - b.len(), nocase, budget)
        }
        Elem::AnyByte => {
            if end == 0 {
                return None;
            }
            match_backward(rest, buf, end - 1, nocase, budget)
        }
        Elem::HiNibble(h) => {
            if end == 0 || byte_at(buf, end - 1) >> 4 != *h {
                return None;
            }
            match_backward(rest, buf, end - 1, nocase, budget)
        }
        Elem::LoNibble(l) => {
            if end == 0 || byte_at(buf, end - 1) & 0x0f != *l {
                return None;
            }
            match_backward(rest, buf, end - 1, nocase, budget)
        }
        &Elem::Edge { mark, side, neg } => {
            if !edge_holds(buf, end, mark, side, neg) {
                return None;
            }
            match_backward(rest, buf, end, nocase, budget)
        }
        Elem::Gap { min, max } => {
            let hi = max.unwrap_or(end).min(end);
            if *min > hi {
                return None;
            }
            for g in *min..=hi {
                if let Some(s) = match_backward(rest, buf, end - g, nocase, budget) {
                    return Some(s);
                }
                if *budget == 0 {
                    return None;
                }
            }
            None
        }
        Elem::AltMasked { opts } => {
            for o in opts {
                if end >= o.len() && masked_eq(o, &buf.window(end - o.len(), o.len()), nocase)
                    && let Some(s) = match_backward(rest, buf, end - o.len(), nocase, budget) {
                        return Some(s);
                    }
                if *budget == 0 {
                    mark_pool_spent();
                    return None;
                }
                *budget -= 1;
            }
            None
        }
        Elem::Alt { opts, neg } => {
            if *neg {
                let l = opts.first().map(|o| o.len()).unwrap_or(0);
                if l == 0 || end < l {
                    return None;
                }
                let cur = buf.window(end - l, l);
                if opts.iter().any(|o| bytes_eq(o, &cur, nocase)) {
                    return None;
                }
                match_backward(rest, buf, end - l, nocase, budget)
            } else {
                for o in opts {
                    if end >= o.len() && bytes_eq(&buf.window(end - o.len(), o.len()), o, nocase)
                        && let Some(s) = match_backward(rest, buf, end - o.len(), nocase, budget) {
                            return Some(s);
                        }
                    if *budget == 0 {
                        return None;
                    }
                }
                None
            }
        }
    }
}

// --- Gap-split anchored matching -------------------------------------------
//
// The backtracking `match_forward` walks a wildcard body recursively:
// at every variable gap it tries each gap length (or every occurrence of the
// following literal) and recurses. On dense content a body with several large
// or unbounded gaps fans out multiplicatively, so a per-buffer step budget has
// to cut the search off (reported `LimitsExceeded`).
//
// The gap-split matcher removes the backtracking. It reads the body as a chain
// of gap-free "parts" separated by variable gaps and advances a *set* of
// reachable positions one element at a time (a Thompson-style NFA simulation):
//   - a gap-free part filters/advances the set by literal/nibble/alt matching;
//   - a variable gap expands each reachable interval into a wider interval.
// The set is kept as sorted, disjoint, inclusive position intervals, so an
// unbounded gap is a single interval expansion instead of a per-length loop,
// and "the literal that follows a gap" is found once across the whole window
// instead of once per surviving backtracking branch. The body is present iff
// the reachable set is non-empty after the last element: the *identical*
// present/absent decision the backtracking walk computes, but without the
// combinatorial blow-up, so the verify budget is (essentially) never spent.

/// Coalesce a position-interval set into sorted, disjoint form. Two intervals
/// are merged when they touch or overlap (`next.lo <= cur.hi + 1`), since the
/// positions are integers and `[a,b] ∪ [b+1,c] = [a,c]`. Keeping the set minimal
/// bounds the simulator's per-step cost.
fn coalesce(ivs: &mut Vec<(usize, usize)>) {
    if ivs.len() <= 1 {
        return;
    }
    ivs.sort_unstable();
    let mut w = 0usize;
    for r in 1..ivs.len() {
        let (lo, hi) = ivs[r];
        if lo <= ivs[w].1 + 1 {
            if hi > ivs[w].1 {
                ivs[w].1 = hi;
            }
        } else {
            w += 1;
            ivs[w] = (lo, hi);
        }
    }
    ivs.truncate(w + 1);
}

/// Per-scan memo of literal-token occurrences: the fix for redundant suffix
/// rescanning.
///
/// Every anchor hit re-verifies its bodies over suffixes that overlap the
/// previous hit's almost entirely: searched afresh each time, a repeated footer
/// anchor rescans the same megabytes tens of thousands of times per buffer.
/// The occurrences of a token do not depend on the hit, so they are memoised,
/// a block of [`OCC_BLOCK`] start positions at a time: a verify reads the
/// blocks its window covers, and searches only those no verify reached
/// before. A check around one anchor reads a block, not the whole object; a
/// gap that runs to the end of it has every block searched once, however many
/// verifies cross them. Same reachable sets as the direct search
/// (overlapping, ascending), so verdicts are unchanged.
///
/// Budget honesty is preserved: cached reads charge one unit per source
/// interval plus one per occurrence emitted, exactly as the direct path does,
/// so the per-buffer pool trips at the same verify in the same order. The
/// block searches themselves are uncharged (each is made once).
///
/// Memory is bounded: past [`MAX_OCC_TOTAL`] units (a cached run each, a few
/// per block that has any, and a few per token and per stretch of blocks
/// searched) a token falls back to the direct per-verify search, remembered
/// so later verifies go straight to it, and gives back what it held. So does,
/// for an object read through a cache, a token that would take more than an
/// [`OCC_SHARES`]th of them. Correctness is identical either way (only speed
/// differs), so no truncation flag is involved.
struct OccCache {
    /// Split by case-folding rather than keyed on `(needle, nocase)`: a tuple
    /// key has to be *built* to be looked up, so every call (cache hits
    /// included, which is nearly all of them) allocated a `Vec` for the
    /// needle. `Box<[u8]>` borrows as `[u8]`, so with one map per folding a hit
    /// is a plain `get(needle)` and only a first insert allocates.
    cs: std::collections::HashMap<Box<[u8]>, OccEntry>,
    ci: std::collections::HashMap<Box<[u8]>, OccEntry>,
    total: usize,
    /// Units allowed before memoising is refused. A field rather than
    /// the bare constant so tests can force the direct path.
    cap: usize,
    /// Units one token may take: one that occurs so often that it would take
    /// more is searched where it is asked about, which stops where the
    /// steps run out, and does not crowd the others out of the memo. All of
    /// them for an object held in memory, where a search reads nothing.
    share: usize,
    /// Tokens that verifications are likely to ask about, searched in the
    /// blocks of the walk that a token asked about is searched in.
    wished: Option<Wished>,
    /// Intervals one set of reachable positions may hold ([`reach_push`]).
    /// Not a part of the memo: every function that grows such a set has the
    /// cache, so it carries this too.
    reach: usize,
}

/// The tokens that verifications may ask about, each with the starts
/// `lo..=hi` they may ask about it for, and the blocks they were searched in.
struct Wished {
    tokens: Vec<WishedToken>,
    index: TokenIndex,
    /// The blocks searched for all of them.
    done: Searched,
}

struct WishedToken {
    needle: Box<[u8]>,
    nocase: bool,
    lo: usize,
    hi: usize,
}

/// What [`OccCache::fill`] did for a block.
#[derive(Debug, PartialEq, Eq)]
enum Fill {
    /// The memo held it already.
    Held,
    /// It was searched now.
    Searched,
    /// The token is not memoised.
    Refused,
}

/// What the memo knows about one token.
enum OccEntry {
    Held(HeldBlocks),
    /// Refused (would exceed the memory cap): direct search, immediately.
    Failed,
}

/// The blocks of a token that were searched, as ranges of block numbers.
#[derive(Default)]
struct Searched(Vec<(usize, usize)>);

impl Searched {
    fn has(&self, b: usize) -> bool {
        let i = self.0.partition_point(|r| r.1 <= b);
        self.0.get(i).is_some_and(|r| r.0 <= b)
    }

    /// The first block of `from..` that was not searched.
    fn first_missing(&self, from: usize) -> usize {
        let i = self.0.partition_point(|r| r.1 <= from);
        match self.0.get(i) {
            Some(r) if r.0 <= from => r.1,
            _ => from,
        }
    }

    /// Add the blocks `b0..b1`, merging the ranges they touch.
    fn add(&mut self, b0: usize, b1: usize) {
        let i = self.0.partition_point(|r| r.1 < b0);
        let j = self.0.partition_point(|r| r.0 <= b1);
        if i < j {
            let merged = (b0.min(self.0[i].0), b1.max(self.0[j - 1].1));
            self.0.splice(i..j, [merged]);
        } else {
            self.0.insert(i, (b0, b1));
        }
    }
}

/// What the memo holds of a token that is not refused.
#[derive(Default)]
struct HeldBlocks {
    searched: Searched,
    /// The occurrences starting in the blocks searched that have any, by block
    /// number, as [`OccRun`]s: a block with none costs nothing here.
    runs: std::collections::BTreeMap<usize, Vec<OccRun>>,
    /// What `runs` costs, in memo units.
    run_units: usize,
}

impl HeldBlocks {
    /// The memo units it takes.
    fn units(&self) -> usize {
        OCC_TOKEN_COST + self.searched.0.len() * OCC_RANGE_COST + self.run_units
    }
}

/// Start positions per block of [`OccCache`]: as many as one [`OccRun`]
/// holds, so a run found in a block is one word.
const OCC_BLOCK: usize = OccRun::MAX_LEN;

/// What a block of [`OccCache`] that holds occurrences costs against its cap,
/// in runs: a map entry is about as large as four.
const OCC_BLOCK_COST: usize = 4;

/// What a token costs, beside its blocks.
const OCC_TOKEN_COST: usize = 16;

/// How many tokens that fill the memo's units it can hold: the most one takes
/// is this fraction of it.
const OCC_SHARES: usize = 32;

/// What a range of blocks searched costs.
const OCC_RANGE_COST: usize = 2;

/// Consecutive occurrence starts `first..=last` in a word, `first << 16 |
/// (last - first)`: the size one start took before starts were grouped. A
/// longer run takes several.
#[derive(Clone, Copy)]
struct OccRun(u64);

impl OccRun {
    const MAX_LEN: usize = 1 << 16;

    /// Push `first..=last` onto `v` as runs; `false`, having pushed none of
    /// them, when that would make `v` longer than `room`.
    fn push(v: &mut Vec<OccRun>, room: usize, first: usize, last: usize) -> bool {
        let n = (last - first) / Self::MAX_LEN + 1;
        if v.len() + n > room {
            return false;
        }
        let mut at = first;
        while at <= last {
            let end = last.min(at + Self::MAX_LEN - 1);
            v.push(OccRun((at as u64) << 16 | (end - at) as u64));
            at = end + 1;
        }
        true
    }

    /// The run `first..=last`, at most [`Self::MAX_LEN`] long.
    fn new(first: usize, last: usize) -> OccRun {
        debug_assert!(first <= last && last - first < Self::MAX_LEN);
        OccRun((first as u64) << 16 | (last - first) as u64)
    }

    fn first(self) -> usize {
        (self.0 >> 16) as usize
    }

    fn last(self) -> usize {
        self.first() + (self.0 & 0xffff) as usize
    }
}

/// Cap on what the occurrence memo holds per scan, in units of a cached run
/// (8 bytes): about 32 MB.
const MAX_OCC_TOTAL: usize = 4_000_000;

/// Add the reachable positions `lo..=hi` to `out`, extending its last
/// interval when they touch it. `false`, with the scan flagged incomplete,
/// when the set holds `max` intervals ([`WholeLimits::reach`], 16 bytes each:
/// 16 MiB at the default). Only content that repeats a short pattern for
/// megabytes comes near it: positions that touch merge, so a run of one byte
/// is a single interval however long. Past it the set stops growing.
fn reach_push(out: &mut Vec<(usize, usize)>, lo: usize, hi: usize, max: usize) -> bool {
    if let Some(last) = out.last_mut()
        && lo >= last.0 && lo <= last.1.saturating_add(1) {
            last.1 = last.1.max(hi);
            return true;
        }
    if out.len() >= max {
        mark_search_cut(|| {
            format!(
                "the body-signature verifier's set of reachable positions is full ({} intervals, a share of --max-object-bytes)",
                grouped(max)
            )
        });
        return false;
    }
    out.push((lo, hi));
    true
}

/// The needle starts `qa..=qb` make `qa + l..=qb + l` reachable, for one budget
/// unit each, the way one start at a time charged them: a start is kept, then
/// the search stops once the pool is empty. The set holds `max` intervals at
/// most ([`reach_push`]).
fn reach_starts(out: &mut Vec<(usize, usize)>, budget: &mut u64, l: usize, qa: usize, qb: usize, max: usize) -> bool {
    let count = (qb - qa + 1) as u64;
    if count <= *budget {
        *budget -= count;
        return reach_push(out, qa + l, qb + l, max);
    }
    let kept = (*budget as usize).saturating_add(1);
    *budget = 0;
    mark_pool_spent();
    reach_push(out, qa + l, qa + kept - 1 + l, max);
    false
}

/// Every start of `pat` in `hay` from `lo` to `qmax` (a start the whole needle
/// fits after), overlapping and ascending, as intervals of consecutive starts:
/// `f(first, last)`, which stops the search by returning `false`, as does a
/// `false` return.
///
/// One searcher serves every search after the first rather than one per
/// occurrence. Inside a run of the byte a needle made of one byte repeats,
/// every start follows the one before, so the whole run is one interval found
/// by one search.
fn for_each_occurrence<H: ByteSource + ?Sized>(
    hay: &H,
    pat: &[u8],
    lo: usize,
    qmax: usize,
    mut f: impl FnMut(usize, usize) -> bool,
) -> bool {
    let l = pat.len();
    let end = qmax + l;
    let uniform = pat.iter().all(|&b| b == pat[0]);
    // The last start of the run of occurrences from `q`.
    let last_of = |q: usize| {
        let mut last = q;
        // Most occurrences are not followed by another: one byte says so.
        if uniform && q + l < end && byte_at(hay, q + l) == pat[0] {
            hay.chunks(q + l, end, &mut |_, chunk| {
                let same = chunk.iter().take_while(|&&b| b == pat[0]).count();
                last += same;
                same == chunk.len()
            });
        }
        last
    };
    // Built once a second search is needed: a window with one occurrence or
    // none, which is most of what verifies search, keeps the plain search and
    // its cheaper path for short haystacks.
    let mut finder = None;
    let mut from = lo;
    while from <= qmax {
        let found = match hay.as_slice() {
            Some(s) if from > lo => finder
                .get_or_insert_with(|| memchr::memmem::Finder::new(pat))
                .find(&s[from..end])
                .map(|r| from + r),
            _ => hay.find(pat, from, end),
        };
        let Some(q) = found else {
            return true;
        };
        let last = last_of(q);
        if !f(q, last) {
            return false;
        }
        from = last + 1;
    }
    true
}

impl OccCache {
    fn new() -> Self {
        Self::with_cap(MAX_OCC_TOTAL)
    }

    /// The memo of an object read through a cache, where a search of the rest
    /// of the object that was not needed costs a read of it: a token takes no
    /// more than a share of it.
    fn for_stream() -> Self {
        Self {
            share: MAX_OCC_TOTAL / OCC_SHARES,
            ..Self::new()
        }
    }

    /// A memo allowed `cap` cached runs, of which a token may take any. `0`
    /// refuses every token, forcing the direct search, which is how the
    /// differential tests reach that path on the small buffers they generate.
    fn with_cap(cap: usize) -> Self {
        Self {
            cs: std::collections::HashMap::new(),
            ci: std::collections::HashMap::new(),
            total: 0,
            cap,
            share: cap,
            wished: None,
            reach: DEFAULT_REACH,
        }
    }

    /// The same memo, its sets of reachable positions holding up to `reach`
    /// intervals.
    fn with_reach(self, reach: usize) -> Self {
        Self { reach, ..self }
    }

    /// Note the tokens that verifications are likely to ask about next, and
    /// the starts they will ask for. Whenever a block is searched for a token
    /// that is asked about, the blocks of these that the walk passes are
    /// searched too, so that the read of the object that walk makes serves
    /// them as well. Nothing is read for them otherwise: a token never asked
    /// about costs no read.
    fn wish(&mut self, tokens: impl IntoIterator<Item = (Box<[u8]>, bool, usize, usize)>) {
        let tokens: Vec<WishedToken> = tokens
            .into_iter()
            .filter(|t| !t.0.is_empty())
            .map(|(needle, nocase, lo, hi)| WishedToken { needle, nocase, lo, hi })
            .collect();
        self.wished = (!tokens.is_empty()).then(|| Wished {
            index: TokenIndex::new(tokens.iter().enumerate().map(|(i, t)| (i, &t.needle[..], t.nocase))),
            tokens,
            done: Searched::default(),
        });
    }

    /// Search block `b` of the wished tokens that cover it, while it is read
    /// for another, all in one pass over its bytes. They leave half the memo
    /// to the tokens asked about.
    fn fill_wished<B: ByteSource + ?Sized>(&mut self, buf: &B, b: usize) {
        let Some(mut w) = self.wished.take() else {
            return;
        };
        if self.total < self.cap / 2 && !w.done.has(b) && self.search_wished(&w, buf, b) {
            w.done.add(b, b + 1);
        }
        self.wished = Some(w);
    }

    /// Put block `b` of the tokens wished for into the memo; `false` when the
    /// half of it they may take is full.
    fn search_wished<B: ByteSource + ?Sized>(&mut self, w: &Wished, buf: &B, b: usize) -> bool {
        let n = buf.len();
        let s0 = b * OCC_BLOCK;
        if s0 >= n {
            return true;
        }
        let covers = |t: &WishedToken| {
            n.checked_sub(t.needle.len())
                .is_some_and(|last| t.lo / OCC_BLOCK <= b && b <= t.hi.min(last) / OCC_BLOCK)
        };
        // What the block has of them already, when the sweep went by, is
        // not searched for again.
        if w.tokens.iter().all(|t| !covers(t) || self.probe(&t.needle, t.nocase, b).is_some()) {
            return true;
        }
        let end = (s0 + OCC_BLOCK - 1 + w.index.longest).min(n);
        let hay = buf.window(s0, end - s0);
        let mut found: Vec<Vec<OccRun>> = Vec::new();
        found.resize_with(w.tokens.len(), Vec::new);
        let budget = (self.cap / 2).saturating_sub(self.total);
        let (mut units, mut over) = (0, false);
        // A block holds no more than a token may take of the memo.
        let mut frequent = vec![false; w.tokens.len()];
        w.index.find(&hay, s0, &mut |i, first, last| {
            let last = last.min(s0 + OCC_BLOCK - 1);
            if first > last || frequent[i] || !covers(&w.tokens[i]) {
                return true;
            }
            let before = found[i].len();
            if !OccRun::push(&mut found[i], self.share, first, last) {
                frequent[i] = true;
                units -= before;
                found[i] = Vec::new();
                return true;
            }
            units += found[i].len() - before;
            over = units > budget;
            !over
        });
        if over {
            return false;
        }
        for (i, t) in w.tokens.iter().enumerate() {
            if !covers(t) {
                continue;
            }
            if self.total >= self.cap / 2 {
                return false;
            }
            let of = n.checked_sub(t.needle.len()).map_or(0, |last| t.hi.min(last) / OCC_BLOCK + 1 - t.lo / OCC_BLOCK);
            match frequent[i] || self.frequent(found[i].len(), 1, of) {
                true => self.refuse(&t.needle, t.nocase),
                false => self.put(&t.needle, t.nocase, b, b + 1, &found[i]),
            };
        }
        true
    }

    /// When more than half of the memo is held, refuse the tokens that hold
    /// the most until a quarter is. Those are the ones that occur the most,
    /// which a search where they are asked about does well, and what the
    /// others are searched in ahead of the walk is the half the tokens asked
    /// about leave.
    fn shed_over_half(&mut self) {
        if self.total < self.cap / 2 {
            return;
        }
        let mut held: Vec<(usize, bool, Box<[u8]>)> = Vec::new();
        for (nocase, map) in [(false, &self.cs), (true, &self.ci)] {
            for (needle, e) in map {
                if let OccEntry::Held(h) = e {
                    held.push((h.units(), nocase, needle.clone()));
                }
            }
        }
        held.sort_unstable_by_key(|(units, ..)| std::cmp::Reverse(*units));
        for (_, nocase, needle) in held {
            if self.total <= self.cap / 4 {
                break;
            }
            self.refuse(&needle, nocase);
        }
    }

    /// Whether a token found `runs` times in `blocks` blocks would take more
    /// of the memo than a token may, in the `of` blocks it is asked about.
    fn frequent(&self, runs: usize, blocks: usize, of: usize) -> bool {
        runs.saturating_mul(of) / blocks.max(1) > self.share
    }

    /// What the memo says about block `b` of a token, if it can say without a
    /// search: it holds it, or refuses the token.
    fn probe(&self, needle: &[u8], nocase: bool, b: usize) -> Option<Fill> {
        let map = if nocase { &self.ci } else { &self.cs };
        match map.get(needle) {
            Some(OccEntry::Failed) => Some(Fill::Refused),
            Some(OccEntry::Held(h)) if h.searched.has(b) => Some(Fill::Held),
            _ => None,
        }
    }

    /// Search block `b` of `needle`'s starts into the memo, unless it holds
    /// it. `folded` keeps the lowercased needle across calls.
    #[allow(clippy::too_many_arguments)]
    fn fill<B: ByteSource + ?Sized, L: ByteSource + ?Sized>(
        &mut self,
        buf: &B,
        lower: &L,
        needle: &[u8],
        nocase: bool,
        b: usize,
        folded: &mut Option<Vec<u8>>,
    ) -> Fill {
        if let Some(known) = self.probe(needle, nocase, b) {
            return known;
        }
        let last_start = buf.len() - needle.len();
        // Bounded by what is left of the cap, so what the cap exists to
        // bound cannot be built oversized first and measured after.
        let room = (self.cap - self.total.min(self.cap)).min(self.share);
        let (s0, s1) = (b * OCC_BLOCK, ((b + 1) * OCC_BLOCK - 1).min(last_start));
        let mut runs = Vec::new();
        let mut push = |q, last| OccRun::push(&mut runs, room, q, last);
        let whole = if nocase {
            let pat = folded.get_or_insert_with(|| needle.to_ascii_lowercase());
            for_each_occurrence(lower, pat, s0, s1, &mut push)
        } else {
            for_each_occurrence(buf, needle, s0, s1, &mut push)
        };
        if !whole {
            return self.refuse(needle, nocase);
        }
        let blocks = if runs.is_empty() { Vec::new() } else { vec![(b, runs)] };
        self.store(needle, nocase, b, b + 1, blocks)
    }

    /// Put `runs`, the occurrences of `needle` that start in blocks `b0..b1`,
    /// ascending, into the memo; those of a block it holds are left as they
    /// are.
    fn put(&mut self, needle: &[u8], nocase: bool, b0: usize, b1: usize, runs: &[OccRun]) -> Fill {
        debug_assert!(runs.windows(2).all(|w| w[0].last() < w[1].first()));
        let mut blocks: Vec<(usize, Vec<OccRun>)> = Vec::new();
        for r in runs {
            let (mut first, last) = (r.first(), r.last());
            while first <= last {
                let b = first / OCC_BLOCK;
                let part = last.min((b + 1) * OCC_BLOCK - 1);
                debug_assert!((b0..b1).contains(&b));
                match blocks.last_mut() {
                    Some((last_b, v)) if *last_b == b => v.push(OccRun::new(first, part)),
                    _ => blocks.push((b, vec![OccRun::new(first, part)])),
                }
                first = part + 1;
            }
        }
        self.store(needle, nocase, b0, b1, blocks)
    }

    /// Hold blocks `b0..b1` of a token as searched, `blocks` being those of
    /// them that have occurrences. Refuses the token, giving back what it
    /// held, when the memo has not the room.
    fn store(
        &mut self,
        needle: &[u8],
        nocase: bool,
        b0: usize,
        b1: usize,
        blocks: Vec<(usize, Vec<OccRun>)>,
    ) -> Fill {
        let room_left = |total: usize, cap: usize| cap - total.min(cap);
        let map = if nocase { &mut self.ci } else { &mut self.cs };
        // Looked up by borrowed slice, so a hit allocates nothing.
        if !map.contains_key(needle) {
            let fits = room_left(self.total, self.cap) >= OCC_TOKEN_COST;
            let entry = if fits { OccEntry::Held(HeldBlocks::default()) } else { OccEntry::Failed };
            map.insert(needle.into(), entry);
            self.total += OCC_TOKEN_COST;
        }
        let Some(OccEntry::Held(held)) = map.get_mut(needle) else {
            return Fill::Refused;
        };
        if held.searched.first_missing(b0) >= b1 {
            return Fill::Held;
        }
        let before = held.units();
        let room = room_left(self.total, self.cap);
        let fresh: Vec<_> = blocks.into_iter().filter(|(b, _)| !held.searched.has(*b)).collect();
        held.searched.add(b0, b1);
        for (b, runs) in fresh {
            held.run_units += runs.len() + OCC_BLOCK_COST;
            held.runs.insert(b, runs);
        }
        let after = held.units();
        if after > before + room || after > self.share {
            // What it held is what the memo counted before this.
            map.insert(needle.into(), OccEntry::Failed);
            self.total = self.total + OCC_TOKEN_COST - before;
            return Fill::Refused;
        }
        self.total = self.total + after - before;
        Fill::Searched
    }

    /// Refuse a token: what it held is given back.
    fn refuse(&mut self, needle: &[u8], nocase: bool) -> Fill {
        let map = if nocase { &mut self.ci } else { &mut self.cs };
        let held = match map.insert(needle.into(), OccEntry::Failed) {
            Some(OccEntry::Held(h)) => h.units(),
            Some(OccEntry::Failed) => OCC_TOKEN_COST,
            None => 0,
        };
        self.total = self.total + OCC_TOKEN_COST - held;
        Fill::Refused
    }

    /// Hand `f` the occurrences of `needle` (in `lower` when `nocase`: same
    /// length, so positions line up with `buf`) whose start lies in
    /// `lo..=qmax`, as runs of starts clipped to it, ascending. `None` when the
    /// token is not memoised, and nothing was handed over: the caller searches
    /// directly. Otherwise whether `f` let the walk reach the end.
    ///
    /// Every block the range covers is searched before anything is handed
    /// over, so a token refused midway has reported nothing twice.
    #[allow(clippy::too_many_arguments)]
    fn visit<B: ByteSource + ?Sized, L: ByteSource + ?Sized>(
        &mut self,
        buf: &B,
        lower: &L,
        needle: &[u8],
        nocase: bool,
        lo: usize,
        qmax: usize,
        mut f: impl FnMut(usize, usize) -> bool,
    ) -> Option<bool> {
        if self.cap == 0 {
            return None;
        }
        let range = lo / OCC_BLOCK..=qmax / OCC_BLOCK;
        let mut folded = None;
        let mut b = *range.start();
        loop {
            let map = if nocase { &self.ci } else { &self.cs };
            b = match map.get(needle) {
                Some(OccEntry::Failed) => return None,
                Some(OccEntry::Held(held)) => held.searched.first_missing(b),
                None => b,
            };
            if b > *range.end() {
                break;
            }
            match self.fill(buf, lower, needle, nocase, b, &mut folded) {
                Fill::Refused => return None,
                Fill::Searched => self.fill_wished(buf, b),
                Fill::Held => {}
            }
            b += 1;
        }
        let map = if nocase { &self.ci } else { &self.cs };
        let Some(OccEntry::Held(held)) = map.get(needle) else {
            return None;
        };
        for runs in held.runs.range(range).map(|(_, runs)| runs) {
            let first = runs.partition_point(|r| r.last() < lo);
            for r in runs[first..].iter().take_while(|r| r.first() <= qmax) {
                if !f(r.first().max(lo), r.last().min(qmax)) {
                    return Some(false);
                }
            }
        }
        Some(true)
    }
}

/// Advance a reachable set across a literal `needle` (length ≥ 1): for every
/// start position `q` in the set with `buf[q..q+L] == needle` (ASCII-folded when
/// `nocase`), the position `q+L` is reachable next. `nocase` searches the
/// pre-lowercased `lower` haystack (positions line up with `buf`). Charges one
/// budget unit per source interval plus one per occurrence found; on exhaustion
/// it flags truncation and returns whatever was found so the scan is never a
/// silent clean.
///
/// Occurrences come from the per-scan [`OccCache`] (each block of the object
/// searched once per token per scan) rather than a fresh `memmem` per
/// interval, which is what made repeated-anchor verifies rescan the same
/// suffixes thousands of times.
#[allow(clippy::too_many_arguments)]
fn advance_literal<B: ByteSource + ?Sized, L: ByteSource + ?Sized>(
    cur: &[(usize, usize)],
    buf: &B,
    lower: &L,
    needle: &[u8],
    nocase: bool,
    out: &mut Vec<(usize, usize)>,
    budget: &mut u64,
    occ: &mut OccCache,
) {
    let n = buf.len();
    let l = needle.len();
    if l == 0 || l > n {
        return;
    }
    let last_start = n - l; // greatest position a length-l needle can start at
    let max = occ.reach;
    for (k, &(lo, hi)) in cur.iter().enumerate() {
        if lo > last_start {
            continue;
        }
        if *budget == 0 {
            mark_pool_spent();
            return;
        }
        *budget -= 1;
        let qmax = hi.min(last_start);
        // Ascending, so `out` keeps the order the direct search produces
        // (matters only for determinism of downstream first-match offsets,
        // which read minima).
        let visit = |a, b| reach_starts(out, budget, l, a, b, max);
        match occ.visit(buf, lower, needle, nocase, lo, qmax, visit) {
            Some(true) => continue,
            Some(false) => return,
            None => {}
        }
        // Not memoised: this interval and the rest are searched directly,
        // this one's unit already charged.
        *budget += 1;
        advance_literal_direct(&cur[k..], buf, lower, needle, nocase, out, budget, max);
        return;
    }
}

/// [`advance_literal`] with a `memmem` search per interval.
#[allow(clippy::too_many_arguments)]
fn advance_literal_direct<B: ByteSource + ?Sized, L: ByteSource + ?Sized>(
    cur: &[(usize, usize)],
    buf: &B,
    lower: &L,
    needle: &[u8],
    nocase: bool,
    out: &mut Vec<(usize, usize)>,
    budget: &mut u64,
    max_reach: usize,
) {
    let l = needle.len();
    let last_start = buf.len() - l;
    let folded;
    let pat: &[u8] = if nocase {
        folded = needle.to_ascii_lowercase();
        &folded
    } else {
        needle
    };
    for &(lo, hi) in cur {
        if lo > last_start {
            continue;
        }
        if *budget == 0 {
            mark_pool_spent();
            return;
        }
        *budget -= 1;
        let qmax = hi.min(last_start);
        // Every start position `q` in `[lo, qmax]` with a needle occurrence
        // becomes the reachable position `q+L`. Occurrences are enumerated
        // *overlapping*, so a self-overlapping needle like `aa` in `aaa` yields
        // every start: the reachable set is the exact union the token program
        // admits, never a non-overlapping subset.
        let whole = if nocase {
            for_each_occurrence(lower, pat, lo, qmax, |qa, qb| reach_starts(out, budget, l, qa, qb, max_reach))
        } else {
            for_each_occurrence(buf, pat, lo, qmax, |qa, qb| reach_starts(out, budget, l, qa, qb, max_reach))
        };
        if !whole {
            return;
        }
    }
}

/// Advance over an alternation whose branches carry nibble wildcards. Unlike a
/// literal branch there is no substring search to lean on, so every start
/// position in the reachable set is tested against every branch, charged to the
/// step budget the same way a nibble class is.
fn advance_masked_alt<B: ByteSource + ?Sized>(
    cur: &[(usize, usize)],
    buf: &B,
    opts: &[Vec<(u8, u8)>],
    nocase: bool,
    out: &mut Vec<(usize, usize)>,
    budget: &mut u64,
    max_reach: usize,
) {
    let n = buf.len();
    for &(lo, hi) in cur {
        if lo > n {
            continue;
        }
        for branch in opts {
            let w = branch.len();
            // An empty branch consumes nothing: every reachable position stays
            // reachable. This is the `(abc|)` "optional run" form.
            if w == 0 {
                if !reach_push(out, lo, hi.min(n), max_reach) {
                    return;
                }
                continue;
            }
            if w > n {
                continue;
            }
            let qmax = hi.min(n - w);
            if lo > qmax {
                continue;
            }
            if *budget == 0 {
                mark_pool_spent();
                return;
            }
            // A window at a time, each running `w - 1` bytes into the next so
            // every start in it has its whole branch to compare.
            let mut q0 = lo;
            while q0 <= qmax {
                let starts = (qmax - q0 + 1).min(byte_source::CHUNK);
                let win = buf.window(q0, starts + w - 1);
                for k in 0..starts {
                    if masked_eq(branch, &win[k..k + w], nocase)
                        && !reach_push(out, q0 + k + w, q0 + k + w, max_reach)
                    {
                        return;
                    }
                }
                q0 += starts;
            }
            *budget = budget.saturating_sub((qmax - lo + 1) as u64);
        }
    }
}

/// Advance a reachable set across a single-byte class (`AnyByte`, `HiNibble`,
/// `LoNibble`). `AnyByte` is a pure interval shift (no content test); the nibble
/// classes test each position in the interval. Charges per source interval, plus
/// per position scanned for the nibble classes.
fn advance_class<B: ByteSource + ?Sized>(
    cur: &[(usize, usize)],
    buf: &B,
    elem: &Elem,
    out: &mut Vec<(usize, usize)>,
    budget: &mut u64,
    max_reach: usize,
) {
    let n = buf.len();
    for &(lo, hi) in cur {
        if lo >= n {
            continue; // no byte to consume at end of buffer
        }
        if *budget == 0 {
            mark_pool_spent();
            return;
        }
        *budget -= 1;
        let qmax = hi.min(n - 1);
        let (mask, want) = match *elem {
            Elem::AnyByte => {
                if !reach_push(out, lo + 1, qmax + 1, max_reach) {
                    return;
                }
                continue;
            }
            Elem::HiNibble(h) => (0xf0, h << 4),
            Elem::LoNibble(l) => (0x0f, l),
            _ => unreachable!("advance_class only handles single-byte classes"),
        };
        let mut full = false;
        buf.chunks(lo, qmax + 1, &mut |at, chunk| {
            for (k, &b) in chunk.iter().enumerate() {
                if b & mask == want && !reach_push(out, at + k + 1, at + k + 1, max_reach) {
                    full = true;
                    return false;
                }
            }
            true
        });
        if full {
            return;
        }
        *budget = budget.saturating_sub((qmax - lo + 1) as u64);
    }
}

/// Advance a reachable set across a negated alternation `!(o0|o1|…)`: all
/// options share one length `l`, and a position `q` advances to `q+l` iff the
/// `l`-byte window at `q` equals *none* of them. Each source interval shifts by
/// `l` and then has the (few) excluded end-positions, where a window did match
/// an option, carved out, so the result stays a compact interval set.
#[allow(clippy::too_many_arguments)]
fn advance_neg_alt<B: ByteSource + ?Sized, L: ByteSource + ?Sized>(
    cur: &[(usize, usize)],
    buf: &B,
    lower: &L,
    opts: &[Vec<u8>],
    nocase: bool,
    out: &mut Vec<(usize, usize)>,
    budget: &mut u64,
    occ: &mut OccCache,
) {
    let max_reach = occ.reach;
    let n = buf.len();
    let l = match opts.first() {
        Some(o) if !o.is_empty() => o.len(),
        _ => return,
    };
    if l > n {
        return;
    }
    let last_start = n - l;
    let folded: Vec<Vec<u8>> = if nocase {
        opts.iter().map(|o| o.to_ascii_lowercase()).collect()
    } else {
        Vec::new()
    };
    let pats: &[Vec<u8>] = if nocase { &folded } else { opts };
    let mut excluded: Vec<(usize, usize)> = Vec::new();
    for &(lo, hi) in cur {
        if lo > last_start {
            continue;
        }
        if *budget == 0 {
            mark_pool_spent();
            return;
        }
        *budget -= 1;
        let qmax = hi.min(last_start);
        // End-positions of windows in [lo,qmax] that DO match an option: these
        // are the holes punched out of the shifted interval. Held as intervals,
        // so a run of matching windows is one hole.
        excluded.clear();
        for pat in pats {
            let mut hole = |qa: usize, qb: usize| reach_push(&mut excluded, qa + l, qb + l, max_reach);
            // A long interval is most often what is left of the object after a
            // gap, asked about again at each anchor hit: read from the memo.
            let known = if qmax - lo >= OCC_BLOCK {
                occ.visit(buf, lower, pat, nocase, lo, qmax, &mut hole)
            } else {
                None
            };
            let whole = match known {
                Some(whole) => whole,
                None if nocase => for_each_occurrence(lower, pat, lo, qmax, hole),
                None => for_each_occurrence(buf, pat, lo, qmax, hole),
            };
            if !whole {
                return;
            }
        }
        coalesce(&mut excluded);
        let holes: usize = excluded.iter().map(|&(a, b)| b - a + 1).sum();
        *budget = budget.saturating_sub(holes as u64);
        // The shifted interval [lo+l, qmax+l] minus the excluded points.
        let (a, b) = (lo + l, qmax + l);
        let mut cursor = a;
        for &(e0, e1) in &excluded {
            if e0 > cursor && !reach_push(out, cursor, e0 - 1, max_reach) {
                return;
            }
            cursor = e1 + 1;
        }
        if cursor <= b && !reach_push(out, cursor, b, max_reach) {
            return;
        }
    }
}

/// Advance a reachable set across a variable gap `{min,max}` (unbounded when
/// `max` is `None`). Each interval `[lo,hi]` expands to `[lo+min,
/// min(hi+max, n)]` (the union over every start position of its reachable gap
/// window), clamped to the buffer length `n`.
/// The positions of `cur` at which the marker holds.
fn advance_edge<B: ByteSource + ?Sized>(
    cur: &[(usize, usize)],
    buf: &B,
    (mark, side, neg): (Mark, Side, bool),
    out: &mut Vec<(usize, usize)>,
    budget: &mut u64,
    max_reach: usize,
) {
    let n = buf.len();
    // How far a position is past the byte it looks at.
    let past = usize::from(side == Side::Before);
    for &(lo, hi) in cur {
        if *budget == 0 {
            mark_pool_spent();
            return;
        }
        *budget -= 1;
        // The end of the object, where there is no byte to look at.
        if past == 1 && lo == 0 && !neg && !reach_push(out, 0, 0, max_reach) {
            return;
        }
        let (from, to) = (lo.max(past) - past, (hi + 1).saturating_sub(past).min(n));
        let mut full = false;
        if from < to {
            buf.chunks(from, to, &mut |at, chunk| {
                for (k, &b) in chunk.iter().enumerate() {
                    let p = at + k + past;
                    if mark.holds(b, side, neg) && !reach_push(out, p, p, max_reach) {
                        full = true;
                        return false;
                    }
                }
                true
            });
            *budget = budget.saturating_sub((to - from) as u64);
        }
        if full || (past == 0 && hi >= n && !neg && !reach_push(out, n, n, max_reach)) {
            return;
        }
    }
}

fn advance_gap(cur: &[(usize, usize)], min: usize, max: Option<usize>, n: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::with_capacity(cur.len());
    for &(lo, hi) in cur {
        let Some(newlo) = lo.checked_add(min).filter(|&l| l <= n) else {
            continue;
        };
        let newhi = match max {
            Some(m) => hi.saturating_add(m).min(n),
            None => n,
        };
        if newlo <= newhi {
            out.push((newlo, newhi));
        }
    }
    coalesce(&mut out);
    out
}

/// Decide whether `toks` matches `buf` starting at `pos`, by advancing a set of
/// reachable positions element by element (see the module note above). Returns
/// `true` iff some position remains reachable after the final element: the same
/// answer [`match_forward`] computes, without its backtracking. `budget` (the
/// per-buffer pool) is charged the exact search work; if it is exhausted the
/// scan is flagged truncated and a conservative `false` is returned, so an
/// incomplete search can never be reported a silent clean.
fn gap_split_match<B: ByteSource + ?Sized, L: ByteSource + ?Sized>(
    toks: &[Elem],
    buf: &B,
    pos: usize,
    nocase: bool,
    lower: &L,
    budget: &mut u64,
    occ: &mut OccCache,
) -> bool {
    let mut cur: Vec<(usize, usize)> = vec![(pos, pos)];
    let mut next: Vec<(usize, usize)> = Vec::new();
    for tok in toks {
        if cur.is_empty() {
            return false;
        }
        if *budget == 0 {
            mark_pool_spent();
            return false;
        }
        match tok {
            Elem::Bytes(b) => {
                next.clear();
                advance_literal(&cur, buf, lower, b, nocase, &mut next, budget, occ);
                coalesce(&mut next);
                std::mem::swap(&mut cur, &mut next);
            }
            Elem::Alt { opts, neg: false } => {
                next.clear();
                for o in opts {
                    // An empty branch is the `(abc|)` optional-run form: it
                    // consumes nothing, so every reachable position stays
                    // reachable. `advance_literal` cannot express that: it
                    // searches for a needle, and there is none.
                    if o.is_empty() {
                        next.extend_from_slice(&cur);
                    } else {
                        advance_literal(&cur, buf, lower, o, nocase, &mut next, budget, occ);
                    }
                }
                coalesce(&mut next);
                std::mem::swap(&mut cur, &mut next);
            }
            Elem::AnyByte | Elem::HiNibble(_) | Elem::LoNibble(_) => {
                next.clear();
                advance_class(&cur, buf, tok, &mut next, budget, occ.reach);
                coalesce(&mut next);
                std::mem::swap(&mut cur, &mut next);
            }
            Elem::Alt { opts, neg: true } => {
                next.clear();
                advance_neg_alt(&cur, buf, lower, opts, nocase, &mut next, budget, occ);
                coalesce(&mut next);
                std::mem::swap(&mut cur, &mut next);
            }
            Elem::AltMasked { opts } => {
                next.clear();
                advance_masked_alt(&cur, buf, opts, nocase, &mut next, budget, occ.reach);
                coalesce(&mut next);
                std::mem::swap(&mut cur, &mut next);
            }
            Elem::Gap { min, max } => {
                cur = advance_gap(&cur, *min, *max, buf.len());
            }
            &Elem::Edge { mark, side, neg } => {
                next.clear();
                advance_edge(&cur, buf, (mark, side, neg), &mut next, budget, occ.reach);
                coalesce(&mut next);
                std::mem::swap(&mut cur, &mut next);
            }
        }
    }
    !cur.is_empty()
}

/// Sum of the tokens' maximum byte widths, or `None` when one of them can
/// consume an unbounded run (an open-ended gap).
fn max_total_width(toks: &[Elem]) -> Option<usize> {
    let mut sum = 0usize;
    for t in toks {
        let w = match t {
            Elem::Bytes(b) => b.len(),
            Elem::AnyByte | Elem::HiNibble(_) | Elem::LoNibble(_) => 1,
            Elem::Gap { max: Some(m), .. } => *m,
            Elem::Gap { max: None, .. } => return None,
            Elem::Edge { .. } => 0,
            Elem::Alt { opts, .. } => opts.iter().map(|o| o.len()).max().unwrap_or(0),
            Elem::AltMasked { opts } => opts.iter().map(|o| o.len()).max().unwrap_or(0),
        };
        sum = sum.checked_add(w)?;
    }
    Some(sum)
}

/// Greatest position `p` in a coalesced (sorted, disjoint) interval set with
/// `lo <= p <= hi`. `O(log n)`.
fn set_max_in(ivs: &[(usize, usize)], lo: usize, hi: usize) -> Option<usize> {
    if lo > hi {
        return None;
    }
    // The rightmost interval that starts at or before `hi` is the only candidate:
    // the set is sorted and disjoint, so every earlier interval ends sooner.
    let idx = ivs.partition_point(|&(l, _)| l <= hi);
    let &(_, h) = ivs[..idx].last()?;
    (h >= lo).then(|| h.min(hi))
}

/// Membership test on a coalesced (sorted, disjoint) interval set.
fn set_contains(ivs: &[(usize, usize)], p: usize) -> bool {
    set_max_in(ivs, p, p).is_some()
}

/// The non-backtracking counterpart of [`match_backward`]: match `toks` ending
/// exactly at `end` and return the pattern start, walking right-to-left across
/// the pre-anchor context without ever backtracking.
///
/// It returns the *byte-for-byte same start* the backtracking walk returns, not
/// merely some valid one, so a body's reported offset is unchanged. Two passes:
///
///  1. **Reachability (forward).** `reach[i]` is the set of positions at which
///     `toks[..i]` can finish, seeded with every position the pattern start could
///     possibly occupy. `reach[i]` is therefore exactly "the positions from which
///     the remaining leftward tokens can still complete": the fact the
///     backtracking walk rediscovers by trial and error at every gap. Computed
///     with the same interval-set machinery as [`gap_split_match`], so an
///     unbounded gap is one interval expansion rather than a per-length loop.
///  2. **Reconstruction (backward).** Walk the tokens last-to-first, at each step
///     taking the *first* choice the backtracking walk would have taken (for a
///     gap the shortest length, for an alternation the earliest option), but
///     accepting it only if it lands in `reach[i]`. Same exploration order plus
///     perfect lookahead, so the first solution found is the same one, reached
///     without ever exploring a dead branch.
///
/// Polynomial in the buffer and token count, so it draws from the simulator pool
/// rather than the tight backtracking pool.
fn gap_split_match_backward<B: ByteSource + ?Sized, L: ByteSource + ?Sized>(
    toks: &[Elem],
    buf: &B,
    end: usize,
    nocase: bool,
    lower: &L,
    budget: &mut u64,
    occ: &mut OccCache,
) -> Option<usize> {
    if toks.is_empty() {
        return Some(end); // no preceding context: the pattern starts at `end`
    }
    // The pattern start cannot sit further left than `end` minus everything the
    // tokens could consume (the whole prefix when a gap is open-ended).
    let lo0 = match max_total_width(toks) {
        Some(w) => end.saturating_sub(w),
        None => 0,
    };

    let mut reach: Vec<Vec<(usize, usize)>> = Vec::with_capacity(toks.len() + 1);
    reach.push(vec![(lo0, end)]);
    for tok in toks {
        let cur = reach.last().expect("seeded above");
        if cur.is_empty() {
            return None;
        }
        if *budget == 0 {
            mark_pool_spent();
            return None;
        }
        let mut next = Vec::new();
        match tok {
            Elem::Bytes(b) => {
                advance_literal(cur, buf, lower, b, nocase, &mut next, budget, occ);
                coalesce(&mut next);
            }
            Elem::Alt { opts, neg: false } => {
                for o in opts {
                    if o.is_empty() {
                        next.extend_from_slice(cur);
                    } else {
                        advance_literal(cur, buf, lower, o, nocase, &mut next, budget, occ);
                    }
                }
                coalesce(&mut next);
            }
            Elem::AnyByte | Elem::HiNibble(_) | Elem::LoNibble(_) => {
                advance_class(cur, buf, tok, &mut next, budget, occ.reach);
                coalesce(&mut next);
            }
            Elem::Alt { opts, neg: true } => {
                advance_neg_alt(cur, buf, lower, opts, nocase, &mut next, budget, occ);
                coalesce(&mut next);
            }
            Elem::AltMasked { opts } => {
                advance_masked_alt(cur, buf, opts, nocase, &mut next, budget, occ.reach);
                coalesce(&mut next);
            }
            Elem::Gap { min, max } => {
                next = advance_gap(cur, *min, *max, buf.len());
            }
            &Elem::Edge { mark, side, neg } => {
                advance_edge(cur, buf, (mark, side, neg), &mut next, budget, occ.reach);
                coalesce(&mut next);
            }
        }
        reach.push(next);
    }
    if !set_contains(&reach[toks.len()], end) {
        return None;
    }

    let mut cur = end;
    for i in (0..toks.len()).rev() {
        let need = reach[i].as_slice();
        let q = match &toks[i] {
            // Fixed-width tokens have a single predecessor. It is necessarily in
            // `reach[i]` (the forward pass only produced `cur` from it), so the
            // membership check is a debug-only assertion.
            Elem::Bytes(b) => {
                if cur < b.len() || !bytes_eq(&buf.window(cur - b.len(), b.len()), b, nocase) {
                    return None;
                }
                cur - b.len()
            }
            Elem::AnyByte => {
                if cur == 0 {
                    return None;
                }
                cur - 1
            }
            Elem::HiNibble(h) => {
                if cur == 0 || byte_at(buf, cur - 1) >> 4 != *h {
                    return None;
                }
                cur - 1
            }
            Elem::LoNibble(l) => {
                if cur == 0 || byte_at(buf, cur - 1) & 0x0f != *l {
                    return None;
                }
                cur - 1
            }
            Elem::Alt { opts, neg: true } => {
                let l = opts.first().map(|o| o.len()).unwrap_or(0);
                if l == 0 || cur < l {
                    return None;
                }
                let w = buf.window(cur - l, l);
                if opts.iter().any(|o| bytes_eq(o, &w, nocase)) {
                    return None;
                }
                cur - l
            }
            // The backtracking walk tries gap lengths ascending from `min`, so it
            // takes the shortest gap that still admits a full match, i.e. the
            // *greatest* reachable position in `[cur - hi, cur - min]`. One
            // binary search replaces that loop.
            &Elem::Edge { mark, side, neg } => {
                if !edge_holds(buf, cur, mark, side, neg) {
                    return None;
                }
                cur
            }
            Elem::Gap { min, max } => {
                let hi = max.unwrap_or(cur).min(cur);
                if *min > hi {
                    return None;
                }
                set_max_in(need, cur - hi, cur - *min)?
            }
            // The walk tries options in declaration order and keeps the first
            // that completes; same order here, gated on reachability.
            Elem::Alt { opts, neg: false } => {
                let mut found = None;
                for o in opts {
                    if cur >= o.len()
                        && bytes_eq(&buf.window(cur - o.len(), o.len()), o, nocase)
                        && set_contains(need, cur - o.len())
                    {
                        found = Some(cur - o.len());
                        break;
                    }
                }
                found?
            }
            Elem::AltMasked { opts } => {
                let mut found = None;
                for o in opts {
                    if cur >= o.len()
                        && masked_eq(o, &buf.window(cur - o.len(), o.len()), nocase)
                        && set_contains(need, cur - o.len())
                    {
                        found = Some(cur - o.len());
                        break;
                    }
                }
                found?
            }
        };
        debug_assert!(
            set_contains(need, q),
            "reconstruction left the reachable set at token {i}"
        );
        cur = q;
    }
    Some(cur)
}

// --- Logical-signature expression evaluation -------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Cmp {
    Eq,
    Gt,
    Lt,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grams::{anchor_score, MIN_SKIP_RUN, NO_RUN_COLLAPSE};

    /// A pool for a verify run by hand.
    const SIM_BUDGET: u64 = 500_000_000;

    /// A part of an object is read as the object is asked to read: a pass over
    /// the part is a pass over the object, and so is a search in it.
    #[test]
    fn a_part_of_an_object_passes_and_searches_as_the_object_does() {
        use crate::byte_source::CHUNK;
        use crate::byte_source::spied::Spy;
        let mut data: Vec<u8> = (0..3 * CHUNK + 150).map(|i| (i % 200) as u8).collect();
        data[2 * CHUNK + 7..2 * CHUNK + 13].copy_from_slice(b"needle");
        let spy = Spy::new(&data);
        let part = Part {
            src: &spy,
            lo: 100,
            len: 3 * CHUNK,
        };
        let mut got = Vec::new();
        part.chunks(10, usize::MAX, &mut |at, c| {
            assert_eq!(at, 10 + got.len());
            got.extend_from_slice(c);
            true
        });
        assert!(got == data[110..100 + 3 * CHUNK]);
        assert_eq!(spy.reads(), (0, 1));
        // The needle is at 8099 of the part, and is found only whole in the
        // range asked.
        let at = 2 * CHUNK + 7 - 100;
        assert_eq!(part.find(b"needle", 0, usize::MAX), Some(at));
        assert_eq!(part.find(b"needle", at - 50, usize::MAX), Some(at));
        assert_eq!(part.find(b"needle", 0, at + 5), None);
        assert_eq!(part.find(b"needle", 0, at + 6), Some(at));
        assert_eq!(part.find(b"needle", at + 1, usize::MAX), None);
        assert_eq!(spy.searches(), 5);
    }

    /// A part of an object says what the object says that a limit stopped.
    #[test]
    fn a_part_of_a_stopped_object_says_so() {
        use crate::byte_source::stopped::{Stopped, says_what_the_source_under_it_says};
        let stopped = Stopped(100);
        let part = Part {
            src: &stopped,
            lo: 10,
            len: 50,
        };
        says_what_the_source_under_it_says(&part);
        let fine = vec![1u8; 100];
        let part = Part {
            src: &fine,
            lo: 10,
            len: 50,
        };
        assert!(part.limit_hit().is_none() && part.read_error().is_none());
    }

    thread_local! {
        /// Builds on this thread pin no body: the reference the pinned
        /// bodies' checks are held to.
        pub(super) static NO_PINS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// A body its offset pins is found where it matches, and only there, as
    /// the sweep found it: at a fixed offset, in a window stepped through or
    /// searched, from the end, the entry point or a section, in either case,
    /// and as a logical signature's subsignature.
    #[test]
    fn pinned_bodies_match_as_swept_ones_did() {
        let mut rng = Rng(0x5EED_0F0F_F5E7);
        let layout = PeLayout {
            entry: Some(700),
            section_rawptrs: vec![512, 1500],
            section_rawsizes: vec![988, 2000],
            version_info: Vec::new(),
        };
        let lits: [&[u8]; 6] = [b"\x00\x00\x00", b"\x00\x00", b"MZ\x90\x00", b"abc", b"\xff\xfe\x00\x00\x00\x00\x00\x01", b"Ab"];
        let mut ndb = String::new();
        let mut ldb = String::new();
        for i in 0..300 {
            let lit = lits[rng.below(lits.len())];
            let hex: String = lit.iter().map(|b| format!("{b:02x}")).collect();
            let off = match rng.below(9) {
                0 => "0".to_string(),
                1 => format!("{}", rng.below(3000)),
                2 => format!("{},{}", rng.below(3000), 1 + rng.below(60)),
                3 => format!("{},{}", rng.below(3000), 100 + rng.below(3000)),
                4 => format!("EOF-{}", 1 + rng.below(3000)),
                5 => format!("EP+{}", rng.below(40)),
                6 => format!("EP-{},{}", rng.below(40), rng.below(80)),
                7 => format!("S{}+{}", rng.below(2), rng.below(100)),
                _ => format!("SL+{},{}", rng.below(100), rng.below(200)),
            };
            let body = match rng.below(3) {
                0 => hex.clone(),
                1 => format!("{hex}??{hex}"),
                _ => format!("{hex}{{1-4}}{hex}"),
            };
            match rng.below(3) {
                0 => {
                    let nocase = if rng.below(2) == 0 { "::i" } else { "" };
                    ldb.push_str(&format!("L.{i};Engine:51-255,Target:1;0&1;{off}:{body}{nocase};6d61726b\n"));
                }
                _ => ndb.push_str(&format!("N.{i}:1:{off}:{body}\n")),
            }
        }
        let build = |no_pins: bool| {
            NO_PINS.set(no_pins);
            let mut b = EngineBuilder::new();
            b.add_ndb(&ndb, false);
            b.add_ldb(&ldb, false);
            let e = b.build();
            NO_PINS.set(false);
            e
        };
        let (with, without) = (build(false), build(true));
        assert!(with.pins.bodies().count() > 150 && without.pins.bodies().count() == 0);
        let mut matched = 0;
        for round in 0..40 {
            let mut hay = vec![b'.'; 3500];
            for _ in 0..60 {
                let lit = lits[rng.below(lits.len())];
                let at = rng.below(hay.len() - 2 * lit.len() - 4);
                hay[at..at + lit.len()].copy_from_slice(lit);
                if rng.below(2) == 0 {
                    hay[at + lit.len() + 1..at + 2 * lit.len() + 1].copy_from_slice(lit);
                }
            }
            hay.extend_from_slice(b"mark");
            for ly in [Some(&layout), None] {
                let all = |e: &SigEngine| {
                    let mut out = Vec::new();
                    e.scan_all_with_layout(&hay, FileType::Pe, ly, None, &mut out);
                    out.sort();
                    out
                };
                let want = all(&without);
                matched += want.len();
                assert_eq!(all(&with), want, "round {round}, layout {}", ly.is_some());
            }
        }
        assert!(matched > 500, "{matched}");
    }

    /// Every `(body, start)` a scan's sweep of `hay` as `ft` hands on, and in
    /// how many reports.
    fn body_hits<H: ByteSource + ?Sized>(e: &SigEngine, hay: &H, ft: FileType) -> (Vec<(u32, usize)>, usize) {
        let active = e.active(ft, false);
        let (mut out, mut reports) = (Vec::new(), 0);
        sweep(&e.grams, &active, hay, &mut |pidx, value, start, _, count| {
            reports += 1;
            for &b in e.partitions[pidx].groups.get(value) {
                out.extend((start..start + count).map(|s| (b, s)));
            }
            true
        });
        out.sort_unstable();
        (out, reports)
    }

    /// Every `(body, start)` of the anchors `partition` chose, searched for
    /// one by one: what the index has to find.
    fn searched_hits(e: &SigEngine, anchors: &[(u32, bool, u32, Vec<u8>)], hay: &[u8], ft: FileType) -> Vec<(u32, usize)> {
        let active = e.active(ft, false);
        let mut out = Vec::new();
        for (part, nocase, value, a) in anchors {
            if !active[*part as usize] || a.len() > hay.len() {
                continue;
            }
            for s in 0..=hay.len() - a.len() {
                let w = &hay[s..s + a.len()];
                if (*nocase && w.eq_ignore_ascii_case(a)) || (!*nocase && w == &a[..]) {
                    out.extend(e.partitions[*part as usize].groups.get(*value).iter().map(|&b| (b, s)));
                }
            }
        }
        out.sort_unstable();
        out
    }

    /// The anchor index finds every anchor at every place it occurs, in its
    /// case and for its file types, and nowhere else: in memory or read
    /// through a cache, across windows, at the edges and inside runs, where
    /// an anchor of the run's byte comes as a few reports.
    #[test]
    fn indexed_anchors_are_found_wherever_they_occur() {
        let mut rng = Rng(0x0DDB_A11C_AFE0_1234);
        let alpha = b"ab\x00Zz";
        let mut ndb = String::new();
        let mut ldb = String::new();
        let mut anchors = Vec::new();
        let mut any_type = Vec::new();
        for i in 0..400 {
            let len = 2 + rng.below(14);
            let lit: Vec<u8> = (0..len).map(|_| alpha[rng.below(alpha.len())]).collect();
            let hex: String = lit.iter().map(|b| format!("{b:02x}")).collect();
            let target = [0, 1, 3, 7][rng.below(4)];
            match rng.below(4) {
                0 => ldb.push_str(&format!("L.{i};Engine:51-255,Target:{target};0;{hex}::i\n")),
                1 => ndb.push_str(&format!("W.{i}:{target}:*:{hex}??{hex}\n")),
                _ => ndb.push_str(&format!("N.{i}:{target}:*:{hex}\n")),
            }
            if target == 0 && lit.len() >= 6 && lit.iter().any(|&c| c != lit[0]) {
                any_type.push(lit.clone());
            }
            anchors.push(lit);
        }
        // Anchors that start inside a run of zeros, found at its last
        // positions, and anchors of one repeated byte, of every width.
        ndb.push_str("E.1:0:*:0000000000ab\nE.2:0:*:00000000abcd\nE.3:0:*:000000abcdef\n");
        ndb.push_str("U.1:0:*:0000\nU.2:0:*:000000\nU.3:0:*:00000000\nU.4:0:*:0000000000000000000000\n");
        ldb.push_str("U.5;Engine:51-255,Target:0;0;6161::i\nU.6;Engine:51-255,Target:0;0;4141414141414141\n");
        let builder = || {
            let mut b = EngineBuilder::new();
            b.add_ndb(&ndb, false);
            b.add_ldb(&ldb, false);
            b
        };
        let e = builder().build();
        let (_, chosen, _, _) = builder().partition();
        // Anchors placed at every offset around window seams, and runs that
        // end in anchors, one of them past a seam.
        let longs: Vec<&Vec<u8>> = any_type.iter().take(20).collect();
        let mut seams = vec![b'.'; 40 * SWEEP_WINDOW];
        for (k, d) in (1..40).map(|k| (k, k % 20)) {
            let a = longs[k % longs.len()];
            let at = k * SWEEP_WINDOW - d;
            seams[at..at + a.len()].copy_from_slice(a);
        }
        seams.extend(std::iter::repeat_n(0u8, 2 * SWEEP_WINDOW));
        seams.extend_from_slice(longs[0]);
        for run in [300, 2 * SWEEP_WINDOW + 7] {
            seams.extend(std::iter::repeat_n(0u8, run));
            seams.extend_from_slice(b"\xab\xcd\xef.");
        }
        seams.extend(std::iter::repeat_n(b'A', 3 * SWEEP_WINDOW + 5));
        seams.extend(std::iter::repeat_n(b'a', 200));
        let cache = byte_source::BlockCache::with_sizes(std::io::Cursor::new(seams.clone()), 97, 8 * 97).unwrap();
        for ft in [FileType::Unknown, FileType::Pe] {
            let want = searched_hits(&e, &chosen, &seams, ft);
            assert!(want.len() > 20, "{}", want.len());
            let (got, reports) = body_hits(&e, &seams[..], ft);
            assert_eq!(got, want, "seams {ft:?}");
            assert!(reports < want.len() / 50, "{reports} reports for {} hits", want.len());
            assert_eq!(body_hits(&e, &cache, ft).0, want, "seams {ft:?}, read through a cache");
        }
        for round in 0..6 {
            let mut hay = Vec::new();
            while hay.len() < 5000 {
                match rng.below(8) {
                    0 => hay.extend(std::iter::repeat_n(0u8, 50 + rng.below(3000))),
                    1 => {
                        let a = &anchors[rng.below(anchors.len())];
                        hay.extend(a.iter().map(|&c| if rng.below(2) == 0 { c.to_ascii_uppercase() } else { c }));
                    }
                    2 => hay.extend_from_slice(&anchors[rng.below(anchors.len())]),
                    _ => hay.push(alpha[rng.below(alpha.len())]),
                }
            }
            let cache = byte_source::BlockCache::with_sizes(std::io::Cursor::new(hay.clone()), 511, 8 * 511).unwrap();
            for ft in [FileType::Unknown, FileType::Pe, FileType::Html, FileType::Text] {
                let want = searched_hits(&e, &chosen, &hay, ft);
                assert!(!want.is_empty());
                assert_eq!(body_hits(&e, &hay[..], ft).0, want, "round {round} {ft:?}");
                assert_eq!(body_hits(&e, &cache, ft).0, want, "round {round} {ft:?}, read through a cache");
            }
        }
    }

    /// A 64 by 64 gradient, as a PNG.
    #[cfg(feature = "image-hash")]
    fn gradient_png() -> Vec<u8> {
        let mut img = image::RgbImage::new(64, 64);
        for (x, y, p) in img.enumerate_pixels_mut() {
            *p = image::Rgb([(x.wrapping_mul(4)) as u8, (y.wrapping_mul(4)) as u8, 128]);
        }
        let mut png = Vec::new();
        {
            use image::ImageEncoder;
            image::codecs::png::PngEncoder::new(&mut png)
                .write_image(img.as_raw(), 64, 64, image::ExtendedColorType::Rgb8)
                .unwrap();
        }
        png
    }

    /// An image whose pixels do not fit in what an object held whole may take
    /// is not hashed, and the scan says why.
    #[cfg(feature = "image-hash")]
    #[test]
    fn an_image_too_large_to_decode_names_the_flag() {
        let png = gradient_png();
        let mut b = EngineBuilder::new();
        b.add_ldb("Test.FuzzyImg;Engine:1-999,Target:5;0;fuzzy_img#0123456789abcdef", false);
        let e = b.build();
        let scan = |materialize: usize| {
            reset_scan_truncated();
            let limits = WholeLimits { materialize, ..WholeLimits::NONE };
            let png = png.as_slice();
            let found = e.scan_first_source(&png, FileType::Unknown, None, None, None, &|_, _| false, limits, None);
            (found.is_some(), scan_was_truncated(), scan_search_cut())
        };
        assert_eq!(scan(1 << 20), (false, false, None));
        assert_eq!(
            scan(1000),
            (false, true, Some(IMAGE_HASH_REASON.to_string()))
        );
        reset_scan_truncated();
    }

    /// A very wide image decodes within the limit, but its resize does not
    /// fit: not hashed, and the scan says so.
    #[cfg(feature = "image-hash")]
    #[test]
    fn a_wide_image_whose_resize_does_not_fit_names_the_flag() {
        const W: u32 = 100_000;
        let img = image::GrayImage::from_fn(W, 1, |x, _| image::Luma([(x * 7 % 251) as u8]));
        let mut png = Vec::new();
        {
            use image::ImageEncoder;
            image::codecs::png::PngEncoder::new(&mut png)
                .write_image(img.as_raw(), W, 1, image::ExtendedColorType::L8)
                .unwrap();
        }
        let mut b = EngineBuilder::new();
        b.add_ldb("Test.FuzzyImg;Engine:1-999,Target:5;0;fuzzy_img#0123456789abcdef", false);
        let e = b.build();
        let scan = |materialize: usize| {
            reset_scan_truncated();
            let limits = WholeLimits { materialize, ..WholeLimits::NONE };
            let png = png.as_slice();
            let found = e.scan_first_source(&png, FileType::Unknown, None, None, None, &|_, _| false, limits, None);
            (found.is_some(), scan_was_truncated(), scan_search_cut())
        };
        assert_eq!(scan(64 << 20), (false, false, None));
        assert_eq!(
            scan(1 << 20),
            (false, true, Some(IMAGE_HASH_REASON.to_string()))
        );
        reset_scan_truncated();
    }

    /// A picture whose decoder panicked is said unread; a damaged one has no
    /// hash and nothing to say, as in ClamAV.
    #[cfg(feature = "image-hash")]
    #[test]
    fn a_picture_whose_decoder_panicked_is_said_unread() {
        use exav_imagehash::Error;
        reset_scan_truncated();
        assert_eq!(decided(Some(Err(Error::Undecodable))), None);
        assert!(!scan_was_truncated());
        assert_eq!(decided(Some(Err(Error::Panicked))), None);
        assert!(scan_was_truncated());
        assert!(
            scan_unreadable().is_some_and(|r| r.contains("decoder failed")),
            "{:?}",
            scan_unreadable()
        );
        reset_scan_truncated();
    }

    #[cfg(feature = "image-hash")]
    #[test]
    fn fuzzy_img_ldb_fires_despite_target5_gate() {
        // Regression: a `fuzzy_img#` signature is written `Target:5` (graphics),
        // a type exav doesn't model, so `target_ok(5)` is false and the sig used
        // to be dropped, even though the perceptual hash matched exactly. Now a
        // fuzzy sig fires on an image regardless of the Target:5 gate.
        let png = gradient_png();
        let h =exav_imagehash::Hasher::new(exav_imagehash::Preset::ClamAv)
            .hash(&png)
            .expect("image hashes");
        let hex = h.to_string();
        let hash: [u8; 8] = h.to_bytes().try_into().expect("64 bits");

        let mut b = EngineBuilder::new();
        b.add_ldb(
            &format!("Test.FuzzyImg;Engine:1-999,Target:5;0;fuzzy_img#{hex}"),
            false,
        );
        let eng = b.build();
        // Scanned as a non-graphics type: `target_ok(5, Unknown)` is false, but
        // the buffer is an image, so the exact-hash fuzzy sig must still fire.
        let hit = eng.scan(&png, FileType::Unknown);
        assert_eq!(hit.map(|(n, _, _)| n).as_deref(), Some("Test.FuzzyImg"));

        // Guard: a fuzzy sig with a DIFFERENT hash must NOT fire on this image.
        let mut b2 = EngineBuilder::new();
        b2.add_ldb(
            "Test.FuzzyImg2;Engine:1-999,Target:5;0;fuzzy_img#0123456789abcdef",
            false,
        );
        assert!(b2.build().scan(&png, FileType::Unknown).is_none());

        // A `#<distance>` tolerance matches a near-duplicate hash: flip 2 bits of
        // the true hash and require the sig to fire at distance 2 but NOT at 0.
        let mut near = hash;
        near[0] ^= 0b0000_0011; // 2 differing bits
        let near_hex: String = near.iter().map(|b| format!("{b:02x}")).collect();
        let mut b3 = EngineBuilder::new();
        b3.add_ldb(
            &format!("Test.FuzzyNear;Engine:1-999,Target:5;0;fuzzy_img#{near_hex}#2"),
            false,
        );
        assert_eq!(
            b3.build().scan(&png, FileType::Unknown).map(|(n, _, _)| n).as_deref(),
            Some("Test.FuzzyNear"),
            "distance-2 sig must match a 2-bit-different hash"
        );
        // The same near hash at distance 0 (exact) must NOT fire. A non-zero
        // distance must be loaded and honored, not dropped entirely.
        let mut b4 = EngineBuilder::new();
        b4.add_ldb(
            &format!("Test.FuzzyExact;Engine:1-999,Target:5;0;fuzzy_img#{near_hex}"),
            false,
        );
        assert!(b4.build().scan(&png, FileType::Unknown).is_none());
    }

    fn ndb(line: &str) -> SigEngine {
        let mut b = EngineBuilder::new();
        b.add_ndb(line, false);
        b.build()
    }

    /// A signature file is not trusted: numbers in it at the top of their range
    /// must be refused or clamped, never added to something.
    #[test]
    fn a_gap_as_wide_as_usize_matches_nothing_and_does_not_overflow() {
        let e = ndb("T.Gap:0:*:4142{18446744073709551615-}4344");
        assert!(e.scan(b"zzABzzCDzz", FileType::Unknown).is_none());
        let e = ndb("T.Gap2:0:*:4142{0-18446744073709551615}4344");
        assert!(e.scan(b"zzABzzCDzz", FileType::Unknown).is_some());
    }

    #[test]
    fn an_offset_from_the_entry_point_of_i64_min_matches_nothing() {
        let mut b = EngineBuilder::new();
        b.add_ndb("T.Ep:0:EP-9223372036854775808:4142", false);
        assert_eq!(b.unsupported(), 0);
        let e = b.build();
        let layout = PeLayout {
            entry: Some(4),
            section_rawptrs: vec![0],
            section_rawsizes: vec![16],
            version_info: Vec::new(),
        };
        assert!(e.scan_with_layout(b"zzzzABzzzzzzzzzz", FileType::Unknown, Some(&layout), None).is_none());
    }

    #[test]
    fn a_byte_comparison_with_an_offset_of_i64_max_matches_nothing() {
        let mut b = EngineBuilder::new();
        b.add_ldb("L.Cmp2;Engine:51-255,Target:0;0&1;41414141;0(>>9223372036854775807#ib4#=1)", false);
        assert_eq!(b.unsupported(), 0);
        let e = b.build();
        assert!(e.scan(b"zzAAAAzzzzzz", FileType::Unknown).is_none());
    }

    #[test]
    fn a_byte_comparison_with_an_offset_of_i64_min_is_refused() {
        let mut b = EngineBuilder::new();
        b.add_ldb("L.Cmp;Engine:51-255,Target:0;0&1;41414141;0(<<-9223372036854775808#ib4#=1)", false);
        assert_eq!(b.unsupported(), 1);
    }

    /// Past [`MAX_BUFFERED_HITS`] the sweep stops buffering its hits and
    /// verifies them as they come, ungated: the same signatures match, first
    /// or all, wherever the buffer overflows.
    #[test]
    fn a_full_hit_buffer_changes_no_answer() {
        let mut b = EngineBuilder::new();
        b.add_ndb("N.Run:0:*:41414141??41", false);
        b.add_ndb("N.Tail:0:*:5a5a5a5a", false);
        b.add_ldb("L.Two;Engine:51-255,Target:0;0&1;42424242;43434343", false);
        b.add_ldb("L.None;Engine:51-255,Target:0;0&1;42424242;44444444", false);
        let e = b.build();
        let mut buf = Vec::new();
        for k in 0..500 {
            buf.extend_from_slice(b"AAAA");
            buf.push(b'0' + (k % 10) as u8);
            buf.extend_from_slice(b"A..");
        }
        buf.extend_from_slice(b"..BBBB..CCCC..ZZZZ");
        let answers = |cap: usize| {
            BUFFERED_HITS_CAP.set(cap);
            let first = e.scan(&buf, FileType::Unknown).map(|(n, o, _)| (n, o));
            let mut all = Vec::new();
            e.scan_all_with_layout(&buf, FileType::Unknown, None, None, &mut all);
            all.sort();
            BUFFERED_HITS_CAP.set(MAX_BUFFERED_HITS);
            (first, all)
        };
        let want = answers(MAX_BUFFERED_HITS);
        let names: Vec<_> = want.1.iter().map(|(n, _, _)| n.as_str()).collect();
        assert_eq!(names, ["L.Two", "N.Run", "N.Tail"]);
        for cap in [0, 1, 7, 250] {
            assert_eq!(answers(cap), want, "cap {cap}");
        }
    }

    /// An object read through a cache is verified as it is swept until
    /// enough hits have come for the logical-signature gate to pay, and the
    /// hits verified before then count for the gate: the same signatures match
    /// wherever it begins.
    #[test]
    fn a_gate_that_begins_part_way_changes_no_answer() {
        use crate::byte_source::BlockCache;
        let mut b = EngineBuilder::new();
        b.add_ndb("N.Run:0:*:41414141??41", false);
        b.add_ldb("L.Two;Engine:51-255,Target:0;0&1;42424242;43434343", false);
        b.add_ldb("L.None;Engine:51-255,Target:0;0&1;42424242;44444444", false);
        b.add_ldb("L.Late;Engine:51-255,Target:0;0&1;45454545;46464646", false);
        let e = b.build();
        // The first subsignature of `L.Two` is the first hit of the object.
        let mut buf = b"..BBBB..".to_vec();
        for k in 0..300 {
            buf.extend_from_slice(b"AAAA");
            buf.push(b'0' + (k % 10) as u8);
            buf.extend_from_slice(b"A..");
        }
        buf.extend_from_slice(b"..CCCC..EEEE..FFFF..");
        let answers = |min: usize, streamed: bool| {
            GATE_HITS_MIN.set(min);
            let src = BlockCache::with_sizes(std::io::Cursor::new(buf.clone()), 64, 4 * 64).unwrap();
            let (mut all, mut offs) = (Vec::new(), Vec::new());
            let (first, all, offs) = if streamed {
                let first = e.scan_first_source(
                    &src,
                    FileType::Unknown,
                    None,
                    None,
                    None,
                    &|_, _| false,
                    WholeLimits::NONE,
                    None,
                );
                e.scan_all_source(&src, FileType::Unknown, None, None, None, &mut all, WholeLimits::NONE, None);
                e.scan_logical_offsets_source(&src, FileType::Unknown, None, None, &mut offs, WholeLimits::NONE);
                (first, all, offs)
            } else {
                let first = e.scan(&buf, FileType::Unknown);
                e.scan_all_with_layout(&buf, FileType::Unknown, None, None, &mut all);
                e.scan_logical_offsets(&buf, FileType::Unknown, None, None, &mut offs);
                (first, all, offs)
            };
            GATE_HITS_MIN.set(GATE_MIN_HITS);
            (first, all, offs)
        };
        // Never gated.
        let want = answers(usize::MAX, false);
        let mut names: Vec<_> = want.1.iter().map(|(n, _, _)| n.as_str()).collect();
        names.sort();
        assert_eq!(names, ["L.Late", "L.Two", "N.Run"]);
        for min in [0, 1, 2, 5, 100, usize::MAX] {
            assert_eq!(answers(min, true), want, "streamed, gate from {min} hits");
            assert_eq!(answers(min, false), want, "in memory, gate from {min} hits");
        }
    }

    /// Decode hex (whitespace ignored) so test buffers hold the real bytes a
    /// signature matches, not their ASCII spelling.
    fn hx(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        decode_plain_hex(&clean).unwrap()
    }

    #[test]
    fn literal_and_wildcards() {
        let e = ndb("L:0:*:cafebabe");
        assert!(e
            .scan(&hx("0000 cafebabe 0000"), FileType::Unknown)
            .is_some());

        let w = ndb("W:0:*:cafe??babe"); // ?? any byte
        assert!(w.scan(&hx("cafe 99 babe"), FileType::Unknown).is_some());
        assert!(w.scan(&hx("cafe babe"), FileType::Unknown).is_none());

        let n = ndb("N:0:*:cafec?fe"); // c? high nibble
        assert!(n.scan(&hx("cafe c0 fe"), FileType::Unknown).is_some());
        assert!(n.scan(&hx("cafe a0 fe"), FileType::Unknown).is_none());

        let g = ndb("G:0:*:deadbeef*cafebabe"); // unbounded gap
        assert!(g
            .scan(&hx("deadbeef 11223344 cafebabe"), FileType::Unknown)
            .is_some());

        let b = ndb("B:0:*:deadbeef{1-3}cafebabe"); // bounded gap
        assert!(b
            .scan(&hx("deadbeef 1122 cafebabe"), FileType::Unknown)
            .is_some());
        assert!(b
            .scan(&hx("deadbeef 112233445566 cafebabe"), FileType::Unknown)
            .is_none());

        let a = ndb("A:0:*:cafe(dead|beef)"); // alternation
        assert!(a.scan(&hx("cafe beef"), FileType::Unknown).is_some());
        assert!(a.scan(&hx("cafe c0c0"), FileType::Unknown).is_none());

        let x = ndb("X:0:*:cafe!(dead)"); // negated alternation
        assert!(x.scan(&hx("cafe beef"), FileType::Unknown).is_some());
        assert!(x.scan(&hx("cafe dead"), FileType::Unknown).is_none());

        let f = ndb("F:0:*:*cafebabe"); // leading * (floating anchor)
        assert!(f
            .scan(&hx("11223344 cafebabe"), FileType::Unknown)
            .is_some());
    }

    #[test]
    fn target_filtering() {
        let e = ndb("P:1:*:cafebabe"); // target 1 = PE only
        assert!(e.scan(&hx("00 cafebabe 00"), FileType::Pe).is_some());
        assert!(e.scan(&hx("00 cafebabe 00"), FileType::Unknown).is_none());
    }

    #[test]
    fn absolute_offset() {
        let e = ndb("O:0:2:cafebabe");
        assert!(e.scan(&hx("0000 cafebabe"), FileType::Unknown).is_some()); // at offset 2
        assert!(e
            .scan(&hx("00000000 cafebabe"), FileType::Unknown)
            .is_none()); // at offset 4
    }

    #[test]
    fn eof_offset_underflow_no_false_positive() {
        // `EOF-100` on a file shorter than 100 bytes: the anchor is before the
        // start, so it must NOT collapse to offset 0 and match there.
        let e = ndb("O:0:EOF-100:cafebabe");
        assert!(e.scan(&hx("cafebabe"), FileType::Unknown).is_none());
        // Sanity: a correctly anchored EOF match still works.
        let ok = ndb("O:0:EOF-4:cafebabe");
        assert!(ok.scan(&hx("0000 cafebabe"), FileType::Unknown).is_some());
    }

    #[test]
    fn text_target_scoped_to_the_text_view() {
        // A text-target (7) signature matches the normalised text view, not
        // raw bytes of any type: not a PE, not binary `Unknown`, and not the
        // text itself, whose raw case is not the view's.
        let e = ndb("X:7:*:68656c6c6f"); // "hello"
        assert!(e.scan(b"hello", FileType::TextView).is_some());
        assert!(e.scan(b"hello", FileType::ScriptView).is_some(), "a page's scripts");
        assert!(e.scan(b"hello", FileType::Text).is_none());
        assert!(e.scan(b"hello", FileType::Pe).is_none());
        assert!(e.scan(b"hello", FileType::Unknown).is_none());
        // HTML (3) matches the HTML view alone, mail (4) a mail's raw bytes.
        let h = ndb("X:3:*:68656c6c6f");
        assert!(h.scan(b"hello", FileType::HtmlView).is_some());
        assert!(h.scan(b"hello", FileType::ScriptView).is_some(), "a page's scripts");
        assert!(h.scan(b"hello", FileType::Html).is_none());
        assert!(h.scan(b"hello", FileType::Rtf).is_none());
        let m = ndb("X:4:*:68656c6c6f");
        assert!(m.scan(b"hello", FileType::Email).is_some());
        assert!(m.scan(b"hello", FileType::Text).is_none());
        assert!(m.scan(b"hello", FileType::TextView).is_none());
        // A PE-target (1) signature still works on a PE.
        let pe = ndb("X:1:*:cafebabe");
        assert!(pe.scan(&hx("cafebabe"), FileType::Pe).is_some());
    }

    #[test]
    fn wildcard_only_is_unsupported() {
        let mut b = EngineBuilder::new();
        b.add_ndb("S:0:*:??", false); // no usable anchor
        assert_eq!(b.unsupported(), 1);
    }

    #[test]
    fn logical_signature() {
        let mut b = EngineBuilder::new();
        b.add_ldb("Demo.Both;Target:0;0&1;deadbeef;cafebabe", false);
        let e = b.build();
        assert!(e
            .scan(&hx("00 deadbeef 00 cafebabe 00"), FileType::Unknown)
            .is_some());
        assert!(e.scan(&hx("00 deadbeef 00"), FileType::Unknown).is_none());
        assert!(e.scan(&hx("00 cafebabe 00"), FileType::Unknown).is_none());
    }

    #[test]
    fn scratch_is_reset_between_scans() {
        // Reusing the thread-local LDB scratch must not let one scan's subsig
        // matches leak into the next. `0&1` requires BOTH subsigs in one object.
        let mut b = EngineBuilder::new();
        b.add_ldb("Demo.AndTwo;Target:0;0&1;deadbeef;cafebabe", false);
        let e = b.build();
        // First scan matches subsig 0 only (touches its count).
        assert!(e.scan(&hx("00 deadbeef 00"), FileType::Unknown).is_none());
        // Second scan matches subsig 1 only; if subsig 0's count leaked from the
        // first scan, the AND would falsely fire. It must stay clean → None.
        assert!(e.scan(&hx("00 cafebabe 00"), FileType::Unknown).is_none());
        // Both together still detect, proving the sig is otherwise live.
        assert!(e
            .scan(&hx("00 deadbeef cafebabe 00"), FileType::Unknown)
            .is_some());
    }

    #[test]
    fn gap_then_literal_backtracks_to_later_occurrence() {
        // aabb{0-20}ccdd??ff: anchor is "aabb"; after the gap the literal "ccdd"
        // appears twice: the first is NOT followed by `..ff`, the second is.
        // The memmem fast path must try BOTH occurrences (not just the first).
        let mut b = EngineBuilder::new();
        b.add_ndb("S.Multi:0:*:aabb{0-20}ccdd??ff", false);
        let e = b.build();
        // AA BB 99 | CC DD 00 11 (ccdd, ?=00, then 11≠ff) | CC DD 00 FF (match)
        assert!(e
            .scan(&hx("aabb 99 ccdd 0011 ccdd 00ff"), FileType::Unknown)
            .is_some());
        // Only the failing first occurrence present → no match.
        assert!(e
            .scan(&hx("aabb 99 ccdd 0011 ccdd 0011"), FileType::Unknown)
            .is_none());
    }

    #[test]
    fn star_chain_greedy_matches_correctly() {
        // `aa*bb*cc` (unbounded gaps): greedy first-occurrence must still find
        // the match, and must respect ordering (cc after bb after aa).
        let mut b = EngineBuilder::new();
        b.add_ndb("S.Chain:0:*:aabbccdd*1122*3344", false);
        let e = b.build();
        // aabbccdd ... 1122 ... 3344  → matches.
        assert!(e
            .scan(&hx("aabbccdd 99 1122 99 3344"), FileType::Unknown)
            .is_some());
        // 3344 present but BEFORE 1122 → ordering fails → no match.
        assert!(e
            .scan(&hx("aabbccdd 99 3344 99 1122"), FileType::Unknown)
            .is_none());
        // 3344 missing → no match.
        assert!(e
            .scan(&hx("aabbccdd 99 1122 99 5566"), FileType::Unknown)
            .is_none());
        // A second 1122 occurrence: greedy takes the first; 3344 after it → match.
        assert!(e
            .scan(&hx("aabbccdd 1122 00 1122 3344"), FileType::Unknown)
            .is_some());
    }

    #[test]
    fn gap_max_bound_excludes_far_literal() {
        // aabb{0-3}ccdd: the literal sits beyond the gap's max distance → no
        // match (the memmem window must respect `max`).
        let mut b = EngineBuilder::new();
        b.add_ndb("S.Bound:0:*:aabb{0-3}ccdd", false);
        let e = b.build();
        assert!(e.scan(&hx("aabb 00 ccdd"), FileType::Unknown).is_some()); // gap 1
                                                                           // 6-byte gap > max 3 → must NOT match.
        assert!(e
            .scan(&hx("aabb 0011223344 55 ccdd"), FileType::Unknown)
            .is_none());
    }

    #[test]
    fn ndb_flevel_suffix_parsed_and_enforced() {
        // A trailing `:minFL` must be split off the hex body (not folded in) and
        // enforced. In-range loads; out-of-range (future engine) is skipped.
        let mut b = EngineBuilder::new();
        b.add_ndb("In.Range:0:*:deadbeef:74", false); // min 74 <= 213
        b.add_ndb("Future.Sig:0:*:cafebabe:9999", false); // min 9999 > 213 -> skip
        let e = b.build();
        assert!(e.scan(&hx("00 deadbeef 00"), FileType::Unknown).is_some());
        assert!(e.scan(&hx("00 cafebabe 00"), FileType::Unknown).is_none());
    }

    #[test]
    fn pua_off_by_default_on_with_flag() {
        // Default: PUA.* signatures are dropped.
        let mut b = EngineBuilder::new();
        b.add_ndb("PUA.Win.Tool.Demo:0:*:deadbeef", false);
        let e = b.build();
        assert!(e.scan(&hx("00 deadbeef 00"), FileType::Unknown).is_none());
        // With detect_pua: loaded and detected.
        let mut b2 = EngineBuilder::new();
        b2.set_detect_pua(true);
        b2.add_ndb("PUA.Win.Tool.Demo:0:*:deadbeef", false);
        let e2 = b2.build();
        assert!(e2.scan(&hx("00 deadbeef 00"), FileType::Unknown).is_some());
    }

    #[test]
    fn pcre_backreference_via_fancy_regex() {
        // A PCRE subsig using a backreference: the linear `regex` engine can't
        // compile it, so the trigger-gated fancy-regex fallback handles it,
        // over BINARY content, not just text.
        let mut b = EngineBuilder::new();
        assert!(b.add_ldb_line("Test.Backref;Target:0;0&1;4141;0/(.)\\1\\1/", false).is_ok());
        let e = b.build();
        // Binary buffer (has a NUL + high bytes) containing "AAA": both the
        // anchor "AA" and the triple-backref `(.)\1\1` match.
        assert!(e.scan(b"\x00\xffAAA\x80", FileType::Unknown).is_some());
        // "AAB": anchor matches but the triple-backref does not.
        assert!(e.scan(b"\x00\xffAAB\x80", FileType::Unknown).is_none());
    }

    /// The budget of a search grows with the object: the same search, which
    /// takes more than 1,000 steps and fewer than 33,000, is cut in an object at
    /// the floor and finishes in a larger one.
    #[test]
    fn a_larger_object_gets_a_larger_regex_budget() {
        let mut b = EngineBuilder::new();
        assert!(b.add_ldb_line("Test.Redos2;Target:0;0&1;6161;0/(?:(a+)\\1)+c/", false).is_ok());
        let e = b.build();
        // 19 bytes (the object with no padding) are the floor, and get 1,000
        // steps; each byte past it gets more. The "aAc" at the end matches the
        // prefilter and not the pattern, so the backtracking search runs.
        let searched = |padding: usize| {
            let mut input = vec![b'x'; padding];
            input.extend([b'a'; 14]);
            input.extend(b"bcaAc");
            let limits = WholeLimits {
                regex_steps: Some(1000 * 65_536 * 16 / 19),
                regex_floor: 19,
                ..WholeLimits::NONE
            };
            reset_scan_truncated();
            let found = e.scan_first_source(&&input[..], FileType::Unknown, None, None, None, &|_, _| false, limits, None);
            let stopped = scan_was_truncated();
            reset_scan_truncated();
            assert!(found.is_none());
            stopped
        };
        assert!(searched(0), "at the floor");
        assert!(!searched(512), "past it");
    }

    #[test]
    fn pcre_backtracking_is_bounded() {
        // Nested repeats around a backreference run on the backtracking engine
        // and take exponential steps on `a`s with no `c`. The search is
        // bounded by its step budget (`--max-regex-steps`, per MiB of the
        // object), counted in steps and not in time, and a search it stopped
        // is not a search that found nothing: the scan is incomplete.
        let searched = |line: &str, input: &[u8]| {
            let mut b = EngineBuilder::new();
            assert!(b.add_ldb_line(line, false).is_ok(), "{line}");
            let e = b.build();
            let limits = WholeLimits {
                // 10,000 steps for an object under the 50 MiB floor.
                regex_steps: Some(200),
                ..WholeLimits::NONE
            };
            reset_scan_truncated();
            let found = e.scan_first_source(&input, FileType::Unknown, None, None, None, &|_, _| false, limits, None);
            let stopped = scan_was_truncated();
            reset_scan_truncated();
            (found.is_some(), stopped)
        };
        // "aAc" matches the prefilter and not the pattern.
        let mut adversarial = vec![b'a'; 100];
        adversarial.extend(b"baAc");
        assert_eq!(searched("Test.Redos;Target:0;0&1;6161;0/(a+)+\\1c/", &adversarial), (false, true));
        // A repeat the backtracking engine runs itself.
        let mut adversarial = vec![b'a'; 100];
        adversarial.extend(b"bcaAc");
        assert_eq!(
            searched("Test.Redos2;Target:0;0&1;6161;0/(?:(a+)\\1)+c/", &adversarial),
            (false, true)
        );
    }

    #[test]
    fn matches_found_before_the_backtracking_gave_up_are_counted() {
        // `g` counts matches; the second search runs out of its budget, the
        // first had found one.
        let mut payload = b"aac".to_vec();
        payload.extend([b'a'; 100]);
        payload.extend(b"bc");
        let limits = WholeLimits {
            regex_steps: Some(200),
            ..WholeLimits::NONE
        };
        reset_scan_truncated();
        assert!(pcre_fires_within(limits, r"(?:(a+)\1)+c", "g", &payload));
        assert!(scan_was_truncated());
        reset_scan_truncated();
    }

    /// A run made ahead of its use, and dropped, leaves neither the flag nor
    /// the reason of a search; one that is applied gives both, after a reason
    /// the scan already had.
    #[test]
    fn a_deferred_run_marks_the_scan_with_its_reason_only_when_applied() {
        reset_scan_truncated();
        let ((), run) = deferred_flags(|| mark_search_cut(|| "later".into()));
        assert!(!scan_was_truncated());
        assert_eq!(scan_search_cut(), None);
        run.apply();
        assert!(scan_was_truncated());
        assert_eq!(scan_search_cut().as_deref(), Some("later"));

        reset_scan_truncated();
        mark_search_cut(|| "first".into());
        let ((), run) = deferred_flags(|| mark_search_cut(|| "later".into()));
        assert_eq!(scan_search_cut().as_deref(), Some("first"));
        run.apply();
        assert_eq!(scan_search_cut().as_deref(), Some("first"));

        reset_scan_truncated();
        let ((), run) = deferred_flags(mark_scan_truncated);
        run.apply();
        assert!(scan_was_truncated());
        assert_eq!(scan_search_cut(), None);
        reset_scan_truncated();
    }

    /// A run of a million `a` keeps a branch for each one in `(a|b)*`: the
    /// stack of the backtracking engine fills at the million entries that the
    /// default `--max-object-bytes` gives, and the reason says that it
    /// follows that flag.
    #[test]
    fn a_pcre_whose_backtracking_stack_fills_names_the_bound() {
        reset_scan_truncated();
        // "Ac" matches the prefilter and not the pattern.
        let mut hay = vec![b'a'; 1_100_000];
        hay.extend(b"Ac");
        assert!(!pcre_fires(r"(a|b)*\1c", "", &hay));
        assert!(scan_was_truncated());
        assert_eq!(
            scan_search_cut().as_deref(),
            Some("a PCRE subsignature's backtracking stack is full (1,000,000 entries, a share of --max-object-bytes)")
        );
        reset_scan_truncated();
    }

    /// The stack of the backtracking engine holds the branches the limits
    /// give: a run of 1500 `a` fills one of 1000 and not one of 100,000 or
    /// none.
    #[test]
    fn the_backtracking_stack_holds_the_branches_the_limits_allow() {
        let mut hay = vec![b'a'; 1500];
        hay.extend(b"Ac");
        let scan = |pcre_stack: usize| {
            reset_scan_truncated();
            let limits = WholeLimits { pcre_stack, ..WholeLimits::NONE };
            let fired = pcre_fires_within(limits, r"(a|b)*\1c", "", &hay);
            (fired, scan_search_cut())
        };
        assert_eq!(scan(DEFAULT_PCRE_STACK), (false, None));
        assert_eq!(scan(100_000), (false, None));
        assert_eq!(scan(usize::MAX), (false, None));
        assert_eq!(
            scan(1000),
            (
                false,
                Some("a PCRE subsignature's backtracking stack is full (1,000 entries, a share of --max-object-bytes)".to_string())
            )
        );
        reset_scan_truncated();
    }

    #[test]
    fn a_pcre_the_backtracking_engine_cannot_build_is_not_a_clean_scan() {
        // Nested counts past the size limit of both engines: the translation
        // accepts it, so the signature loads, and neither compiles it. It is not
        // looked for, and the scan is reported incomplete, with the reason.
        reset_scan_truncated();
        assert!(!pcre_fires(r"(?:(?:a{1000}){1000}){1000}", "", b"aaaa"));
        assert!(scan_was_truncated(), "a pattern that was never run counted as no match");
        assert_eq!(
            scan_search_cut().as_deref(),
            Some("a PCRE subsignature that neither regex engine compiles was not run")
        );
        reset_scan_truncated();
    }

    /// Whether a logical signature whose PCRE subsig is `/pcre/flags` fires
    /// on `MARK ` followed by `payload`.
    fn pcre_fires(pcre: &str, flags: &str, payload: &[u8]) -> bool {
        pcre_fires_within(WholeLimits::NONE, pcre, flags, payload)
    }

    /// [`pcre_fires`] within `limits`.
    fn pcre_fires_within(limits: WholeLimits, pcre: &str, flags: &str, payload: &[u8]) -> bool {
        let mut b = EngineBuilder::new();
        let line = format!("T.Pcre;Engine:81-255,Target:0;0&1;4d41524b;0/{pcre}/{flags}");
        assert!(b.add_ldb_line(&line, false).is_ok(), "{line}");
        let buf = [b"MARK ".as_slice(), payload].concat();
        let buf = buf.as_slice();
        let found = b.build().scan_first_source(&buf, FileType::Unknown, None, None, None, &|_, _| false, limits, None);
        found.is_some()
    }

    /// Each answer is clamscan 1.5.4's on the same signature and bytes: PCRE
    /// without UTF, a byte per character, classes and case over ASCII.
    #[test]
    fn pcre_matches_bytes_as_clamav_does() {
        let cases: &[(&str, &str, &[u8], bool)] = &[
            (r"\xe9t\xe9", "", b"\xe9t\xe9", true),
            (r"\xe9t\xe9", "", b"\xc3\xa9t\xc3\xa9", false),
            (r"\x{e9}t", "", b"\xe9t", true),
            (r"a.b", "", b"a\xffb", true),
            (r"a.b", "", b"a\xc3\xa9b", false),
            (r"\xc9t", "i", b"\xe9t", false),
            (r"\xc9t", "i", b"\xc9t", true),
            (r"a\Wb", "", b"a\xe9b", true),
            (r"x[^a]y", "", b"x\xffy", true),
            (r"x[\x80-\xff]y", "", b"x\xc3\xa9y", false),
            (r"x[\22]y", "", b"x\x12y", true),
            (r"x\0y", "", b"x\x00y", true),
            (r"\<rel", "", b" rel", false),
            (r"svg>$", "", b"</svg>\n", true),
            (r"svg>$", "", b"</svg>\n\n", false),
            // The backtracking engine, for lookaround and back references.
            (r"(?<=\xe9)t", "", b"\xe9t", true),
            (r"t(?=\xe9)", "", b"t\xe9", true),
            (r"(\xe9)x\1", "", b"\xe9x\xe9", true),
            (r"(?=a)a.b", "", b"a\xffb", true),
            (r"(?=s)svg>$", "", b"</svg>\n", true),
        ];
        for &(pcre, flags, payload, want) in cases {
            assert_eq!(pcre_fires(pcre, flags, payload), want, "/{pcre}/{flags} on {payload:?}");
        }
    }

    /// Each PCRE flag letter, read from the signature itself, changes the
    /// match as PCRE2 has it: `i` caseless, `m` multiline, `s` dot-all, `x`
    /// extended (pattern whitespace ignored), `E` dollar-end-only (`$` no
    /// longer matches before a final newline).
    #[test]
    fn pcre_flag_letters_mean_what_pcre2_says() {
        let fires = |sub: &str, hay: &[u8]| {
            let mut b = EngineBuilder::new();
            let line = format!("T.Pcre;Engine:81-255,Target:0;0&1;4d41524b;{sub}");
            assert!(b.add_ldb_line(&line, false).is_ok(), "{line}");
            b.build().scan(hay, FileType::Unknown).is_some()
        };
        for (sub, hay, want) in [
            ("0/ABC/", &b"MARKabc"[..], false),
            ("0/ABC/i", b"MARKabc", true),
            ("0/^abc/", b"MARK\nabc", false),
            ("0/^abc/m", b"MARK\nabc", true),
            ("0/K.abc/", b"MARK\nabc", false),
            ("0/K.abc/s", b"MARK\nabc", true),
            ("0/a b c/", b"MARKabc", false),
            ("0/a b c/x", b"MARKabc", true),
            ("0/abc$/", b"MARKabc\n", true),
            ("0/abc$/E", b"MARKabc\n", false),
        ] {
            assert_eq!(fires(sub, hay), want, "{sub} on {hay:?}");
        }
    }

    /// Offsets, their shift, `r`, `e`, `A` and `g`, each answer clamscan
    /// 1.5.4's for the same signature and bytes: the part past the offset is
    /// the subject (`^`, `\A` and lookbehinds start there), a match starts at
    /// the offset unless `r`, a shift bounds where it starts, `e` where it
    /// ends, and `g` counts consecutive matches for the expression.
    #[test]
    fn pcre_offsets_and_counts_as_clamav() {
        // Held in memory and read through a block cache, the same answer.
        let fires = |expr: &str, sub: &str, hay: &[u8]| {
            let mut b = EngineBuilder::new();
            let line = format!("T.Pcre;Engine:81-255,Target:0;{expr};4d41524b;{sub}");
            assert!(b.add_ldb_line(&line, false).is_ok(), "{line}");
            let e = b.build();
            let held = e.scan(hay, FileType::Unknown).is_some();
            let cache = byte_source::BlockCache::with_sizes(std::io::Cursor::new(hay.to_vec()), 3, 12).unwrap();
            let read = e.scan_first_source(&cache, FileType::Unknown, None, None, None, &|_, _| false, WholeLimits::NONE, None);
            assert_eq!(read.is_some(), held, "{line}: through a block cache");
            held
        };
        let hay = b"MARKaaaaxyz\n";
        let cases: &[(&str, &str, bool)] = &[
            (r"4:0/aaaa/", "0&1", true),
            (r"5:0/aaa/", "0&1", true),
            (r"6:0/a+x/", "0&1", true),
            (r"2:0/aaaa/r", "0&1", true),
            (r"2:0/aaaa/", "0&1", false),
            (r"2,3:0/aaaa/", "0&1", true),
            (r"2,1:0/aaaa/", "0&1", false),
            (r"4,4:0/aaaa/e", "0&1", true),
            (r"4,3:0/aaaaxyz/e", "0&1", false),
            (r"4,7:0/aaaaxyz/e", "0&1", true),
            (r"4,6:0/aaaaxyz/e", "0&1", false),
            (r"4,3:0/aaaaxyz/", "0&1", true),
            (r"4:0/^aaaa/", "0&1", true),
            (r"4:0/\Aaaaa/", "0&1", true),
            (r"4:0/(?<=MARK)aaaa/", "0&1", false),
            (r"0/aaaa/A", "0&1", false),
            (r"0/MARK/A", "0&1", true),
            (r"EOF-4:0/xyz/", "0&1", true),
            (r"EOF-8:0/xyz/r", "0&1", true),
            (r"4,4:0/aaaa$/e", "0&1", true),
            (r"4,4:0/aaaa$/", "0&1", false),
            (r"4:0/aaaa/e", "0&1", true),
            (r"2,3:0/^aaaa/", "0&1", false),
            (r"2,3:0/^RKaa/", "0&1", true),
            (r"2:0/^aaaa/r", "0&1", false),
            (r"2:0/(?<=K)aaaa/r", "0&1", true),
            (r"2,3:0/(?<=K)aaaa/", "0&1", true),
            (r"2:0/xyz$/r", "0&1", true),
            (r"2,1:0/aaaa/r", "0&1", false),
            (r"EOF-11:0/aaaa/r", "0&1", true),
            (r"0/a/", "0&1>3", false),
            (r"0/a/g", "0&1>3", true),
            (r"0/a/g", "0&1=4", true),
            (r"0/aa/g", "0&1>1", true),
            (r"0/aa/g", "0&1>2", false),
        ];
        for &(sub, expr, want) in cases {
            assert_eq!(fires(expr, sub, hay), want, "{expr};{sub}");
        }
        let hay = b"########MARKaaaa";
        assert!(fires("0&1>1", r"13:0/a/g", hay));
        assert!(!fires("0&1>2", r"13,1:0/a/g", hay));
        assert!(fires("0&1>2", r"13:0/a/gr", hay));
        assert!(fires("0&1>1", r"0/a+/gU", b"########MARKaa"));
        assert!(!fires("0&1>1", r"0/a+/g", b"########MARKaa"));
    }

    /// A case-insensitive body matches the same in an object small enough to
    /// be lowercased whole as in one lowercased as it is read.
    #[test]
    fn nocase_bodies_match_in_large_objects_without_a_copy() {
        let mut b = EngineBuilder::new();
        b.add_ldb("T.NoCase;Target:0;0;6d61??776172{2-4}65::i", false);
        let e = b.build();
        for len in [LOWER_COPY_MAX / 2, LOWER_COPY_MAX * 4] {
            let mut hay = vec![b'.'; len];
            hay.extend_from_slice(b"MaLwAR..E");
            assert!(e.scan(&hay, FileType::Unknown).is_some(), "{len}");
            hay.truncate(len);
            hay.extend_from_slice(b"MaLwAR.....E");
            assert!(e.scan(&hay, FileType::Unknown).is_none(), "{len}");
        }
    }

    /// A PCRE construct with no exact equivalent leaves its signature
    /// unsupported, under the construct's name, rather than matched otherwise.
    #[test]
    fn a_refused_pcre_is_counted_with_its_reason() {
        let mut b = EngineBuilder::new();
        b.add_ldb("T.Sub;Engine:81-255,Target:0;0&1;4d41524b;0/(a)(?1)/", false);
        assert_eq!(b.unsupported(), 1);
        assert_eq!(b.unsupported_reasons(), vec![("PCRE: a subroutine call", 1)]);
    }

    /// An object larger than `--max-pcre-bytes` gets no PCRE matching, as an
    /// object past ClamAV's PCREMaxFileSize.
    #[test]
    fn pcre_skips_an_object_past_its_limit() {
        let mut b = EngineBuilder::new();
        assert!(b.add_ldb_line("T.Pcre;Engine:81-255,Target:0;0&1;4d41524b;0/hel+o/", false).is_ok());
        let e = b.build();
        let buf: &[u8] = b"MARK hello";
        let scan = |pcre: usize, pcre_said: bool| {
            reset_scan_truncated();
            let limits = WholeLimits {
                pcre,
                pcre_said,
                ..WholeLimits::NONE
            };
            let found = e.scan_first_source(&buf, FileType::Unknown, None, None, None, &|_, _| false, limits, None);
            (found.is_some(), scan_was_truncated())
        };
        assert_eq!(scan(buf.len(), true), (true, false));
        // Not run, and said so; under compat, silent as clamscan is.
        assert_eq!(scan(buf.len() - 1, true), (false, true));
        assert_eq!(scan(buf.len() - 1, false), (false, false));
        reset_scan_truncated();
    }

    #[test]
    fn ldb_engine_window_enforced() {
        let mut b = EngineBuilder::new();
        // Engine:0-50 is deprecated for flevel 213 -> must be skipped.
        assert!(b.add_ldb_line("Old.Sig;Engine:0-50,Target:0;0;deadbeef", false).is_err());
        // Engine:90-255 includes 213 -> loads.
        assert!(b.add_ldb_line("Cur.Sig;Engine:90-255,Target:0;0;deadbeef", false).is_ok());
    }

    #[test]
    fn internal_anchor_across_gap() {
        // The only pre-gap literal run >=2 is the constant zero triple `000000`
        // (anchor_score 1, matches everywhere); the rare varied run `8606` sits
        // *after* a `{0-8}` gap. `pick_anchor` must choose `8606` as an Internal
        // anchor and verify the `e8 ?? 000000 {gap}` prefix backward.
        let mut b = EngineBuilder::new();
        b.add_ndb("V:0:*:e8??000000{0-8}8606", false);
        let e = b.build();
        // e8 7a 000000 | 99 (1-byte gap) | 8606  → full pattern present.
        assert!(e
            .scan(&hx("e8 7a 000000 99 8606"), FileType::Unknown)
            .is_some());
        // The rare anchor `8606` present but the backward `e8 ?? 000000` context
        // is absent → must NOT match (backward verify rejects).
        assert!(e
            .scan(&hx("11 22 334455 99 8606"), FileType::Unknown)
            .is_none());
        // Anchor present, prefix present, but the gap (10 bytes) exceeds max 8 →
        // backward gap bound must reject.
        assert!(e
            .scan(
                &hx("e8 7a 000000 00112233445566778899 8606"),
                FileType::Unknown
            )
            .is_none());
        // A buffer full of zero triples (the shape a naive anchor explodes on), but no
        // `8606` → the selective internal anchor never fires → no match, no work.
        assert!(e
            .scan(&hx("000000 000000 000000 000000 000000"), FileType::Unknown)
            .is_none());
    }

    #[test]
    fn internal_anchor_offset_constrained_falls_back() {
        // With a non-`*` offset the floating start must satisfy the offset, so
        // Internal anchoring is disallowed: the engine must still detect using
        // the fixed-prefix (zero-run) anchor, just without the selectivity win.
        let mut b = EngineBuilder::new();
        b.add_ndb("VO:0:0:e8??000000{0-8}8606", false);
        let e = b.build();
        // Pattern at offset 0 → matches.
        assert!(e
            .scan(&hx("e8 7a 000000 99 8606"), FileType::Unknown)
            .is_some());
        // Same pattern at offset 1 → offset-0 constraint rejects.
        assert!(e
            .scan(&hx("00 e8 7a 000000 99 8606"), FileType::Unknown)
            .is_none());
    }

    #[test]
    fn filesize_tdb_constraint() {
        let mut b = EngineBuilder::new();
        // The object must be 5..=6 bytes for this logical sig to fire.
        b.add_ldb("Demo.Size;Target:0,FileSize:5-6;0;deadbeef", false);
        let e = b.build();
        // 6-byte object containing the pattern → within range → matches.
        assert!(e.scan(&hx("00 deadbeef 00"), FileType::Unknown).is_some());
        // 7-byte object → outside range → suppressed despite the pattern match.
        assert!(e
            .scan(&hx("00 deadbeef 00 00"), FileType::Unknown)
            .is_none());
    }

    /// Native, a WebP is hashed for `fuzzy_img#` as `sigtool --fuzzy-img`
    /// hashes it; under `--clamav-compat`, as clamscan does, it is not.
    #[cfg(feature = "image-hash")]
    #[test]
    fn a_webp_is_hashed_except_under_compat() {
        let img = image::RgbImage::from_pixel(48, 48, image::Rgb([200, 30, 30]));
        let mut webp = std::io::Cursor::new(Vec::new());
        image::DynamicImage::ImageRgb8(img)
            .write_to(&mut webp, image::ImageFormat::WebP)
            .unwrap();
        let webp = webp.into_inner();
        let mut b = EngineBuilder::new();
        b.add_ldb(
            "Demo.FuzzyImg;Engine:150-255,Target:0;0;fuzzy_img#8000000000000000",
            false,
        );
        let e = b.build();
        let scan = |all_image_formats: bool| {
            let limits = WholeLimits {
                all_image_formats,
                ..WholeLimits::NONE
            };
            let buf: &[u8] = &webp;
            e.scan_first_source(&buf, FileType::Unknown, None, None, None, &|_, _| false, limits, None)
        };
        assert!(scan(true).is_some());
        assert!(scan(false).is_none());
    }

    /// Native, a WebP is graphics for `Target:5`, perceptual hash and byte
    /// subsignature alike; under `--clamav-compat`, as clamscan has it, not.
    #[cfg(feature = "image-hash")]
    #[test]
    fn a_webp_is_graphics_except_under_compat() {
        let img = image::RgbImage::from_pixel(48, 48, image::Rgb([200, 30, 30]));
        let mut webp = std::io::Cursor::new(Vec::new());
        image::DynamicImage::ImageRgb8(img)
            .write_to(&mut webp, image::ImageFormat::WebP)
            .unwrap();
        let webp = webp.into_inner();
        for sig in [
            "Demo.FuzzyImg;Engine:150-255,Target:5;0;fuzzy_img#8000000000000000",
            "Demo.Riff;Engine:150-255,Target:5;0;52494646",
        ] {
            let mut b = EngineBuilder::new();
            b.add_ldb(sig, false);
            let e = b.build();
            let scan = |all_image_formats: bool| {
                let limits = WholeLimits {
                    all_image_formats,
                    ..WholeLimits::NONE
                };
                let buf: &[u8] = &webp;
                e.scan_first_source(&buf, FileType::Unknown, None, None, None, &|_, _| false, limits, None)
            };
            assert!(scan(true).is_some(), "{sig}");
            assert!(scan(false).is_none(), "{sig}");
        }
    }

    /// Natively, a JPEG 2000 or JBIG2 file is graphics for `Target:5` and
    /// hashed for `fuzzy_img#`, as every format exav-imagehash decodes;
    /// under `--clamav-compat` it is neither, as for clamscan.
    #[cfg(feature = "image-hash")]
    #[test]
    fn jpeg_2000_and_jbig2_are_graphics_natively() {
        for (file, magic, hash) in [
            (
                &include_bytes!("../../../exav-render/tests/fixtures/images/rgb.jp2")[..],
                "0000000c6a502020",
                "f0a50fd80dda4b1e",
            ),
            (
                &include_bytes!("../../../exav-render/tests/fixtures/images/generic.jb2")[..],
                "974a42320d0a1a0a",
                "d656ab50a9e9c82d",
            ),
        ] {
            for (sig, graphics) in [
                (format!("Demo.Img;Engine:150-255,Target:5;0;{magic}"), true),
                (format!("Demo.FuzzyImg;Engine:150-255,Target:0;0;fuzzy_img#{hash}"), true),
                (format!("Demo.Any;Engine:150-255,Target:0;0;{magic}"), false),
            ] {
                let mut b = EngineBuilder::new();
                b.add_ldb(&sig, false);
                let e = b.build();
                for all_image_formats in [true, false] {
                    let limits = WholeLimits {
                        all_image_formats,
                        ..WholeLimits::NONE
                    };
                    let found = e.scan_first_source(&file, FileType::Unknown, None, None, None, &|_, _| false, limits, None);
                    // The control, a signature for any file, finds it in both.
                    assert_eq!(found.is_some(), all_image_formats || !graphics, "{sig} all formats {all_image_formats}");
                }
            }
        }
    }

    /// Built without `image-hash`, a `fuzzy_img#` signature is counted with
    /// what it lacks rather than loaded to never match.
    #[cfg(not(feature = "image-hash"))]
    #[test]
    fn fuzzy_img_needs_image_hash() {
        let mut b = EngineBuilder::new();
        b.add_ldb(
            "Demo.FuzzyImg;Engine:150-255,Target:0;0;fuzzy_img#8000000000000000",
            false,
        );
        assert_eq!(
            b.unsupported_reasons(),
            vec![("ldb: fuzzy_img# subsignature in a build without image-hash", 1)]
        );
    }

    #[cfg(feature = "image-hash")]
    #[test]
    fn ldb_fuzzy_img_subsig() {
        // A solid (non-black) image hashes to 8000000000000000 (spec anchor).
        let png = {
            let img = image::RgbImage::from_pixel(48, 48, image::Rgb([200, 30, 30]));
            let mut out = std::io::Cursor::new(Vec::new());
            image::DynamicImage::ImageRgb8(img)
                .write_to(&mut out, image::ImageFormat::Png)
                .unwrap();
            out.into_inner()
        };
        let mut b = EngineBuilder::new();
        b.add_ldb(
            "Demo.FuzzyImg;Engine:150-255,Target:0;0;fuzzy_img#8000000000000000",
            false,
        );
        let e = b.build();
        // Matches the image with the right hash (a fuzzy-only sig has no AC body,
        // so this also exercises the image-input candidate path).
        assert!(e.scan(&png, FileType::Unknown).is_some());
        // A different hash must not match.
        let mut b2 = EngineBuilder::new();
        b2.add_ldb(
            "Demo.FuzzyImg2;Engine:150-255,Target:0;0;fuzzy_img#deadbeefdeadbeef",
            false,
        );
        assert!(b2.build().scan(&png, FileType::Unknown).is_none());
        // Non-image input never matches a fuzzy sig (and pays no hashing cost).
        assert!(e
            .scan(b"plain text, not an image", FileType::Unknown)
            .is_none());
        // A `#<distance>` tolerance now loads and matches within the hamming
        // distance (this image hashes exactly to 8000000000000000, so it is
        // distance 0, trivially within any tolerance).
        let mut b3 = EngineBuilder::new();
        b3.add_ldb(
            "Demo.FuzzyDist;Engine:150-255,Target:0;0;fuzzy_img#8000000000000000#5",
            false,
        );
        assert!(b3.build().scan(&png, FileType::Unknown).is_some());
        // A hash 3 bits away (0x80→0x87 in byte 0) matches at distance 3 but not 2.
        let mut b4 = EngineBuilder::new();
        b4.add_ldb(
            "Demo.FuzzyNear;Engine:150-255,Target:0;0;fuzzy_img#8700000000000000#3",
            false,
        );
        assert!(b4.build().scan(&png, FileType::Unknown).is_some());
        let mut b5 = EngineBuilder::new();
        b5.add_ldb(
            "Demo.FuzzyFar;Engine:150-255,Target:0;0;fuzzy_img#8700000000000000#2",
            false,
        );
        assert!(b5.build().scan(&png, FileType::Unknown).is_none());
    }

    #[test]
    fn ancestors_end_at_the_immediate_parent_and_are_listed_outermost_first() {
        let top = Link::new(Ancestors::NONE, Some(ClType::Zip));
        let mid = Link::new(Ancestors::of(&top), None);
        let low = Link::new(Ancestors::of(&mid), Some(ClType::Rar));
        let chain = Ancestors::of(&low);
        assert_eq!(
            chain.snapshot(),
            vec![Some(ClType::Zip), None, Some(ClType::Rar)]
        );
        assert!(Ancestors::NONE.snapshot().is_empty());
        // The run ends at the innermost link and need not reach the outermost.
        assert!(chain.ends_with(&[]));
        assert!(chain.ends_with(&[ClType::Rar]));
        assert!(!chain.ends_with(&[ClType::Zip]));
        assert!(!chain.ends_with(&[ClType::Zip, ClType::Rar]), "a link in between");
        // A type that cannot be named is matched by no chain.
        assert!(!chain.ends_with(&[ClType::Pdf, ClType::Rar]));
        // Longer than the chain.
        assert!(!chain.ends_with(&[ClType::Zip, ClType::Zip, ClType::Zip, ClType::Rar]));
        // Written in the order of the chain, outermost first.
        let rar_in_zip = Link::new(Ancestors::of(&top), Some(ClType::Rar));
        let pair = Ancestors::of(&rar_in_zip);
        assert!(pair.ends_with(&[ClType::Zip, ClType::Rar]));
        assert!(!pair.ends_with(&[ClType::Rar, ClType::Zip]));
        let one = Ancestors::of(&top);
        assert!(one.ends_with(&[ClType::Zip]));
        assert!(!one.ends_with(&[ClType::Rar, ClType::Zip]));
        assert!(!Ancestors::NONE.ends_with(&[ClType::Zip]));
        assert!(Ancestors::NONE.ends_with(&[]));
    }

    #[test]
    fn ldb_container_constraint_enforced() {
        let mut b = EngineBuilder::new();
        b.add_ldb(
            "Demo.Contained;Engine:80-255,Container:CL_TYPE_OOXML_WORD,Target:0;0;deadbeef",
            false,
        );
        let e = b.build();
        let buf = hx("00 deadbeef 00");
        // Top level (no container) -> a Container-scoped sig must NOT fire.
        assert!(e.scan(&buf, FileType::Unknown).is_none());
        // Inside the wrong container -> no fire.
        assert!(e
            .scan_with_layout(&buf, FileType::Unknown, None, Some(ClType::Zip))
            .is_none());
        // Inside the right container -> fires.
        assert!(e
            .scan_with_layout(&buf, FileType::Unknown, None, Some(ClType::OoxmlWord))
            .is_some());
        // An unconstrained sig fires regardless of container context.
        let mut b2 = EngineBuilder::new();
        b2.add_ldb("Demo.Free;Target:0;0;deadbeef", false);
        assert!(b2.build().scan(&buf, FileType::Unknown).is_some());
        // An unmodeled / CL_TYPE_ANY container token is left unenforced (fires
        // at top level like an unconstrained sig).
        let mut b3 = EngineBuilder::new();
        b3.add_ldb("Demo.Any;Container:CL_TYPE_ANY,Target:0;0;deadbeef", false);
        assert!(b3.build().scan(&buf, FileType::Unknown).is_some());
    }

    #[test]
    fn logical_or_and_counts() {
        let mut b = EngineBuilder::new();
        b.add_ldb("Demo.Or;Target:0;0|1;aaaaaa;bbbbbb", false);
        let e = b.build();
        assert!(e.scan(&hx("00 aaaaaa 00"), FileType::Unknown).is_some());

        let mut b2 = EngineBuilder::new();
        b2.add_ldb("Demo.Count;Target:0;0=2;abcd", false);
        let e2 = b2.build();
        assert!(e2.scan(&hx("abcd 5f abcd"), FileType::Unknown).is_some()); // exactly 2
        assert!(e2.scan(&hx("abcd"), FileType::Unknown).is_none()); // only 1
    }

    #[test]
    fn ldb_subsig_modifiers() {
        // "malware" = 6d 61 6c 77 61 72 65 ; "MALWARE" = 4d 41 4c 57 41 52 45
        // `::i` (nocase) matches the uppercase bytes; without it, it doesn't.
        let mut bi = EngineBuilder::new();
        bi.add_ldb("Demo.I;Target:0;0;6d616c77617265::i", false);
        assert!(bi
            .build()
            .scan(&hx("4d414c57415245"), FileType::Unknown)
            .is_some());
        let mut bn = EngineBuilder::new();
        bn.add_ldb("Demo.NoI;Target:0;0;6d616c77617265", false);
        assert!(bn
            .build()
            .scan(&hx("4d414c57415245"), FileType::Unknown)
            .is_none());

        // `::w` (wide) matches the UTF-16LE form (each byte + 00), not ASCII.
        let mut bw = EngineBuilder::new();
        bw.add_ldb("Demo.W;Target:0;0;6d616c77617265::w", false);
        let ew = bw.build();
        assert!(ew
            .scan(&hx("6d006100 6c007700 61007200 6500"), FileType::Unknown)
            .is_some());
        assert!(ew.scan(&hx("6d616c77617265"), FileType::Unknown).is_none());

        // `::aw` matches either ASCII or wide.
        let mut ba = EngineBuilder::new();
        ba.add_ldb("Demo.AW;Target:0;0;6d616c77617265::aw", false);
        let ea = ba.build();
        assert!(ea.scan(&hx("6d616c77617265"), FileType::Unknown).is_some());
        assert!(ea
            .scan(&hx("6d006100 6c007700 61007200 6500"), FileType::Unknown)
            .is_some());

        // wide with a `??` wildcard: "ma<any>l" -> m00 a00 <any>00 l00
        let mut bww = EngineBuilder::new();
        bww.add_ldb("Demo.WW;Target:0;0;6d61??6c::w", false);
        assert!(bww
            .build()
            .scan(&hx("6d00 6100 9900 6c00"), FileType::Unknown)
            .is_some());
    }

    #[test]
    fn backreferences_widen_to_what_their_groups_match() {
        let wider = superset(r"p([0-9a-z]{3,6})o\k<1>(?=x)w").unwrap();
        assert_eq!(wider, "p([0-9a-z]{3,6})o(?i:[0-9a-z]{3,6})w");
        let pf = build_prefilter(r"p([0-9a-z]{3,6})o\k<1>w").unwrap();
        assert!(pf.is_match(b"pabcoabcw"));
        assert!(!pf.is_match(b"powerful words"));
        // A group whose pattern asserts where it is cannot be written elsewhere,
        // nor one that matches less when case is ignored.
        for pattern in [
            r"(^a)\k<1>",
            r"(a\b)\k<1>",
            r"(a(b))\k<1>",
            r"(?<n>a)\k<1>",
            r"([^a])\k<1>",
        ] {
            assert!(superset(pattern).is_none(), "{pattern}");
        }
    }

    /// What a pattern with a backreference matches, its prefilter does too.
    #[test]
    fn the_prefilter_of_a_backreference_hides_no_match() {
        for (pattern, flags, hay) in [
            (r"([^a])\1", "", &b"xAAx"[..]),
            (r"([^a])\1", "i", b"xbBx"),
            (r"(?i:(b))\1", "", b"BB"),
            (r"(b)(?i:\1)", "", b"bB"),
            (r"(.)\1", "s", b"\n\n"),
            (r"((?:ab|cd)+)-\1", "", b"abcd-abcd"),
            (r"(a)(?=b)b\1", "", b"aba"),
            (r"(a)(?=(?(1)b|c))(.)\2", "", b"abb"),
        ] {
            assert!(pcre_fires(pattern, flags, hay), "{pattern}");
        }
    }

    #[test]
    fn strip_lookaround_relaxes_soundly() {
        // The four lookaround forms are removed; everything else is preserved.
        assert_eq!(strip_lookaround("abc(?=def)ghi").unwrap(), "abcghi");
        assert_eq!(strip_lookaround("a(?!x)b").unwrap(), "ab");
        assert_eq!(strip_lookaround("a(?<=x)b").unwrap(), "ab");
        assert_eq!(strip_lookaround("a(?<!x)b").unwrap(), "ab");
        // Nested groups inside a lookaround are removed with it.
        assert_eq!(strip_lookaround("a(?=b(?:c)d)e").unwrap(), "ae");
        // Non-lookaround constructs are preserved verbatim.
        assert_eq!(strip_lookaround("(?:abc)").unwrap(), "(?:abc)");
        assert_eq!(strip_lookaround("(?<name>x)y").unwrap(), "(?<name>x)y"); // named group, not lookbehind
        assert_eq!(strip_lookaround("[()?=]").unwrap(), "[()?=]"); // parens/`?=` in a class
        assert_eq!(strip_lookaround(r"a\(?=b").unwrap(), r"a\(?=b"); // escaped paren
        // A backreference can't be soundly reduced.
        assert!(strip_lookaround(r"(a)\1").is_none());
        assert!(strip_lookaround(r"(?=(a))\k<1>").is_none());
        // build_prefilter yields None when nothing was stripped.
        assert!(build_prefilter("(?:abc)def").is_none());
        // ...and a compilable superset when lookaround is present.
        assert!(build_prefilter("foo(?=bar)baz").is_some());
    }

    #[test]
    fn pcre_lookahead_prefilter_is_correct() {
        // A PCRE with a negative lookahead: match `http` NOT followed by `s`.
        // The prefilter (lookahead stripped → `http`) must never hide a real
        // match, and must still reject buffers lacking the literal.
        let mut b = EngineBuilder::new();
        b.add_ldb(
            "Demo.Look;Engine:81-255,Target:0;0&1;7061796c6f6164;0/payload.{0,4}http(?!s)/",
            false,
        );
        assert_eq!(b.unsupported(), 0);
        let e = b.build();
        // Lookahead satisfied (http not followed by s) -> match.
        assert!(e.scan(b"x payload xx http://y", FileType::Unknown).is_some());
        // Lookahead fails (https) -> no match, even though `http` is present.
        assert!(e
            .scan(b"x payload xx https://y", FileType::Unknown)
            .is_none());
        // Literal absent -> prefilter rejects -> no match (and cheaply).
        assert!(e.scan(b"x payload xx ftp://y", FileType::Unknown).is_none());
    }

    #[test]
    fn ldb_pcre_offset_prefixed_subsig() {
        // `[Offset:]Trigger/PCRE/Flags`. This prefix carries the great majority
        // of the PCRE subsignatures in a live daily.cvd, so failing to parse it
        // costs most of the ones that would otherwise load.

        // EOF-n: the match must start n bytes from the end. 368 of the 369 real
        // ones are this shape (a trailing marker).
        let mut b = EngineBuilder::new();
        b.add_ldb(
            "Demo.PcreEof;Engine:81-255,Target:0;0&1;6d616c77617265;EOF-3:0/abc/",
            false,
        );
        assert_eq!(b.unsupported(), 0, "an EOF-relative PCRE subsig must load");
        let e = b.build();
        // "abc" sits exactly 3 bytes from the end -> inside the window.
        assert!(e.scan(b"malware ...... abc", FileType::Unknown).is_some());
        // Same bytes present, but not at EOF-3 -> the offset gate rejects it.
        assert!(e.scan(b"malware abc ......", FileType::Unknown).is_none());

        // Absolute offset.
        let mut b2 = EngineBuilder::new();
        b2.add_ldb(
            "Demo.PcreAbs;Engine:81-255,Target:0;0&1;6d616c77617265;0:0/xyz/",
            false,
        );
        assert_eq!(b2.unsupported(), 0, "an absolute-offset PCRE subsig must load");
        let e2 = b2.build();
        assert!(e2.scan(b"xyz malware", FileType::Unknown).is_some());
        assert!(e2.scan(b"malware xyz", FileType::Unknown).is_none());

        // An offset kind that needs a PE layout this path doesn't carry must stay
        // COUNTED-unsupported rather than load and silently never match.
        let mut b3 = EngineBuilder::new();
        b3.add_ldb(
            "Demo.PcreEp;Engine:81-255,Target:1;0&1;6d616c77617265;EP+7:0/abc/",
            false,
        );
        assert_eq!(
            b3.unsupported(),
            1,
            "an EP-relative PCRE offset must be counted, not silently loaded"
        );
    }

    #[test]
    fn ldb_pcre_subsig() {
        // subsig0: literal "malware"; subsig1: a PCRE (triggered by subsig 0)
        // matching `payload[0-9]+`. Expression requires both.
        let mut b = EngineBuilder::new();
        b.add_ldb(
            "Demo.Pcre;Engine:81-255,Target:0;0&1;6d616c77617265;0/payload[0-9]+/",
            false,
        );
        assert_eq!(b.unsupported(), 0, "PCRE subsig should load");
        let e = b.build();
        assert!(e
            .scan(b"x malware x payload42 x", FileType::Unknown)
            .is_some());
        // Trigger present but the regex fails -> no detection.
        assert!(e
            .scan(b"x malware x payloadZZ x", FileType::Unknown)
            .is_none());
        // No trigger -> the PCRE is never evaluated.
        assert!(e.scan(b"clean payload99", FileType::Unknown).is_none());

        // Case-insensitive flag.
        let mut bi = EngineBuilder::new();
        bi.add_ldb(
            "Demo.PcreI;Engine:81-255,Target:0;0&1;6d616c77617265;0/PAYLOAD/i",
            false,
        );
        assert!(bi
            .build()
            .scan(b"malware payload", FileType::Unknown)
            .is_some());
    }

    #[test]
    fn ldb_byte_compare_subsig() {
        // subsig0: literal "ANCHOR"; subsig1: byte-compare reading 4 decimal
        // ASCII bytes at +6 from the anchor and testing `= 1234`.
        let mut b = EngineBuilder::new();
        b.add_ldb(
            "Demo.Bcomp;Engine:81-255,Target:0;0&1;414e43484f52;0(>>6#d4#=1234)",
            false,
        );
        assert_eq!(b.unsupported(), 0, "byte-compare subsig should load");
        let e = b.build();
        assert!(e.scan(b"ANCHOR1234tail", FileType::Unknown).is_some());
        // Same anchor, different value -> comparison fails.
        assert!(e.scan(b"ANCHOR9999tail", FileType::Unknown).is_none());

        // Raw little-endian binary compare: 2 bytes at the anchor start `> 0`.
        let mut br = EngineBuilder::new();
        br.add_ldb(
            "Demo.BcompRaw;Engine:81-255,Target:0;0&1;414e43484f52;0(>>6#il2#>0)",
            false,
        );
        assert!(br
            .build()
            .scan(b"ANCHOR\x01\x00rest", FileType::Unknown)
            .is_some());
    }

    #[test]
    fn ep_and_section_offsets() {
        // EP+4: the pattern must start at (entry file offset) + 4 = 6.
        let e = ndb("E:0:EP+4:cafebabe");
        let layout = PeLayout {
            entry: Some(2),
            section_rawptrs: vec![0, 0x800],
            section_rawsizes: vec![0x800, 0x800],
            version_info: Vec::new(),
        };
        let buf = hx("00000000 0000 cafebabe"); // cafebabe at offset 6
        assert!(e
            .scan_with_layout(&buf, FileType::Pe, Some(&layout), None)
            .is_some());
        // Without layout the EP offset can't be resolved -> no match.
        assert!(e.scan(&buf, FileType::Pe).is_none());

        // S0+2: relative to section 0's file offset (0) + 2 = 2.
        let s = ndb("S:0:S0+2:cafebabe");
        assert!(s
            .scan_with_layout(&hx("0000 cafebabe"), FileType::Pe, Some(&layout), None)
            .is_some());
    }

    #[test]
    fn ldb_group_count() {
        // (0|1|2)>1: total matches across subsigs 0,1,2 must exceed 1.
        let mut b = EngineBuilder::new();
        b.add_ldb(
            "Demo.Grp;Target:0;(0|1|2)>1;deadbeef;cafebabe;0badf00d",
            false,
        );
        let e = b.build();
        assert!(e
            .scan(&hx("deadbeef cafebabe"), FileType::Unknown)
            .is_some());
        assert!(e.scan(&hx("deadbeef"), FileType::Unknown).is_none());

        // comma form (0|1|2)>1,2: total>1 AND >=2 distinct subsigs matched.
        let mut b2 = EngineBuilder::new();
        b2.add_ldb("Demo.GrpY;Target:0;(0|1|2)>1,2;abcd;ef01;2345", false);
        let e2 = b2.build();
        // subsig 0 twice: total 2 (>1) but only 1 distinct -> no match
        assert!(e2.scan(&hx("abcd abcd"), FileType::Unknown).is_none());
        // two distinct subsigs: total 2 (>1) and 2 distinct -> match
        assert!(e2.scan(&hx("abcd ef01"), FileType::Unknown).is_some());
    }

    #[test]
    fn ndb_character_class_boundary_is_supported() {
        // (B), (L), (W) are ClamAV word/line/non-alnum boundary classes.
        // They must be parsed without error (not rejected as unsupported).
        let mut b = EngineBuilder::new();
        b.add_ndb("B:0:*:(B)cafebabe", false);
        b.add_ndb("L:0:*:cafe(B)babe", false);
        b.add_ndb("W:0:*:(L)cafe(L)", false);
        b.add_ndb("N:0:*:(W)deadbeef(W)", false);
        // Negated forms must also be accepted.
        b.add_ndb("X:0:*:!(B)cafebabe", false);
        b.add_ndb("Y:0:*:cafe!(L)babe", false);
        b.add_ndb("Z:0:*:!(W)deadbeef!(W)", false);
        assert_eq!(b.unsupported(), 0);
    }

    #[test]
    fn boundary_markers_hold_only_at_their_boundary() {
        use crate::byte_source::BlockCache;
        // The body or sub-signature, what it matches, what it does not.
        type Case = (&'static str, &'static [&'static str], &'static [&'static str]);
        let cases: &[Case] = &[
            ("(B)72756e", &["run", "a run", "a_run", "a.run", "<run"], &["trunk", "a\"run"]),
            ("72756e(B)", &["run", "run ", "run=", "run\""], &["runk", "run."]),
            ("(L)72756e(L)", &["run", "a\r\nrun\r\nb", "\nrun\r"], &[" run", "run "]),
            ("(W)72756e(W)", &["run", "=run.", "_run_"], &["trun", "runk", "1run"]),
            ("!(B)72756e", &["trun"], &["run", " run", "\"run"]),
            ("72756e!(L)", &["run ", "run\r\n"], &["run", "run\n"]),
            ("6162!(L)6364", &["ab cd", "ab\rcd"], &["ab\ncd", "abcd"]),
            ("!(W)72756e!(W)", &["trunk"], &["run", " runk", "trun "]),
            ("6162(B)6364", &["ab cd", "ab.cd", "ab\"cd"], &["abcd", "abzcd", "ab  cd"]),
            ("6162(L)6364", &["ab\ncd", "ab\r\ncd", "ab\rcd"], &["abcd", "ab cd"]),
            ("6162!(W)6364", &["abzcd"], &["ab cd", "abcd"]),
            // The anchor past a gap: the marker is checked going backward.
            ("(B)61*6263646566", &["a..bcdef", " a bcdef"], &["za..bcdef"]),
            ("72756e{0-2}(B)", &["run", "runny"], &["runnings"]),
            ("1:(B)72756e", &[" run"], &["run", "  run", "xrun"]),
            ("EOF-3:72756e(B)", &["a run"], &["run "]),
            ("(B)72756e::i", &[" RUN"], &["TRUN"]),
            ("(B)72756e::w", &[" r\0u\0n\0"], &["tr\0u\0n\0"]),
            ("6162(B)6364::w", &["a\0b\0 \0c\0d\0"], &["a\0b\0z\0c\0d\0"]),
            ("(B)72756e::f", &[" run"], &["a.runs"]),
        ];
        for &(sig, yes, no) in cases {
            let mut b = EngineBuilder::new();
            b.add_ldb(&format!("T;Target:0;0;{sig}"), false);
            assert_eq!(b.unsupported(), 0, "{sig}");
            let e = b.build();
            for (object, want) in yes.iter().map(|o| (o, true)).chain(no.iter().map(|o| (o, false))) {
                let found = e.scan(object.as_bytes(), FileType::Unknown).is_some();
                assert_eq!(found, want, "{sig} on {object:?}");
                // Read in blocks, with the boundary on either side of an edge.
                if sig.contains("::w") || sig.starts_with("1:") {
                    continue;
                }
                for pad in 56..66 {
                    let mut file = vec![b'\n'; pad];
                    file.extend(object.as_bytes());
                    let src = BlockCache::with_sizes(std::io::Cursor::new(file.clone()), 64, 256).unwrap();
                    let streamed = e.scan_first_source(&src, FileType::Unknown, None, None, None, &|_, _| false, WholeLimits::NONE, None);
                    let whole = e.scan(&file, FileType::Unknown);
                    assert_eq!(streamed, whole, "{sig} on {object:?} after {pad} bytes");
                }
            }
        }
    }

    #[test]
    fn ldb_subsig_offset_prefix() {
        // Subsignature with a numeric offset prefix: must match at offset 2.
        let mut b = EngineBuilder::new();
        b.add_ldb("Demo.Off;Target:0;0;2:cafebabe", false);
        let e = b.build();
        assert!(e.scan(&hx("0000 cafebabe"), FileType::Unknown).is_some());
        assert!(e
            .scan(&hx("00000000 cafebabe"), FileType::Unknown)
            .is_none());
    }

    #[test]
    fn fuzzy_img_subsig_rejects_non_ascii_hash() {
        // Regression: multi-byte UTF-8 in the 16-char hash field caused a
        // byte-index panic in parse_fuzzy_subsig (engine.rs:2092).
        let mut b = EngineBuilder::new();
        b.add_ldb("X;Target:0;0;fuzzy_img#\u{03e9}\u{03e9}\u{03e9}\u{03e9}\u{03e9}\u{03e9}\u{03e9}\u{03e9}", false);
        // Should be dropped as unsupported, not panic.
        assert_eq!(b.unsupported(), 1);
    }

    #[test]
    fn pick_anchor_overflow_does_not_panic() {
        // Regression: fixed prefix width accumulation overflowed on crafted
        // input (engine.rs:2540).  Saturating_add prevents the panic.
        let mut b = EngineBuilder::new();
        // A pattern with enough elements to exercise the width accumulation path.
        b.add_ndb("O:0:*:deadbeef*cafebabe*deadbeef*cafebabe*deadbeef", false);
        let _ = b.build(); // must not panic
    }

    /// A literal behind a fixed gap of 2^32 bytes is 2^32 past the start; the
    /// distance does not fit the prefix, so it must not be stored cut to its
    /// low bits (`2`, which put the start two bytes before the anchor).
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn an_anchor_past_u32_of_fixed_prefix_is_not_a_fixed_one() {
        use super::parse::pick_anchor;
        let elems = [
            Elem::Bytes(vec![0, 0]),
            Elem::Gap { min: 1 << 32, max: Some(1 << 32) },
            Elem::Bytes(b"rare literal".to_vec()),
        ];
        if let Some(Prefix::Fixed { anchor_idx: 2, len }) = pick_anchor(&elems, true, None) {
            panic!("stored a distance of {len}");
        }
    }

    /// A shorter but rare literal must outrank a longer ubiquitous one, and
    /// `pick_anchor` must actually anchor on it.
    ///
    /// The pair is real. `"http://" {7-15} ":7878"` is a live signature, and a
    /// 12 MB spreadsheet relationships part drove its `"http://"` anchor to
    /// 61,489 hits while `":7878"` occurs in it zero times. Length-only ranking
    /// picks `"http://"`; a live main+daily set has it in 9,225 bodies against
    /// 1 for `":7878"`, which is what makes the right choice visible without
    /// any reference corpus.
    #[test]
    fn a_rare_literal_outranks_a_popular_one() {
        use super::parse::pick_anchor;
        // Each call is one body. The proportions are what the real set looks
        // like: a literal hundreds of signatures are built around, against one
        // that appears in a single signature.
        let stats = GramStats::build(500, |f| {
            for _ in 0..500 {
                f(b"http://");
            }
            f(b":7878");
        });
        let (rare, popular) = (
            anchor_score(b":7878", Some(&stats)),
            anchor_score(b"http://", Some(&stats)),
        );
        assert!(rare > popular, "\":7878\" ({rare}) must beat \"http://\" ({popular})");

        // With no statistics (the state while a body is first parsed), the
        // ranking is the original length order, so the build-time re-pick
        // is doing real work rather than confirming a choice already made.
        assert!(anchor_score(b":7878", None) < anchor_score(b"http://", None));

        // A literal no signature shares keeps scoring its length, so ordinary
        // binary patterns are untouched.
        assert_eq!(anchor_score(b"\x9a\x3f\xe1\x07\xb2", Some(&stats)), 5);

        // End to end: the anchor moves past the gap onto the rare literal.
        let elems = vec![
            Elem::Bytes(b"http://".to_vec()),
            Elem::Gap {
                min: 7,
                max: Some(15),
            },
            Elem::Bytes(b":7878".to_vec()),
        ];
        assert!(
            matches!(
                pick_anchor(&elems, true, Some(&stats)),
                Some(Prefix::Internal { anchor_idx: 2 })
            ),
            "must anchor past the gap on the rare literal, got {:?}",
            pick_anchor(&elems, true, Some(&stats))
        );
    }

    /// Grams in a single body are dropped to keep the counting map small; that
    /// must not change any score, since `log2(1)` is already zero.
    #[test]
    fn single_body_grams_cost_nothing() {
        let stats = GramStats::build(2, |f| {
            f(b"ONLYONCE");
            f(b"ALSOONCE");
        });
        assert_eq!(anchor_score(b"ONLYONCE", Some(&stats)), 8);
        assert_eq!(anchor_score(b"ONLYONCE", None), 8);
    }

    /// A short literal must be charged for every body that CONTAINS it, not
    /// only for bodies that are exactly it.
    ///
    /// Regression. Counting credited each literal only at the window width its
    /// own lookup would use, so the 2-gram `"//"` was counted from two-byte
    /// literals alone (a handful), while the tens of thousands of longer
    /// literals containing it credited nothing. `"//"` then scored as rare,
    /// beat the correctly-penalised `"http://"`, and anchors migrated onto the
    /// most common fragments in the set: measured, +84% token verifies on one
    /// spreadsheet part, with `"://"` and `"htt"` becoming hot anchors.
    #[test]
    fn a_short_literal_is_charged_for_every_body_containing_it() {
        // No body IS "//" or "://": they only ever appear inside a longer one.
        let stats = GramStats::build(500, |f| {
            for _ in 0..500 {
                f(b"http://example");
            }
        });
        for frag in [&b"//"[..], b"://", b"htt"] {
            assert!(
                anchor_score(frag, Some(&stats)) < anchor_score(b"http://", Some(&stats)),
                "{:?} must not outrank the literal it is a fragment of ({} vs {})",
                String::from_utf8_lossy(frag),
                anchor_score(frag, Some(&stats)),
                anchor_score(b"http://", Some(&stats))
            );
        }
    }

    /// The repeat filter is an optimisation, so it must not change an answer.
    /// Same literals through both paths (the exact single pass a small build
    /// takes, and the filtered two-pass a full database takes) must score
    /// identically.
    #[test]
    fn the_repeat_filter_changes_no_score() {
        use crate::grams::FILTER_MIN_BODIES;
        let feed = |f: &mut dyn FnMut(&[u8])| {
            for _ in 0..300 {
                f(b"POPULAR!");
            }
            for _ in 0..7 {
                f(b"UNCOMMON");
            }
            f(b"SINGLETON");
        };
        let exact = GramStats::build(1, feed);
        let filtered = GramStats::build(FILTER_MIN_BODIES, feed);
        for lit in [&b"POPULAR!"[..], b"UNCOMMON", b"SINGLETON", b"ABSENT!!"] {
            assert_eq!(
                anchor_score(lit, Some(&exact)),
                anchor_score(lit, Some(&filtered)),
                "paths disagree on {:?}",
                String::from_utf8_lossy(lit)
            );
        }
    }

    // --- gap-split matcher equivalence -------------------------------------

    /// Reference present/absent oracle: a straightforward recursive matcher that
    /// tries every gap length and every alternation branch (no fast-path
    /// shortcuts), so it computes exact existence. The gap-split simulator must
    /// agree with this on every case.
    fn bt_match(toks: &[Elem], buf: &[u8], pos: usize, nocase: bool) -> bool {
        let (head, rest) = match toks.split_first() {
            None => return true,
            Some(x) => x,
        };
        match head {
            Elem::Bytes(b) => {
                pos + b.len() <= buf.len()
                    && bytes_eq(&buf[pos..pos + b.len()], b, nocase)
                    && bt_match(rest, buf, pos + b.len(), nocase)
            }
            Elem::AnyByte => pos < buf.len() && bt_match(rest, buf, pos + 1, nocase),
            Elem::HiNibble(h) => {
                pos < buf.len() && buf[pos] >> 4 == *h && bt_match(rest, buf, pos + 1, nocase)
            }
            Elem::LoNibble(l) => {
                pos < buf.len() && buf[pos] & 0x0f == *l && bt_match(rest, buf, pos + 1, nocase)
            }
            &Elem::Edge { mark, side, neg } => {
                edge_holds(buf, pos, mark, side, neg) && bt_match(rest, buf, pos, nocase)
            }
            Elem::Gap { min, max } => {
                let avail = buf.len().saturating_sub(pos);
                let hi = max.unwrap_or(avail).min(avail);
                (*min..=hi).any(|g| bt_match(rest, buf, pos + g, nocase))
            }
            Elem::Alt { opts, neg: false } => opts.iter().any(|o| {
                pos + o.len() <= buf.len()
                    && bytes_eq(&buf[pos..pos + o.len()], o, nocase)
                    && bt_match(rest, buf, pos + o.len(), nocase)
            }),
            Elem::AltMasked { opts } => opts.iter().any(|o| {
                pos + o.len() <= buf.len()
                    && masked_eq(o, &buf[pos..pos + o.len()], nocase)
                    && bt_match(rest, buf, pos + o.len(), nocase)
            }),
            Elem::Alt { opts, neg: true } => {
                let l = opts.first().map(|o| o.len()).unwrap_or(0);
                l > 0
                    && pos + l <= buf.len()
                    && !opts.iter().any(|o| bytes_eq(o, &buf[pos..pos + l], nocase))
                    && bt_match(rest, buf, pos + l, nocase)
            }
        }
    }

    /// A tiny deterministic PRNG (SplitMix64) so the differential test is
    /// reproducible without a `rand` dependency.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// Build a random token program (Bytes / AnyByte / nibble / gap / alternation,
    /// negated or not) over a 3-symbol alphabet: the full element set the
    /// simulator handles.
    fn rand_toks(rng: &mut Rng, alpha: &[u8]) -> Vec<Elem> {
        let n = 1 + rng.below(5);
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            match rng.below(9) {
                7 => {
                    // Alternation with an empty branch: `(ab|)`, the optional-run
                    // form. Variable width, so it exercises the same paths a gap
                    // does but with a literal alternative.
                    let len = 1 + rng.below(2);
                    let opt: Vec<u8> = (0..len).map(|_| alpha[rng.below(alpha.len())]).collect();
                    out.push(Elem::Alt {
                        opts: vec![opt, Vec::new()],
                        neg: false,
                    });
                }
                8 => {
                    // Masked alternation: branches carrying nibble wildcards, of
                    // possibly differing lengths.
                    let k = 2 + rng.below(2);
                    let opts = (0..k)
                        .map(|_| {
                            let len = 1 + rng.below(2);
                            (0..len)
                                .map(|_| {
                                    let b = alpha[rng.below(alpha.len())];
                                    match rng.below(3) {
                                        0 => (b, 0xff),
                                        1 => (b & 0xf0, 0xf0),
                                        _ => (b & 0x0f, 0x0f),
                                    }
                                })
                                .collect::<Vec<(u8, u8)>>()
                        })
                        .collect();
                    out.push(Elem::AltMasked { opts });
                }
                0 => {
                    let len = 1 + rng.below(3);
                    out.push(Elem::Bytes((0..len).map(|_| alpha[rng.below(alpha.len())]).collect()));
                }
                1 => out.push(Elem::AnyByte),
                2 => out.push(Elem::HiNibble((rng.below(16)) as u8)),
                3 => out.push(Elem::LoNibble((rng.below(16)) as u8)),
                4 => {
                    let min = rng.below(3);
                    let max = if rng.below(4) == 0 {
                        None
                    } else {
                        Some(min + rng.below(5))
                    };
                    out.push(Elem::Gap { min, max });
                }
                5 => {
                    let k = 2 + rng.below(2);
                    let opts = (0..k)
                        .map(|_| {
                            let len = 1 + rng.below(2);
                            (0..len).map(|_| alpha[rng.below(alpha.len())]).collect::<Vec<u8>>()
                        })
                        .collect();
                    out.push(Elem::Alt { opts, neg: false });
                }
                _ => {
                    // Negated alternation: all options share one length.
                    let k = 2 + rng.below(2);
                    let len = 1 + rng.below(2);
                    let opts = (0..k)
                        .map(|_| (0..len).map(|_| alpha[rng.below(alpha.len())]).collect::<Vec<u8>>())
                        .collect();
                    out.push(Elem::Alt { opts, neg: true });
                }
            }
        }
        out
    }

    /// The gap-split simulator must return the exact present/absent answer for
    /// every token program, buffer, start, and case-fold flag. This correctness
    /// is what makes the split path a detection-preserving drop-in. Checked
    /// against the exhaustive `bt_match` oracle over a large random sample.
    /// Additionally asserts the split path never *misses* what the backtracking
    /// `match_forward` finds (`match_forward ⟹ gap_split`).
    #[test]
    fn gap_split_matches_backtracker() {
        let alpha = b"AaB"; // includes an upper/lower pair so nocase matters
        let mut rng = Rng(0xD1CE_F00D_1234_5678);
        for _ in 0..200_000 {
            let toks = rand_toks(&mut rng, alpha);
            let blen = rng.below(25);
            let buf: Vec<u8> = (0..blen).map(|_| alpha[rng.below(alpha.len())]).collect();
            let pos = if buf.is_empty() { 0 } else { rng.below(buf.len() + 1) };
            let nocase = rng.below(2) == 0;
            let lower = buf.to_ascii_lowercase();

            let want = bt_match(&toks, &buf, pos, nocase);
            // Both occurrence paths, every case. These buffers are far too
            // small to ever exhaust the real memo budget, so with only
            // `OccCache::new()` the direct search (the path a large buffer
            // takes once a token blows the position cap) went unexercised
            // here, and a divergence in it would have passed silently.
            for cap in [MAX_OCC_TOTAL, 0] {
                let mut b2 = u64::MAX;
                let mut occ = OccCache::with_cap(cap);
                let got = gap_split_match(&toks, &buf, pos, nocase, &lower, &mut b2, &mut occ);
                assert_eq!(
                    want, got,
                    "gap-split wrong (occ cap {cap}): toks={toks:?} buf={buf:?} pos={pos} nocase={nocase}"
                );
            }
            let mut b2 = u64::MAX;
            let mut occ = OccCache::new();
            let got = gap_split_match(&toks, &buf, pos, nocase, &lower, &mut b2, &mut occ);
            // The backtracking walk must never find a match the split path misses.
            let mut b1 = u64::MAX;
            if match_forward(&toks, &buf, pos, nocase, &mut b1) {
                assert!(
                    got,
                    "gap-split dropped a backtracking match: toks={toks:?} buf={buf:?} pos={pos} nocase={nocase}"
                );
            }
        }
    }

    /// The backward simulator must return the *identical start* the backtracking
    /// `match_backward` returns, not merely some valid one, or a body's
    /// reported offset would shift. Same randomized corpus as the forward test.
    #[test]
    fn gap_split_backward_matches_backtracker() {
        let alpha = b"AaB";
        let mut rng = Rng(0x5EED_1234_ABCD_9876);
        let mut matched = 0u32;
        for _ in 0..200_000 {
            let toks = rand_toks(&mut rng, alpha);
            let blen = rng.below(25);
            let buf: Vec<u8> = (0..blen).map(|_| alpha[rng.below(alpha.len())]).collect();
            let end = if buf.is_empty() { 0 } else { rng.below(buf.len() + 1) };
            let nocase = rng.below(2) == 0;
            let lower = buf.to_ascii_lowercase();

            let mut b1 = u64::MAX;
            let want = match_backward(&toks, &buf, end, nocase, &mut b1);
            // Memoised and direct occurrence paths alike: see the forward test.
            for cap in [MAX_OCC_TOTAL, 0] {
                let mut b2 = u64::MAX;
                let mut occ = OccCache::with_cap(cap);
                let got =
                    gap_split_match_backward(&toks, &buf, end, nocase, &lower, &mut b2, &mut occ);
                assert_eq!(
                    want, got,
                    "backward split wrong (occ cap {cap}): toks={toks:?} buf={buf:?} end={end} nocase={nocase}"
                );
            }
            let mut b2 = u64::MAX;
            let mut occ = OccCache::new();
            let got =
                gap_split_match_backward(&toks, &buf, end, nocase, &lower, &mut b2, &mut occ);
            assert_eq!(
                want, got,
                "backward split wrong: toks={toks:?} buf={buf:?} end={end} nocase={nocase}"
            );
            if want.is_some() {
                matched += 1;
            }
        }
        // Guard against the corpus degenerating into all-misses, which would make
        // the equality assertion vacuous.
        assert!(matched > 10_000, "too few matches to be meaningful: {matched}");
    }

    #[test]
    fn gap_split_backward_start_is_the_shortest_gap() {
        // `A?{0,4}B` ending at the second `B`: the walk takes the shortest gap,
        // so the start is the *later* `A`. Pinning this keeps the reconstruction
        // honest independently of the randomized test.
        let buf = b"AxxBAxB".to_vec();
        let toks = vec![
            Elem::Bytes(b"A".to_vec()),
            Elem::Gap {
                min: 0,
                max: Some(4),
            },
            Elem::Bytes(b"B".to_vec()),
        ];
        let lower = buf.to_ascii_lowercase();
        let mut b = u64::MAX;
        let mut occ = OccCache::new();
        assert_eq!(
            gap_split_match_backward(&toks, &buf, buf.len(), false, &lower, &mut b, &mut occ),
            Some(4),
            "must return the start the backtracker returns (shortest gap first)"
        );
        let mut b2 = u64::MAX;
        assert_eq!(
            match_backward(&toks, &buf, buf.len(), false, &mut b2),
            Some(4)
        );
    }

    /// The behaviour this replaced. Two open-ended pre-anchor gaps over dense
    /// repetitive content with an absent leading literal: the backtracking walk
    /// enumerates gap-length pairs quadratically and gets cut off by its step
    /// budget, which surfaces as `LIMITS-EXCEEDED` on a file that is in fact
    /// clean. The simulator finishes the same search and gives the true answer.
    #[test]
    fn backward_simulator_answers_where_the_backtracker_gives_up() {
        let buf = vec![b'a'; 3_000];
        let toks = vec![
            Elem::Bytes(b"Z".to_vec()), // never present, so the search must exhaust
            Elem::Gap { min: 0, max: None },
            Elem::Bytes(b"a".to_vec()),
            Elem::Gap { min: 0, max: None },
            Elem::Bytes(b"a".to_vec()),
        ];
        let lower = buf.to_ascii_lowercase();
        // The per-call cap the backtracking walk ran under.
        const CAP: u64 = 200_000;

        // Backtracking walk: cut off by its cap, having decided nothing.
        let mut steps = CAP;
        assert_eq!(match_backward(&toks, &buf, buf.len(), false, &mut steps), None);
        assert_eq!(steps, 0, "the backtracker should have drained its budget");

        // Simulator: a real "no match", with the budget barely touched.
        reset_scan_truncated();
        let mut sim = CAP;
        let mut occ = OccCache::new();
        assert_eq!(
            gap_split_match_backward(&toks, &buf, buf.len(), false, &lower, &mut sim, &mut occ),
            None
        );
        assert!(!scan_was_truncated(), "must not report an incomplete search");
        assert!(sim > CAP / 2, "should finish well inside the budget, spent {}", CAP - sim);
    }

    #[test]
    fn gap_split_backward_unbounded_gap_terminates_cheaply() {
        // The shape a backtracking matcher blows up on: an open-ended pre-anchor
        // gap over dense repetitive content. The simulator must answer within a
        // tiny budget.
        let buf = vec![b'a'; 200_000];
        let toks = vec![
            Elem::Bytes(b"a".to_vec()),
            Elem::Gap { min: 0, max: None },
            Elem::Bytes(b"a".to_vec()),
        ];
        let lower = buf.to_ascii_lowercase();
        let mut budget = 5_000_000u64;
        let mut occ = OccCache::new();
        let got =
            gap_split_match_backward(&toks, &buf, buf.len(), false, &lower, &mut budget, &mut occ);
        assert!(got.is_some(), "must find the match");
        assert!(!scan_was_truncated(), "must not report truncation");
    }

    /// Direct spot-checks of the simulator against hand-worked cases: unbounded
    /// gap, bounded gap, nibble-in-part, alternation-in-part.
    #[test]
    fn gap_split_spot_cases() {
        let check = |toks: &[Elem], buf: &[u8], pos: usize, nocase: bool| -> bool {
            let lower = buf.to_ascii_lowercase();
            let mut b = u64::MAX;
            let mut occ = OccCache::new();
            gap_split_match(toks, buf, pos, nocase, &lower, &mut b, &mut occ)
        };
        // Unbounded gap between two literals.
        let t = vec![
            Elem::Bytes(vec![0xAA]),
            Elem::Gap { min: 0, max: None },
            Elem::Bytes(vec![0xBB]),
        ];
        assert!(check(&t, &[0xAA, 0x11, 0x22, 0xBB], 0, false));
        assert!(!check(&t, &[0xAA, 0x11, 0x22], 0, false)); // no BB
        assert!(!check(&t, &[0xBB, 0xAA], 0, false)); // wrong order from pos 0
        // Bounded gap {1-2}: BB must be 1..=2 bytes after AA.
        let t = vec![
            Elem::Bytes(vec![0xAA]),
            Elem::Gap { min: 1, max: Some(2) },
            Elem::Bytes(vec![0xBB]),
        ];
        assert!(check(&t, &[0xAA, 0x00, 0xBB], 0, false)); // gap 1
        assert!(check(&t, &[0xAA, 0x00, 0x00, 0xBB], 0, false)); // gap 2
        assert!(!check(&t, &[0xAA, 0xBB], 0, false)); // gap 0 < min
        assert!(!check(&t, &[0xAA, 0, 0, 0, 0xBB], 0, false)); // gap 3 > max
        // Nibble inside a part: AA <hi=5> BB.
        let t = vec![
            Elem::Bytes(vec![0xAA]),
            Elem::HiNibble(0x5),
            Elem::Bytes(vec![0xBB]),
        ];
        assert!(check(&t, &[0xAA, 0x53, 0xBB], 0, false));
        assert!(!check(&t, &[0xAA, 0x63, 0xBB], 0, false));
        // Alternation inside a part.
        let t = vec![
            Elem::Bytes(vec![0xAA]),
            Elem::Alt { opts: vec![vec![0x11], vec![0x22, 0x33]], neg: false },
            Elem::Bytes(vec![0xBB]),
        ];
        assert!(check(&t, &[0xAA, 0x11, 0xBB], 0, false));
        assert!(check(&t, &[0xAA, 0x22, 0x33, 0xBB], 0, false));
        assert!(!check(&t, &[0xAA, 0x44, 0xBB], 0, false));
        // Case folding.
        let t = vec![Elem::Bytes(b"ab".to_vec())];
        assert!(check(&t, b"AB", 0, true));
        assert!(!check(&t, b"AB", 0, false));
    }

    /// The trickier anchor/element classes (negated alternation and an Internal
    /// anchor whose start comes from the backward walk) detect correctly, at
    /// the right start.
    #[test]
    fn tricky_constructs_are_detected_at_their_start() {
        let run = |line: &str, buf: &[u8]| -> bool {
            let e = ndb(line);
            e.scan(buf, FileType::Unknown).is_some()
        };
        // Negated alternation: `dead !(1122|3344) beef` matches only when the
        // middle 2 bytes are neither excluded option.
        assert!(run("NegAlt:0:*:dead!(1122|3344)beef", &hx("dead 5566 beef")));
        assert!(!run("NegAlt:0:*:dead!(1122|3344)beef", &hx("dead 1122 beef")));
        // Internal anchor: only pre-gap literal is a weak zero-run; the rare
        // literal `cafebabe` past the gap is the anchor, start via backward walk.
        assert!(run("Intern:0:*:00000000*cafebabe", &hx("00000000 99 cafebabe")));
        assert!(!run("Intern:0:*:00000000*cafebabe", &hx("00000000 99 deadbeef")));

        // The Internal-anchor detection reports the start the backward walk
        // finds.
        let internal = ndb("IOff:0:*:00000000*cafebabe");
        let buf = hx("77 00000000 99 cafebabe");
        assert_eq!(
            internal.scan(&buf, FileType::Unknown).map(|(_, o, _)| o),
            Some(1)
        );
    }

    #[test]
    fn the_regex_budget_scales_with_the_object() {
        const MIB: u64 = 1 << 20;
        let rate = Some(DEFAULT_REGEX_STEPS);
        let at = |len: u64, rate: Option<u64>| regex_budget_at(len, rate, REGEX_FLOOR_BYTES);
        // Under 50 MiB, and at it, the floor: 100 million at the default.
        assert_eq!(at(0, rate), 100_000_000);
        assert_eq!(at(1, rate), 100_000_000);
        assert_eq!(at(50 * MIB, rate), 100_000_000);
        // Past it, in proportion.
        assert_eq!(at(50 * MIB + 1, rate), 100_000_001);
        assert_eq!(at(51 * MIB, rate), 102_000_000);
        assert_eq!(at(1024 * MIB, rate), 2_048_000_000);
        // A small rate gives a small budget.
        assert_eq!(at(1, Some(200)), 10_000);
        // The floor is a parameter: a few bytes stand for the 50 MiB.
        assert_eq!(regex_budget_at(1, Some(MIB), 100), 100);
        assert_eq!(regex_budget_at(100, Some(MIB), 100), 100);
        assert_eq!(regex_budget_at(250, Some(MIB), 100), 250);
        assert_eq!(regex_budget_at(500, Some(MIB), 100), 5 * 100);
        // No bound.
        assert_eq!(at(1, None), usize::MAX);
        assert_eq!(at(u64::MAX, None), usize::MAX);
        // A huge length or rate saturates.
        assert_eq!(at(u64::MAX, rate), usize::MAX);
        assert_eq!(at(u64::MAX, Some(u64::MAX)), usize::MAX);
        assert_eq!(at(1, Some(u64::MAX)), usize::MAX);
        // The limits of a scan take the length of the whole object.
        let limits = WholeLimits {
            regex_steps: Some(MIB),
            ..WholeLimits::NONE
        };
        assert_eq!(limits.regex_budget(1), 50 << 20);
        assert_eq!(limits.regex_budget(60 << 20), 60 << 20);
        assert_eq!(WholeLimits { regex_steps: None, ..limits }.regex_budget(1), usize::MAX);
    }

    #[test]
    fn the_matcher_bounds_scale_with_the_object() {
        const MIB: u64 = 1 << 20;
        let rate = Some(DEFAULT_MATCHER_STEPS);
        let floor = (512_000_000, 16_000_000);
        // Up to 256 MiB, the floor.
        assert_eq!(matcher_bounds(1, rate), floor);
        assert_eq!(matcher_bounds(0, rate), floor);
        assert_eq!(matcher_bounds(256 * MIB, rate), floor);
        // Past it, in proportion; the cap is a 32nd of the pool.
        assert_eq!(matcher_bounds(257 * MIB, rate), (514_000_000, 16_062_500));
        assert_eq!(matcher_bounds(512 * MIB, rate), (2 * floor.0, 2 * floor.1));
        assert_eq!(matcher_bounds(512 * MIB, rate).0 / 32, matcher_bounds(512 * MIB, rate).1);
        // A small rate gives a small pool.
        assert_eq!(matcher_bounds(1, Some(1)), (256, 8));
        // No bound.
        assert_eq!(matcher_bounds(1, None), (u64::MAX, u64::MAX));
        assert_eq!(matcher_bounds(u64::MAX, None), (u64::MAX, u64::MAX));
        // A huge length or rate saturates.
        assert_eq!(matcher_bounds(u64::MAX, rate), (u64::MAX, u64::MAX / 32));
        assert_eq!(matcher_bounds(u64::MAX, Some(u64::MAX)), (u64::MAX, u64::MAX / 32));
        assert_eq!(matcher_bounds(1, Some(u64::MAX)), (u64::MAX, u64::MAX / 32));
    }

    #[test]
    fn group_cost_caps_concentrated_draw_and_flags_truncation() {
        // The flag is thread-local and test threads are reused: leave it as
        // found so no other test observes a truncation it did not cause.
        reset_scan_truncated();
        let mut g = GroupCost::new(100);
        // Cheap verifies never trip the cap, however many run.
        for _ in 0..10_000 {
            assert!(g.admit(0, 7));
            g.charge(0, 7, 0);
        }
        assert!(!scan_was_truncated(), "zero-draw groups must not interact");
        // One group drawing past the cap is refused from then on.
        g.charge(0, 7, 60);
        assert!(g.admit(0, 7));
        g.charge(0, 7, 50);
        assert!(!g.admit(0, 7), "110 drawn past a cap of 100 trips it");
        assert!(scan_was_truncated(), "tripping the cap is an incomplete search");
        // A different group, or the same value in another partition, is
        // unaffected: the cap bounds concentrated cost, not total work.
        reset_scan_truncated();
        let mut g = GroupCost::new(10);
        g.charge(0, 7, 11);
        assert!(g.admit(0, 8));
        assert!(g.admit(1, 7));
        assert!(!scan_was_truncated(), "distinct groups must not interact");
        reset_scan_truncated();
    }

    /// A random body over bytes that also make up the haystacks, drawing on
    /// every element the parser accepts.
    fn rand_hex(rng: &mut Rng) -> String {
        const LIT: [&str; 6] = ["61", "62", "63", "41", "00", "ff"];
        let lit = |rng: &mut Rng, n: usize| -> String {
            (0..n).map(|_| LIT[rng.below(LIT.len())]).collect()
        };
        let n = 2 + rng.below(2);
        let mut s = lit(rng, n);
        for _ in 0..rng.below(4) {
            s += match rng.below(9) {
                0 => "??".to_string(),
                1 => "*".to_string(),
                2 => format!("{{{}-{}}}", rng.below(3), 3 + rng.below(4)),
                3 => format!("{{{}}}", rng.below(4)),
                4 => "(6162|63)".to_string(),
                5 => "!(61|62)".to_string(),
                6 => "6?".to_string(),
                7 => "?1".to_string(),
                _ => format!("{{{}-}}", rng.below(3)),
            }
            .as_str();
            let n = 2 + rng.below(2);
            s += &lit(rng, n);
        }
        s
    }

    /// A random signature line: plain `.ndb` bodies at various offsets, and
    /// logical signatures with modifiers, PCRE (linear and lookaround) and
    /// byte-compare subsignatures.
    fn rand_sig(rng: &mut Rng, i: usize) -> (bool, String) {
        if rng.below(2) == 0 {
            let off = ["*", "0", "3", "EOF-12", "2,4", "EOF-20,8"][rng.below(6)];
            return (false, format!("N{i}:0:{off}:{}", rand_hex(rng)));
        }
        let modifier = ["", "::i", "::f", "::a", "::wa"][rng.below(5)];
        let mut subs = vec![format!("{}{modifier}", rand_hex(rng)), rand_hex(rng)];
        let expr = match rng.below(5) {
            0 => {
                let p = ["a+b", "c[ab]{2}", "(?i)ab+", "b(?=c)"][rng.below(4)];
                subs.push(format!("0/{p}/"));
                "0&2"
            }
            1 => {
                let p = ["EOF-30:0/a[bc]/", "5:0/ab/", "0,9:0/ab/"][rng.below(3)];
                subs.push(p.to_string());
                "(0|1)&2"
            }
            2 => {
                let (at, kind, cmp) = (
                    rng.below(3),
                    ["d2", "h2", "il2"][rng.below(3)],
                    ["=", ">", "<"][rng.below(3)],
                );
                subs.push(format!("0(>>{at}#{kind}#{cmp}10)"));
                "0&2"
            }
            3 => "0|1",
            _ => "0&1",
        };
        (
            true,
            format!("L{i};Engine:81-255,Target:0;{expr};{}", subs.join(";")),
        )
    }

    fn rand_haystack(rng: &mut Rng) -> Vec<u8> {
        const BYTES: &[u8] = b"abcAB\x00\xff";
        (0..rng.below(400))
            .map(|_| BYTES[rng.below(BYTES.len())])
            .collect()
    }

    /// Reads counted through a block cache over `bytes`.
    fn counted_cache(
        bytes: Vec<u8>,
        block: usize,
        held: usize,
    ) -> (impl ByteSource, std::rc::Rc<std::cell::Cell<usize>>) {
        use std::io::{Cursor, Read, Seek, SeekFrom};
        struct Counted(Cursor<Vec<u8>>, std::rc::Rc<std::cell::Cell<usize>>);
        impl Read for Counted {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                let n = self.0.read(b)?;
                self.1.set(self.1.get() + n);
                Ok(n)
            }
        }
        impl Seek for Counted {
            fn seek(&mut self, p: SeekFrom) -> std::io::Result<u64> {
                self.0.seek(p)
            }
        }
        let read = std::rc::Rc::new(std::cell::Cell::new(0));
        let src = Counted(Cursor::new(bytes), read.clone());
        (crate::byte_source::BlockCache::with_sizes(src, block, held).unwrap(), read)
    }

    /// Bodies set aside whose token past an open-ended gap comes after their
    /// hit have it searched in the windows the sweep reads as it goes by, so
    /// no walk over the object follows the sweep: it is read once, and again
    /// around the hits. The answers are those of the object in memory, with
    /// the token where the last of the bodies looks for it, in the middle, or
    /// not at all.
    #[test]
    fn the_tokens_past_a_gap_are_searched_as_the_sweep_goes_by() {
        const BODIES: usize = 8;
        const SIZE: usize = 4 << 20;
        let mut rng = Rng(0xbeef);
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let head = |i: usize| [0xc0 | i as u8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
        let tail = |i: usize| [0xd0 | i as u8, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5];
        let mut b = EngineBuilder::new();
        for i in 0..BODIES {
            b.add_ndb(&format!("Far{i}:0:*:{}*{}", hex(&head(i)), hex(&tail(i))), false);
        }
        let e = b.build();
        for (matching, tail_at) in [(None, 0), (Some(5), 3 << 20), (Some(7), SIZE - 100)] {
            let mut buf: Vec<u8> = (0..SIZE).map(|_| rng.next() as u8).collect();
            for i in 0..BODIES {
                let at = (i + 1) * 40_000;
                buf[at..at + 12].copy_from_slice(&head(i));
            }
            if let Some(i) = matching {
                buf[tail_at..tail_at + 6].copy_from_slice(&tail(i));
            }
            let limits = WholeLimits { near_reach: 1 << 14, ..WholeLimits::NONE };
            let want_first = e.scan(&buf, FileType::Unknown);
            let mut want_all = Vec::new();
            e.scan_all_with_layout(&buf, FileType::Unknown, None, None, &mut want_all);
            assert_eq!(want_first.is_some(), matching.is_some(), "{matching:?}");

            let (src, read) = counted_cache(buf.clone(), 64 << 10, 512 << 10);
            let first = e.scan_first_source(&src, FileType::Unknown, None, None, None, &|_, _| false, limits, None);
            assert_eq!(first, want_first, "{matching:?}");
            let reads = read.get() as f64 / SIZE as f64;
            assert!(reads < 1.4, "{matching:?}: the object was read {reads:.2} times");
            let (src, read) = counted_cache(buf.clone(), 64 << 10, 512 << 10);
            let mut all = Vec::new();
            e.scan_all_source(&src, FileType::Unknown, None, None, None, &mut all, limits, None);
            assert_eq!(all, want_all, "{matching:?}");
            let reads = read.get() as f64 / SIZE as f64;
            assert!(reads < 1.4, "{matching:?}: the object was read {reads:.2} times");
        }
    }

    /// The blocks searched as windows go by are those the direct search
    /// finds, whatever the sizes of the windows and the gaps between them
    /// (the runs of one byte the sweep skips), in either case, for the tokens
    /// of any length that occur, or do not, in either case; a run of one
    /// byte that is not longer than a window leaves no block unsearched.
    #[test]
    fn the_blocks_searched_ahead_are_those_of_the_direct_search() {
        let mut rng = Rng(0xa11);
        let naive = |hay: &[u8], pat: &[u8], b: usize| -> Vec<usize> {
            let last = hay.len() - pat.len();
            (b * OCC_BLOCK..=((b + 1) * OCC_BLOCK - 1).min(last))
                .filter(|&q| &hay[q..q + pat.len()] == pat)
                .collect()
        };
        let (mut searched, mut skipped_over, mut whole) = (0, 0, 0);
        for round in 0..40 {
            let n = 3 * OCC_BLOCK + rng.below(OCC_BLOCK);
            let mut buf: Vec<u8> = (0..n).map(|_| b"abAB"[rng.below(4)]).collect();
            // Few enough to be looked for one by one, or many.
            let needles: Vec<(Vec<u8>, bool)> = (0..if round % 3 == 0 { 3 * DIRECT_TOKENS } else { 8 })
                .map(|_| {
                    let len = 1 + rng.below(5);
                    ((0..len).map(|_| b"abAB"[rng.below(4)]).collect(), rng.below(2) == 0)
                })
                .collect();
            // The windows, and the run of the last byte of each that the
            // sweep may have passed over.
            let skips = round % 2 == 0;
            let (mut windows, mut at, mut longest_run) = (Vec::new(), 0, 0);
            while at < n {
                let len = [1, 999, 1000, 4096, 65_000, OCC_BLOCK, OCC_BLOCK + 7][rng.below(7)].min(n - at);
                let mut end = at + len;
                if skips && rng.below(4) == 0 {
                    end = (end + rng.below(3 * SWEEP_WINDOW)).min(n);
                    let last = buf[at + len - 1];
                    buf[at + len..end].fill(last);
                    longest_run = longest_run.max(end - at - len);
                    skipped_over += 1;
                }
                windows.push((at, len, end));
                at = end;
            }
            let lower = buf.to_ascii_lowercase();
            let mut occ = OccCache::new();
            let mut ahead = Ahead::new(usize::MAX, n);
            let los: Vec<usize> = needles.iter().map(|_| rng.below(n)).collect();
            for ((needle, nocase), &lo) in needles.iter().zip(&los) {
                ahead.note(needle, *nocase, lo, n);
            }
            for &(at, len, end) in &windows {
                ahead.window(&mut occ, at, &buf[at..at + len], end);
            }
            ahead.flush(&mut occ);
            for ((needle, nocase), _) in needles.iter().zip(&los) {
                // The first the token was noted for, if it was noted twice.
                let at = needles.iter().position(|(n, c)| (n, c) == (needle, nocase)).unwrap();
                let lo = los[at];
                let map = if *nocase { &occ.ci } else { &occ.cs };
                let Some(OccEntry::Held(held)) = map.get(&needle[..]) else {
                    // Left to the walk after the sweep, when a run of one
                    // byte was too long to be held.
                    assert!(longest_run > SWEEP_WINDOW, "round {round}: {needle:?} is not held");
                    continue;
                };
                let (hay, pat) = match nocase {
                    true => (&lower[..], needle.to_ascii_lowercase()),
                    false => (&buf[..], needle.clone()),
                };
                for b in (0..n.div_ceil(OCC_BLOCK)).filter(|&b| held.searched.has(b)) {
                    let runs = held.runs.get(&b).map_or(&[][..], |v| &v[..]);
                    let got: Vec<usize> = runs.iter().flat_map(|r| r.first()..=r.last()).collect();
                    assert_eq!(got, naive(hay, &pat, b), "round {round}, block {b}, needle {needle:?}");
                    assert!(b >= lo / OCC_BLOCK, "round {round}: block {b} before the hit at {lo}");
                    searched += 1;
                }
                // To the object's end, and in one piece, when no run of one
                // byte was too long to be held.
                if longest_run <= SWEEP_WINDOW {
                    let last = (n - needle.len()) / OCC_BLOCK;
                    assert!(held.searched.has(last), "round {round}: {needle:?} not searched to the end");
                    assert_eq!(held.searched.0.len(), 1, "round {round}: a hole in {:?}", held.searched.0);
                    whole += 1;
                }
            }
            assert_eq!(ahead.live, 0, "round {round}: the token was not searched to the end");
        }
        assert!(searched > 300 && skipped_over > 20 && whole > 100, "{searched} blocks, {skipped_over} gaps");

        // A memo that is half held by what was asked about: nothing is
        // searched ahead, and nothing is refused.
        let n = 6 * OCC_BLOCK;
        let buf: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
        let needles: Vec<Vec<u8>> = (0..3).map(|i| vec![0xf0 | i, 0xe0, 0xd0]).collect();
        let mut occ = OccCache::with_cap(1000);
        occ.total = occ.cap / 2;
        let mut ahead = Ahead::new(usize::MAX, n);
        for needle in &needles {
            ahead.note(needle, false, 0, n);
        }
        for (i, w) in buf[..].chunks(OCC_BLOCK).enumerate() {
            ahead.window(&mut occ, i * OCC_BLOCK, w, (i + 1) * OCC_BLOCK);
        }
        assert_eq!(occ.total, occ.cap / 2);
        assert_eq!(ahead.live, 0);
        // The block before the last window is what stays.
        assert!(ahead.kept.len() <= 2 * OCC_BLOCK, "{} bytes kept", ahead.kept.len());
        assert!(occ.cs.is_empty(), "something was searched");
    }

    /// What the sweep searches for the bodies set aside as it goes by changes
    /// no answer: gapped signatures of every shape, over objects with their
    /// parts and tokens across the edges of the sweep's windows and of the
    /// memo's blocks, and runs of one byte over the windows' ends, answer as
    /// they do on the object in memory, in the order they are found in and
    /// with the same cut-short scans.
    #[test]
    fn what_the_sweep_searches_for_the_bodies_set_aside_changes_no_answer() {
        use crate::byte_source::BlockCache;
        let mut rng = Rng(0x7a11);
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let (mut matched, mut matching_gapped) = (0, 0);
        // The last rounds have thousands of signatures, and of tokens.
        for round in 0..32 {
            let big = round >= 30;
            let size = 140_000 + rng.below(200_000);
            // Letters, so that a case-insensitive body has a case to fold.
            let frags: Vec<Vec<u8>> = (0..if big { 3000 } else { 12 })
                .map(|_| (0..8 + rng.below(5)).map(|_| b'a' + rng.below(26) as u8).collect())
                .collect();
            let planted = if big { 1500 } else { 10 };
            let mut buf: Vec<u8> = (0..size).map(|_| rng.next() as u8).collect();
            for _ in 0..rng.below(5) {
                let (at, len) = (rng.below(size - 3000), 64 + rng.below(2500));
                buf[at..at + len].fill(0);
            }
            // The last two fragments are never in the object.
            for f in &frags[..planted] {
                for _ in 0..1 + rng.below(3) {
                    let at = match rng.below(3) {
                        0 => rng.below(size - f.len()),
                        // Across the edge of a window of the sweep, or of a
                        // block of the memo.
                        k => {
                            let step = if k == 1 { SWEEP_WINDOW } else { OCC_BLOCK };
                            (1 + rng.below(size / step - 1)) * step - rng.below(f.len() + 1)
                        }
                    };
                    let at = at.min(size - f.len());
                    buf[at..at + f.len()].copy_from_slice(f);
                    if rng.below(3) == 0 {
                        buf[at..at + f.len()].make_ascii_uppercase();
                    }
                }
            }
            let mut b = EngineBuilder::new();
            let mut sigs = Vec::new();
            for i in 0..if big { 2500 } else { 10 } {
                let pick = |rng: &mut Rng| hex(&frags[rng.below(frags.len())]);
                let (a, c, d) = (pick(&mut rng), pick(&mut rng), pick(&mut rng));
                let line = match rng.below(7) {
                    0 => format!("N{i}:0:*:{a}*{c}"),
                    1 => format!("N{i}:0:*:{a}*{c}*{d}"),
                    2 => format!("N{i}:0:*:{a}{{2-6}}{c}*{d}"),
                    3 => format!("N{i}:0:*:({a}|{c})*{d}"),
                    4 => format!("N{i}:0:*:{a}??*{c}"),
                    5 => format!("N{i}:0:*:{a}*({c}|{d})"),
                    _ => format!("L{i};Engine:81-255,Target:0;0;{a}*{c}::i"),
                };
                if line.starts_with('L') {
                    b.add_ldb(&line, false);
                } else {
                    b.add_ndb(&line, false);
                }
                sigs.push(line);
            }
            let e = b.build();

            reset_scan_truncated();
            let want = e.scan(&buf, FileType::Unknown);
            let want_truncated = scan_was_truncated();
            let mut want_all = Vec::new();
            e.scan_all_with_layout(&buf, FileType::Unknown, None, None, &mut want_all);
            matched += want.is_some() as usize;
            matching_gapped += want_all.len();

            for (block, held) in [(61, 4 * 61), (4096, 64 << 10)] {
                let src = BlockCache::with_sizes(std::io::Cursor::new(buf.clone()), block, held).unwrap();
                // Hits verified as they come, and buffered for the gate of
                // the logical signatures from the first.
                for (near, gate) in [(0, GATE_MIN_HITS), (16, GATE_MIN_HITS), (0, 1)] {
                    GATE_HITS_MIN.set(gate);
                    let limits = WholeLimits { near_reach: near, ..WholeLimits::NONE };
                    let ctx = || format!("round {round}, near {near}, gate {gate}, block {block}: {sigs:?}");
                    reset_scan_truncated();
                    let first = e.scan_first_source(&src, FileType::Unknown, None, None, None, &|_, _| false, limits, None);
                    assert_eq!(first, want, "{}", ctx());
                    assert_eq!(scan_was_truncated(), want_truncated, "{}", ctx());
                    let mut all = Vec::new();
                    e.scan_all_source(&src, FileType::Unknown, None, None, None, &mut all, limits, None);
                    assert_eq!(all, want_all, "{}", ctx());
                }
                GATE_HITS_MIN.set(GATE_MIN_HITS);
            }
        }
        reset_scan_truncated();
        assert!(matched > 10, "too few matching rounds ({matched}) to exercise anything");
        assert!(matching_gapped > 30, "too few matches ({matching_gapped}) to exercise anything");
    }

    /// Bodies set aside that each look past an open-ended gap for a token of
    /// their own are served by the sweep and one walk over the object after
    /// it, not a walk each; the answers are those of the object in memory,
    /// for the first match and for all of them, and with the token in the
    /// object where the last of them looks for it, or not at all.
    #[test]
    fn the_tokens_of_the_bodies_set_aside_are_searched_in_one_walk() {
        const BODIES: usize = 8;
        const SIZE: usize = 4 << 20;
        let mut rng = Rng(0xf00d);
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let head = |i: usize| [0xc0 | i as u8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
        let tail = |i: usize| [0xd0 | i as u8, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5];
        // The back signature has its anchor, the longer literal, past the gap.
        let back_head = [0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f];
        let back_anchor = [0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c];
        let mut b = EngineBuilder::new();
        for i in 0..BODIES {
            b.add_ndb(&format!("Far{i}:0:*:{}*{}", hex(&head(i)), hex(&tail(i))), false);
        }
        b.add_ndb(&format!("Back:0:*:{}*{}", hex(&back_head), hex(&back_anchor)), false);
        let e = b.build();
        for (matching, tail_at) in [(None, SIZE - 100), (Some(5), 3 << 20), (Some(7), SIZE - 100)] {
            let mut buf: Vec<u8> = (0..SIZE).map(|_| rng.next() as u8).collect();
            for i in 0..BODIES {
                let at = (i + 1) * 40_000;
                buf[at..at + 12].copy_from_slice(&head(i));
            }
            // The anchor of `Back` comes late; its first part never.
            buf[SIZE - 5000..SIZE - 4988].copy_from_slice(&back_anchor);
            if let Some(i) = matching {
                buf[tail_at..tail_at + 6].copy_from_slice(&tail(i));
            }
            let limits = WholeLimits { near_reach: 1 << 14, ..WholeLimits::NONE };
            let want_first = e.scan(&buf, FileType::Unknown);
            let mut want_all = Vec::new();
            e.scan_all_with_layout(&buf, FileType::Unknown, None, None, &mut want_all);
            assert_eq!(want_first.is_some(), matching.is_some(), "{matching:?}");

            let (src, read) = counted_cache(buf.clone(), 64 << 10, 512 << 10);
            let first = e.scan_first_source(&src, FileType::Unknown, None, None, None, &|_, _| false, limits, None);
            let mut all = Vec::new();
            e.scan_all_source(&src, FileType::Unknown, None, None, None, &mut all, limits, None);
            assert_eq!(first, want_first, "{matching:?}");
            assert_eq!(all, want_all, "{matching:?}");
            // The two scans each make the sweep, which searches the tokens
            // past a gap as it goes by, and a walk for the token before the
            // anchor of `Back`, which is far back when the sweep finds the
            // anchor: 3.7 times the object, where one walk for each of the
            // nine tokens makes 18.
            let reads = read.get() as f64 / SIZE as f64;
            assert!(reads < 4.0, "{matching:?}: the object was read {reads:.2} times");
        }
    }

    /// Tokens wished for are searched in the blocks of the walk a token asked
    /// about makes, up to half of the memo: the token asked about is memoised
    /// to its last block however many are wished for, and a wished token is
    /// searched in the blocks the walk passes and no others.
    #[test]
    fn tokens_wished_for_leave_half_the_memo_to_the_token_asked_about() {
        let mut buf = vec![b'.'; 4 * OCC_BLOCK];
        let last = buf.len() - 1;
        let cap = 800;
        let mut occ = OccCache::with_cap(cap);
        let needles: Vec<Vec<u8>> = (0..20).map(|i| format!("wished{i}").into_bytes()).collect();
        // Each wished token occurs once in each block.
        for b in 0..4 {
            for (i, n) in needles.iter().enumerate() {
                let at = b * OCC_BLOCK + 100 + 20 * i;
                buf[at..at + n.len()].copy_from_slice(n);
            }
        }
        // The last wished token asks for the second block only.
        occ.wish(needles.iter().enumerate().map(|(i, n)| {
            let (lo, hi) = if i == 19 { (OCC_BLOCK, OCC_BLOCK + 5) } else { (0, last) };
            (n.clone().into_boxed_slice(), false, lo, hi)
        }));
        let asked = occ.visit(&buf[..], &buf[..], b"asked", false, 0, last - 5, |_, _| true);
        assert_eq!(asked, Some(true), "the token asked about was refused");
        assert!(occ.total >= cap / 2 && occ.total <= cap, "{} of {cap}", occ.total);
        // The blocks a token holds.
        let held = |occ: &OccCache, n: &[u8]| -> Vec<usize> {
            match occ.cs.get(n) {
                Some(OccEntry::Held(h)) => (0..4).filter(|&b| h.searched.has(b)).collect(),
                _ => Vec::new(),
            }
        };
        assert_eq!(held(&occ, b"asked"), [0, 1, 2, 3]);
        // Searched, some of the wished tokens, in the first block of the walk.
        let wished = needles.iter().filter(|n| !held(&occ, n).is_empty()).count();
        assert!((10..=19).contains(&wished), "{wished} wished tokens held");
        assert!(needles.iter().all(|n| held(&occ, n).is_empty() || held(&occ, n) == [0]));
        // Past the half, the rest were left alone, not marked refused.
        assert!(needles.iter().all(|n| !matches!(occ.cs.get(&n[..]), Some(OccEntry::Failed))));
        // A wished token holds no block the walk did not pass.
        assert!(held(&occ, &needles[19]).is_empty());
    }

    /// A sweep that a match stops half way leaves the blocks it searched for
    /// the bodies set aside held, those that have no occurrence of the token
    /// as well: verifying them does not read the object again from their
    /// hits to where the sweep stopped.
    #[test]
    fn a_sweep_that_stops_leaves_what_it_searched_held() {
        const SIZE: usize = 4 << 20;
        let mut rng = Rng(0x57d9);
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let head = [0xc3, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99];
        let tail = [0xd3, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5];
        let near = [0x5a, 0x4b, 0x3c, 0x2d, 0x1e, 0x0f, 0x1f, 0x2f];
        let mut b = EngineBuilder::new();
        b.add_ndb(&format!("Far:0:*:{}*{}", hex(&head), hex(&tail)), false);
        b.add_ndb(&format!("Near:0:*:{}", hex(&near)), false);
        let e = b.build();
        let mut buf: Vec<u8> = (0..SIZE).map(|_| rng.next() as u8).collect();
        buf[100_000..100_010].copy_from_slice(&head);
        buf[3 << 20..(3 << 20) + 8].copy_from_slice(&near);
        let limits = WholeLimits { near_reach: 1 << 14, ..WholeLimits::NONE };
        let want = e.scan(&buf, FileType::Unknown);
        assert_eq!(want.as_ref().map(|m| m.0.as_str()), Some("Near"));
        let (src, read) = counted_cache(buf.clone(), 64 << 10, 512 << 10);
        let first = e.scan_first_source(&src, FileType::Unknown, None, None, None, &|_, _| false, limits, None);
        assert_eq!(first, want);
        // The sweep to the match, and the rest of the object for the token.
        let reads = read.get() as f64 / SIZE as f64;
        assert!(reads < 1.4, "the object was read {reads:.2} times");
    }

    /// What the memo says it holds, counted again: a token that holds its
    /// blocks, and a token refused.
    fn held_units(occ: &OccCache) -> usize {
        let units = |e: &OccEntry| match e {
            OccEntry::Held(h) => h.units(),
            OccEntry::Failed => OCC_TOKEN_COST,
        };
        occ.cs.values().chain(occ.ci.values()).map(units).sum()
    }

    /// The memo counts what it holds, whatever it refuses: a token refused
    /// gives back what it took, however it came to be refused (a block that
    /// does not fit, a token that occurs too often, the biggest giving way),
    /// and the count is the sum of what the tokens hold.
    #[test]
    fn the_memo_counts_what_it_holds_whatever_it_refuses() {
        let mut rng = Rng(0xacc7);
        let buf: Vec<u8> = (0..4 * OCC_BLOCK).map(|_| b"abcd"[rng.below(4)]).collect();
        let (mut refused, mut shed) = (0, 0);
        for round in 0..90 {
            let cap = [300, 2000, 30_000][round % 3];
            let mut occ = OccCache::with_cap(cap);
            if round % 2 == 0 {
                occ.share = cap / 8;
            }
            let needles: Vec<Vec<u8>> = (0..10)
                .map(|_| (0..1 + rng.below(4)).map(|_| b"abcd"[rng.below(4)]).collect())
                .collect();
            for step in 0..40 {
                let needle = &needles[rng.below(needles.len())];
                let lo = rng.below(buf.len() - 8);
                let hi = lo + rng.below(buf.len() - 8 - lo + 1);
                match rng.below(5) {
                    0..=2 => {
                        occ.visit(&buf[..], &buf[..], needle, false, lo, hi, |_, _| true);
                    }
                    3 => {
                        let before = occ.total;
                        occ.shed_over_half();
                        shed += (occ.total < before) as usize;
                    }
                    _ => {
                        let b = rng.below(4);
                        occ.put(needle, false, b, b + 1, &[]);
                    }
                }
                let failed = occ.cs.values().filter(|e| matches!(e, OccEntry::Failed)).count();
                assert_eq!(occ.total, held_units(&occ), "round {round}, step {step}");
                // A token that was refused for want of room was counted
                // after the memo was full.
                assert!(occ.total <= cap + failed * OCC_TOKEN_COST, "round {round}: {} of {cap}", occ.total);
                refused += failed;
            }
        }
        assert!(refused > 200 && shed > 5, "{refused} refused, {shed} shed");
    }

    /// A block without an occurrence costs the memo nothing, so that a memo
    /// holds thousands of tokens that were searched in all the blocks of a
    /// large object.
    #[test]
    fn blocks_without_an_occurrence_cost_the_memo_nothing() {
        let mut occ = OccCache::new();
        // The blocks of an object of 64 MiB.
        let blocks = 1024;
        for i in 0..5000u32 {
            let fill = occ.put(&i.to_le_bytes(), false, 0, blocks, &[]);
            assert!(fill != Fill::Refused, "token {i} was refused");
        }
        assert!(occ.total <= 5000 * (OCC_TOKEN_COST + OCC_RANGE_COST), "{}", occ.total);
        assert_eq!(occ.probe(&777u32.to_le_bytes(), false, 700), Some(Fill::Held));
        // A token that occurs costs for the blocks it occurs in only.
        let at = 700 * OCC_BLOCK + 5;
        occ.put(b"occurs", false, 0, blocks, &[OccRun::new(at, at + 2)]);
        assert_eq!(occ.total, 5000 * (OCC_TOKEN_COST + OCC_RANGE_COST) + OCC_TOKEN_COST + OCC_RANGE_COST + 1 + OCC_BLOCK_COST);
    }

    /// A token that occurs too often to hold a share of the memo is left to
    /// the search where it is asked about, and the others are held: asked
    /// about, and searched ahead.
    #[test]
    fn a_token_that_occurs_too_often_leaves_room_for_the_others() {
        let n = 4 * OCC_BLOCK;
        let mut buf = b"ab".repeat(n / 2);
        for b in 0..4 {
            buf[b * OCC_BLOCK + 1000..b * OCC_BLOCK + 1003].copy_from_slice(b"zzq");
        }
        // `ac` every 32 bytes: not so many in a block that it is refused for
        // them, but over the share in the blocks it is asked about.
        for i in (1..n).step_by(32) {
            buf[i] = b'c';
        }
        let last = n - 4;
        let mut occ = OccCache::with_cap(1_000_000);
        occ.share = 5000;
        assert_eq!(occ.visit(&buf[..], &buf[..], b"ab", false, 0, last, |_, _| true), None);
        assert!(matches!(occ.cs.get(&b"ab"[..]), Some(OccEntry::Failed)));
        assert_eq!(occ.total, OCC_TOKEN_COST, "it kept what it held");
        assert_eq!(occ.visit(&buf[..], &buf[..], b"zzq", false, 0, last, |_, _| true), Some(true));

        let mut occ = OccCache::with_cap(1_000_000);
        occ.share = 5000;
        let mut ahead = Ahead::new(usize::MAX, n);
        for token in [&b"ab"[..], b"ac", b"zzq"] {
            ahead.note(token, false, 0, n);
        }
        for (i, w) in buf[..].chunks(OCC_BLOCK / 2).enumerate() {
            ahead.window(&mut occ, i * OCC_BLOCK / 2, w, (i + 1) * OCC_BLOCK / 2);
            // `ac` occurs 2048 times in the first block, and would in the
            // four of them: it is refused when the first is searched.
            if i == 2 {
                assert!(matches!(occ.cs.get(&b"ac"[..]), Some(OccEntry::Failed)), "ac is held");
            }
        }
        ahead.flush(&mut occ);
        assert!(matches!(occ.cs.get(&b"ab"[..]), Some(OccEntry::Failed)));
        match occ.cs.get(&b"zzq"[..]) {
            Some(OccEntry::Held(held)) => assert_eq!(held.searched.0, [(0, 4)]),
            _ => panic!("the rare token was not held"),
        }
        assert_eq!(occ.total, held_units(&occ));
    }

    /// Past half of the memo, the tokens that hold the most give way to what
    /// is searched ahead, and what the others hold is not touched.
    #[test]
    fn the_biggest_tokens_give_way_to_what_is_searched_ahead() {
        let n = 4 * OCC_BLOCK;
        let mut rng = Rng(0xb16);
        let buf: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
        let mut occ = OccCache::with_cap(3000);
        let runs: Vec<OccRun> = (0..1500).map(|i| OccRun::new(2 * i, 2 * i)).collect();
        occ.put(b"big", false, 0, 1, &runs);
        occ.put(b"mid", false, 0, 1, &runs[..100]);
        assert!(occ.total >= occ.cap / 2);
        let mid = occ.total - OCC_TOKEN_COST - OCC_RANGE_COST - 1500 - OCC_BLOCK_COST;
        let mut ahead = Ahead::new(usize::MAX, n);
        ahead.note(b"\xf0\xe0\xd0", false, 0, n);
        for (i, w) in buf[..].chunks(OCC_BLOCK).enumerate() {
            ahead.window(&mut occ, i * OCC_BLOCK, w, (i + 1) * OCC_BLOCK);
        }
        ahead.flush(&mut occ);
        assert!(matches!(occ.cs.get(&b"big"[..]), Some(OccEntry::Failed)));
        match occ.cs.get(&b"mid"[..]) {
            Some(OccEntry::Held(h)) => assert_eq!(h.units(), mid),
            _ => panic!("the smaller token was refused"),
        }
        match occ.cs.get(&b"\xf0\xe0\xd0"[..]) {
            Some(OccEntry::Held(h)) => assert_eq!(h.searched.0, [(0, 4)]),
            _ => panic!("the token searched ahead was not held"),
        }
        assert_eq!(occ.total, held_units(&occ));
    }

    /// A hit at the start of a window has the block it starts in searched,
    /// when the block lies in the one before the window: the sweep keeps it.
    /// A token asked about only near a hit, in what the sweep has dropped, is
    /// left to the search where it is asked about.
    #[test]
    fn a_hit_near_the_start_of_a_window_has_its_own_block_searched() {
        let mut rng = Rng(0x10ac);
        let n = 5 * OCC_BLOCK;
        let buf: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
        let mut occ = OccCache::new();
        let mut ahead = Ahead::new(usize::MAX, n);
        ahead.window(&mut occ, 0, &buf[..2 * OCC_BLOCK], 2 * OCC_BLOCK);
        let at = 2 * OCC_BLOCK - 20;
        let needle = &buf[at..at + 5];
        ahead.note(needle, false, at, n);
        // Asked about for a few bytes, a block the sweep let go of.
        ahead.note(b"gone", false, 10, 100);
        assert_eq!(ahead.tokens.len(), 1);
        for (i, w) in buf[2 * OCC_BLOCK..].chunks(OCC_BLOCK).enumerate() {
            let at = (2 + i) * OCC_BLOCK;
            ahead.window(&mut occ, at, w, at + w.len());
        }
        ahead.flush(&mut occ);
        match occ.cs.get(needle) {
            Some(OccEntry::Held(held)) => assert_eq!(held.searched.0, [(1, 5)]),
            _ => panic!("the token was not held"),
        }
    }

    /// Everything a token index finds is what a search finds, for tokens of
    /// any length, in either case, one byte repeated or not, over bytes with
    /// long runs of one byte, wherever they lie in the object.
    #[test]
    fn a_token_index_finds_what_a_search_finds() {
        let mut rng = Rng(0x7011);
        let (mut found_any, mut by_grams) = (0, 0);
        for round in 0..80 {
            let n = 1 + rng.below(20_000);
            let mut hay: Vec<u8> = (0..n).map(|_| b"abAB\0"[rng.below(5)]).collect();
            for _ in 0..rng.below(4) {
                let (at, len) = (rng.below(n), rng.below(3000));
                hay[at..(at + len).min(n)].fill(b"aB\0"[rng.below(3)]);
            }
            // Few enough to be looked for one by one, or many.
            let tokens: Vec<(Vec<u8>, bool)> = (0..1 + rng.below(2 * DIRECT_TOKENS))
                .map(|_| {
                    let len = if rng.below(8) == 0 { 40 + rng.below(100) } else { 1 + rng.below(8) };
                    let token = match rng.below(5) {
                        0 => vec![b"aB\0"[rng.below(3)]; len],
                        _ => (0..len).map(|_| b"abAB\0"[rng.below(5)]).collect(),
                    };
                    (token, rng.below(2) == 0)
                })
                .collect();
            let index = TokenIndex::new(tokens.iter().enumerate().map(|(i, (t, c))| (i, &t[..], *c)));
            by_grams += index.grams.is_some() as usize;
            let at = rng.below(1000);
            let mut got: Vec<Vec<usize>> = vec![Vec::new(); tokens.len()];
            index.find(&hay, at, &mut |i, first, last| {
                got[i].extend(first..=last);
                true
            });
            for (i, (t, nocase)) in tokens.iter().enumerate() {
                let same = |w: &[u8]| if *nocase { w.eq_ignore_ascii_case(t) } else { w == &t[..] };
                let want: Vec<usize> = hay.windows(t.len()).enumerate().filter(|(_, w)| same(w)).map(|(q, _)| q + at).collect();
                assert_eq!(got[i], want, "round {round}, token {i} {t:?}, nocase {nocase}");
                found_any += !want.is_empty() as usize;
            }
        }
        assert!(found_any > 400, "{found_any}");
        assert!((20..60).contains(&by_grams), "{by_grams} of 80 by the index");
    }

    /// The blocks around the hits of bodies set aside, which verifying them
    /// looks the token of their anchor up in, are searched as the sweep goes
    /// by: the object is not read again around each hit, however many there
    /// are and wherever they lie. Same for hits that wait for the gate of the
    /// logical signatures. The answers are those of the object in memory.
    #[test]
    fn the_blocks_around_the_hits_set_aside_are_searched_as_the_sweep_goes_by() {
        const SIZE: usize = 4 << 20;
        let mut rng = Rng(0xa9c8);
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let anchor = [0xc1, 0x2b, 0x3c, 0x4d, 0x5e, 0x6f];
        let tail = [0xd1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6];
        let mut b = EngineBuilder::new();
        b.add_ndb(&format!("Far:0:*:{}*{}", hex(&anchor), hex(&tail)), false);
        // A logical signature, for a gate.
        b.add_ldb("L;Engine:81-255,Target:0;0&1;0102030405060708090a0b;0b0a090807060504030201", false);
        let e = b.build();
        for (matching, gate) in [(false, GATE_MIN_HITS), (true, GATE_MIN_HITS), (false, 1), (true, 1)] {
            let mut buf: Vec<u8> = (0..SIZE).map(|_| rng.next() as u8).collect();
            // A hit in each of the blocks of the object.
            for k in 0..SIZE / OCC_BLOCK {
                let at = k * OCC_BLOCK + 1000 + rng.below(50_000);
                buf[at..at + 6].copy_from_slice(&anchor);
            }
            if matching {
                buf[SIZE - 100..SIZE - 94].copy_from_slice(&tail);
            }
            GATE_HITS_MIN.set(gate);
            let limits = WholeLimits { near_reach: 1 << 14, ..WholeLimits::NONE };
            let want_first = e.scan(&buf, FileType::Unknown);
            let mut want_all = Vec::new();
            e.scan_all_with_layout(&buf, FileType::Unknown, None, None, &mut want_all);
            assert_eq!(want_first.is_some(), matching);

            let (src, read) = counted_cache(buf.clone(), 64 << 10, 512 << 10);
            let first = e.scan_first_source(&src, FileType::Unknown, None, None, None, &|_, _| false, limits, None);
            assert_eq!(first, want_first, "gate {gate}, matching {matching}");
            let reads = read.get() as f64 / SIZE as f64;
            assert!(reads < 1.4, "gate {gate}, matching {matching}: the object was read {reads:.2} times");
            let (src, read) = counted_cache(buf.clone(), 64 << 10, 512 << 10);
            let mut all = Vec::new();
            e.scan_all_source(&src, FileType::Unknown, None, None, None, &mut all, limits, None);
            assert_eq!(all, want_all, "gate {gate}, matching {matching}");
            let reads = read.get() as f64 / SIZE as f64;
            assert!(reads < 1.4, "gate {gate}, matching {matching}: the object was read {reads:.2} times");
        }
        GATE_HITS_MIN.set(GATE_MIN_HITS);
    }

    /// Thousands of bodies set aside, each with tokens of its own, are served
    /// by the sweep: the object is read as many times as with a few, and the
    /// answers are those of the object in memory, the first match and all of
    /// them, with the tokens of the matching bodies far from their hits or
    /// near them.
    #[test]
    fn thousands_of_bodies_set_aside_are_served_by_the_sweep() {
        const BODIES: usize = 2500;
        const SIZE: usize = 4 << 20;
        let mut rng = Rng(0x2500);
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let mut random = |n: usize| -> Vec<u8> { (0..n).map(|_| rng.next() as u8).collect() };
        let heads: Vec<Vec<u8>> = (0..BODIES).map(|_| random(10)).collect();
        let mids: Vec<Vec<u8>> = (0..BODIES).map(|_| random(7)).collect();
        let tails: Vec<Vec<u8>> = (0..BODIES).map(|_| random(6)).collect();
        let mut b = EngineBuilder::new();
        for i in 0..BODIES {
            let line = match i % 3 {
                0 => format!("T{i}:0:*:{}*{}", hex(&heads[i]), hex(&tails[i])),
                1 => format!("T{i}:0:*:{}*{}*{}", hex(&heads[i]), hex(&mids[i]), hex(&tails[i])),
                _ => format!("T{i}:0:*:{}{{2-9}}{}*{}", hex(&heads[i]), hex(&mids[i]), hex(&tails[i])),
            };
            b.add_ndb(&line, false);
        }
        let e = b.build();
        // `i * SIZE` passes 32 bits.
        let place = |i: usize| 100 + (i as u64 * (SIZE as u64 - 4000) / BODIES as u64) as usize;
        let objects: Vec<_> = [None, Some(1000), Some(2000)]
            .into_iter()
            .map(|matching| {
                let mut buf = random(SIZE);
                for i in 0..BODIES {
                    let at = place(i);
                    buf[at..at + 10].copy_from_slice(&heads[i]);
                    if i % 3 == 2 {
                        buf[at + 14..at + 21].copy_from_slice(&mids[i]);
                    }
                }
                if let Some(i) = matching {
                    // The body is where its hit is, or its tokens are far from it.
                    let at = place(i);
                    if i % 3 == 1 {
                        buf[at + 90_000..at + 90_007].copy_from_slice(&mids[i]);
                    }
                    buf[SIZE - 500 - i..SIZE - 494 - i].copy_from_slice(&tails[i]);
                }
                (matching, buf)
            })
            .collect();
        let check = |(matching, buf): (Option<usize>, Vec<u8>)| {
            let limits = WholeLimits { near_reach: 1 << 14, ..WholeLimits::NONE };
            let want_first = e.scan(&buf, FileType::Unknown);
            let mut want_all = Vec::new();
            e.scan_all_with_layout(&buf, FileType::Unknown, None, None, &mut want_all);
            assert_eq!(want_first.is_some(), matching.is_some(), "{matching:?}");

            let (src, read) = counted_cache(buf.clone(), 64 << 10, 512 << 10);
            let first = e.scan_first_source(&src, FileType::Unknown, None, None, None, &|_, _| false, limits, None);
            assert_eq!(first, want_first, "{matching:?}");
            let reads = read.get() as f64 / SIZE as f64;
            assert!(reads < 1.4, "{matching:?}: the object was read {reads:.2} times");
            let (src, read) = counted_cache(buf.clone(), 64 << 10, 512 << 10);
            let mut all = Vec::new();
            e.scan_all_source(&src, FileType::Unknown, None, None, None, &mut all, limits, None);
            assert_eq!(all, want_all, "{matching:?}");
            let reads = read.get() as f64 / SIZE as f64;
            assert!(reads < 1.4, "{matching:?}: the object was read {reads:.2} times");
        };
        #[cfg(target_family = "wasm")]
        objects.into_iter().for_each(check);
        #[cfg(not(target_family = "wasm"))]
        std::thread::scope(|s| {
            for object in objects {
                let check = &check;
                s.spawn(move || check(object));
            }
        });
    }

    /// A body that reads far around its hit is verified after the sweep, in
    /// the memory `deferred_bytes` allows for the hits waiting; with none
    /// allowed it is verified where its hit is, with the same matches.
    #[test]
    fn the_hits_set_aside_are_limited_by_the_memory_given_them() {
        use crate::byte_source::BlockCache;
        let mut b = EngineBuilder::new();
        b.add_ndb("Far:0:*:6161*6262", false);
        b.add_ndb("Near:0:*:6363", false);
        let e = b.build();
        // `aa` and `bb` first, `cc` last: whichever of the two the far body
        // is anchored on, its hit comes before the near body's.
        let buf = b"aa......bb......cc".to_vec();
        let src = BlockCache::with_sizes(std::io::Cursor::new(buf), 5, 20).unwrap();
        let order = |deferred_bytes: usize| {
            let limits = WholeLimits {
                near_reach: 3,
                deferred_bytes,
                ..WholeLimits::NONE
            };
            let mut seen = Vec::new();
            e.walk(&src, FileType::Unknown, false, None, None, limits, &mut |slot, bid, _, _| {
                seen.push((slot, bid));
                std::ops::ControlFlow::Continue(())
            });
            seen
        };
        // Room for the hit: the near body is verified first, the far one,
        // whose hit came first, after the sweep.
        let set_aside = order(usize::MAX);
        assert_eq!(set_aside.len(), 2, "{set_aside:?}");
        assert!(set_aside[0].0 > set_aside[1].0, "{set_aside:?}");
        // Room for one hit is room for it; less than that is no room, and
        // both bodies are verified where their hits are, in the order of the
        // hits.
        let one = std::mem::size_of::<Deferred>();
        assert_eq!(order(one), set_aside);
        let in_place = order(one - 1);
        assert!(in_place[0].0 < in_place[1].0, "{in_place:?}");
        assert_eq!(order(0), in_place);
    }

    /// The engine answers the same over an object read through the block cache
    /// as over the same bytes in memory: first match, every match, and the
    /// logical offsets bytecode triggers read.
    #[test]
    fn a_streamed_object_matches_as_in_memory() {
        use crate::byte_source::BlockCache;
        let mut rng = Rng(0x5eed);
        let mut matched = 0;
        let mut loaded_special = 0;
        for round in 0..400 {
            let mut b = EngineBuilder::new();
            let mut sigs = Vec::new();
            for i in 0..6 {
                let (logical, line) = rand_sig(&mut rng, i);
                let before = b.unsupported();
                if logical {
                    b.add_ldb(&line, false);
                } else {
                    b.add_ndb(&line, false);
                }
                if b.unsupported() == before && (line.contains('/') || line.contains("(>>")) {
                    loaded_special += 1;
                }
                sigs.push(line);
            }
            let e = b.build();
            for _ in 0..8 {
                let buf = rand_haystack(&mut rng);
                // Blocks of 5 bytes, 4 of them held: every read crosses seams
                // and most go back to the source.
                let src = BlockCache::with_sizes(std::io::Cursor::new(buf.clone()), 5, 20).unwrap();
                let ctx = || format!("round {round}: {sigs:?} on {buf:?}");

                reset_scan_truncated();
                let want = e.scan(&buf, FileType::Unknown);
                let want_trunc = scan_was_truncated();
                matched += want.is_some() as usize;
                let (mut want_all, mut want_offs) = (Vec::new(), Vec::new());
                e.scan_all_with_layout(&buf, FileType::Unknown, None, None, &mut want_all);
                e.scan_logical_offsets(&buf, FileType::Unknown, None, None, &mut want_offs);

                // A body that reads further than `near` around its hit is
                // set aside and verified after the sweep: the answers are
                // the same, in the same order, whatever is set aside.
                for near in [usize::MAX, 16, 3, 0] {
                    let limits = WholeLimits { near_reach: near, ..WholeLimits::NONE };
                    reset_scan_truncated();
                    let got = e.scan_first_source(
                        &src,
                        FileType::Unknown,
                        None,
                        None,
                        None,
                        &|_, _| false,
                        limits,
                        None,
                    );
                    assert_eq!(got, want, "near {near}, {}", ctx());
                    assert_eq!(scan_was_truncated(), want_trunc, "near {near}, {}", ctx());

                    let mut g = Vec::new();
                    e.scan_all_source(&src, FileType::Unknown, None, None, None, &mut g, limits, None);
                    assert_eq!(g, want_all, "near {near}, {}", ctx());

                    let mut g = Vec::new();
                    e.scan_logical_offsets_source(&src, FileType::Unknown, None, None, &mut g, limits);
                    assert_eq!(g, want_offs, "near {near}, {}", ctx());
                }
            }
        }
        reset_scan_truncated();
        assert!(matched > 100, "too few matches ({matched}) to exercise anything");
        assert!(loaded_special > 300, "PCRE/byte-compare subsigs rarely loaded ({loaded_special})");
    }

    /// Mostly long runs of one byte with short noise between them: runs shorter
    /// and longer than any anchor, at both ends of the buffer, and one that is
    /// uniform only once lowercased.
    fn runny_haystack(rng: &mut Rng) -> Vec<u8> {
        const NOISE: &[u8] = b"abcAB\x00\xff";
        let mut out = Vec::new();
        for _ in 0..1 + rng.below(6) {
            for _ in 0..rng.below(12) {
                out.push(NOISE[rng.below(NOISE.len())]);
            }
            let len = [1, 3, 8, 40, 300, 2500][rng.below(6)] + rng.below(8);
            match rng.below(5) {
                4 => out.extend((0..len).map(|i| if i % 3 == 0 { b'A' } else { b'a' })),
                k => out.extend(std::iter::repeat_n([0x00, 0xff, b'a', b'A'][k], len)),
            }
        }
        out
    }

    /// [`rand_sig`], plus bodies made of runs, at offsets that land inside
    /// runs, and logical signatures that count their matches.
    fn runny_sig(rng: &mut Rng, i: usize) -> (bool, String) {
        match rng.below(3) {
            0 => rand_sig(rng, i),
            1 => {
                let body = ["00000000", "ffffffffffff", "0000{3-9}0000", "0000*ff", "00??00", "6161616161"]
                    [rng.below(6)];
                let off = ["*", "0", "EOF-40", "300,5", "EOF-3000,100"][rng.below(5)];
                (false, format!("R{i}:0:{off}:{body}"))
            }
            _ => {
                // `6?` reads the raw byte even in a case-insensitive body, so
                // it tells `a` from `A` inside a run that is uniform lowercased.
                let sub = [
                    "00000000",
                    "ffffffff",
                    "61616161::i",
                    "61616?6161::i",
                    "0000{2-5}00ff",
                    "00??0000::f",
                    "0000*6162",
                ][rng.below(7)];
                let expr = ["0>5", "0=7", "0>200", "(0|1)>40,2", "0<3&1", "0&1"][rng.below(6)];
                (
                    true,
                    format!("C{i};Engine:81-255,Target:0;{expr};{sub};{}", rand_hex(rng)),
                )
            }
        }
    }

    /// Collapsing runs of one repeated byte changes no answer: every match,
    /// logical offsets and the truncation flag come out as they do hit by hit,
    /// in memory and streamed alike. A first match is one of the matches: which
    /// one a scan meets first inside a run may differ.
    #[test]
    fn run_collapsing_changes_no_answer() {
        use crate::byte_source::BlockCache;
        let mut rng = Rng(0xc011_a95e);
        let (mut matched, mut collapsed) = (0, 0);
        for round in 0..300 {
            let mut b = EngineBuilder::new();
            let mut sigs = Vec::new();
            for i in 0..6 {
                let (logical, line) = runny_sig(&mut rng, i);
                if logical {
                    b.add_ldb(&line, false);
                } else {
                    b.add_ndb(&line, false);
                }
                sigs.push(line);
            }
            let e = b.build();
            for _ in 0..6 {
                let buf = runny_haystack(&mut rng);
                let src = BlockCache::with_sizes(std::io::Cursor::new(buf.clone()), 64, 256).unwrap();
                let ctx = || format!("round {round}: {sigs:?} on {buf:?}");
                let ft = FileType::Unknown;
                let answers = |collapse: bool| {
                    NO_RUN_COLLAPSE.with(|c| c.set(!collapse));
                    reset_scan_truncated();
                    let first = e.scan(&buf, ft);
                    let trunc = scan_was_truncated();
                    let (mut all, mut offs) = (Vec::new(), Vec::new());
                    e.scan_all_with_layout(&buf, ft, None, None, &mut all);
                    e.scan_logical_offsets(&buf, ft, None, None, &mut offs);
                    all.sort();
                    offs.sort();
                    let s_first = e.scan_first_source(&src, ft, None, None, None, &|_, _| false, WholeLimits::NONE, None);
                    let (mut s_all, mut s_offs) = (Vec::new(), Vec::new());
                    e.scan_all_source(&src, ft, None, None, None, &mut s_all, WholeLimits::NONE, None);
                    e.scan_logical_offsets_source(&src, ft, None, None, &mut s_offs, WholeLimits::NONE);
                    s_all.sort();
                    s_offs.sort();
                    NO_RUN_COLLAPSE.with(|c| c.set(false));
                    (first, trunc, all, offs, s_first, s_all, s_offs)
                };
                let slow = answers(false);
                let fast = answers(true);
                assert_eq!(fast.2, slow.2, "every match, {}", ctx());
                assert_eq!(fast.3, slow.3, "logical offsets, {}", ctx());
                assert_eq!(fast.1, slow.1, "truncation, {}", ctx());
                assert_eq!(fast.0.is_some(), slow.0.is_some(), "first match, {}", ctx());
                if let Some(hit) = &fast.0 {
                    assert!(fast.2.contains(hit), "first match {hit:?} not among every match, {}", ctx());
                }
                assert_eq!(fast.4, fast.0, "streamed first match, {}", ctx());
                assert_eq!(fast.5, fast.2, "streamed every match, {}", ctx());
                assert_eq!(fast.6, fast.3, "streamed logical offsets, {}", ctx());
                matched += slow.0.is_some() as usize;
                collapsed += buf.chunk_by(|a, b| a == b).any(|r| r.len() >= MIN_SKIP_RUN) as usize;
            }
        }
        reset_scan_truncated();
        assert!(matched > 200, "too few matches ({matched}) to exercise anything");
        assert!(collapsed > 1000, "too few haystacks collapsed ({collapsed})");
    }

    /// A run of hits of a case-insensitive anchor can be uniform only once
    /// lowercased, while a nibble is compared with the raw byte: the count of
    /// such a body is what verifying each hit gives, held in memory and read
    /// through a cache whose blocks cut the run.
    #[test]
    fn a_nibble_in_a_case_insensitive_body_is_counted_hit_by_hit() {
        use crate::byte_source::BlockCache;
        let ft = FileType::Unknown;
        let engine = |expr: &str| {
            let mut b = EngineBuilder::new();
            b.add_ldb(&format!("T;Engine:81-255,Target:0;{expr};61616?6161::i"), false);
            b.build()
        };
        let mut rng = Rng(0x6e1b_b1e5);
        let mut bufs: Vec<Vec<u8>> = (0..80)
            .map(|_| {
                (0..8 + rng.below(300))
                    .map(|_| match rng.below(10) {
                        0 => b'b',
                        1..=4 => b'a',
                        _ => b'A',
                    })
                    .collect()
            })
            .collect();
        // Runs that are uniform raw as well.
        bufs.push(vec![b'a'; 200]);
        bufs.push(vec![b'A'; 200]);
        let mut counted = 0;
        for buf in bufs {
            let probe = engine("0>0");
            let body = probe.bodies.iter().find(|b| b.nocase).expect("the body");
            let low = buf.to_ascii_lowercase();
            let (mut budget, mut occ) = (SIM_BUDGET, OccCache::new());
            let truth = (0..buf.len())
                .filter(|&s| verify(body, &buf[..], s, None, &low[..], &mut budget, &mut occ).is_some())
                .count();
            counted += (truth > 0) as usize;
            for (expr, want) in [(format!("0={truth}"), true), (format!("0>{truth}"), false), (format!("0<{truth}"), false)] {
                let e = engine(&expr);
                let held = e.scan(&buf, ft).is_some();
                // `0=0` is a signature that fires on no match at all.
                if truth > 0 || !expr.starts_with("0=") {
                    assert_eq!(held, want, "held, {expr}, truth {truth}, on {buf:?}");
                }
                for (block, cache) in [(64, 256), (512, 2048)] {
                    let src = BlockCache::with_sizes(std::io::Cursor::new(buf.clone()), block, cache).unwrap();
                    let got = e
                        .scan_first_source(&src, ft, None, None, None, &|_, _| false, WholeLimits::NONE, None)
                        .is_some();
                    assert_eq!(got, held, "block {block}, {expr}, truth {truth}, on {buf:?}");
                }
            }
        }
        assert!(counted > 60, "too few haystacks with a match ({counted})");
    }

    /// The same body inside a run that is one value in the raw bytes too is
    /// still verified at the run's edges only.
    #[test]
    fn a_nibble_body_is_verified_at_the_edges_of_a_run_of_one_raw_value() {
        let mut b = EngineBuilder::new();
        b.add_ldb("T;Engine:81-255,Target:0;0>0;61616?6161::i", false);
        let e = b.build();
        let body = e.bodies.iter().find(|b| b.nocase).expect("the body");
        let buf = vec![b'a'; 1 << 16];
        let (mut budget, mut occ) = (SIM_BUDGET, OccCache::new());
        let mut found = 0;
        let stopped = verify_run(body, &buf[..], 0, buf.len() - 1, None, &buf[..], &mut budget, &mut occ, &mut |_, n| {
            found += n;
            false
        });
        assert!(!stopped);
        assert_eq!(found, buf.len() as u64 - 4, "every start with the whole body inside the run");
        let drawn = SIM_BUDGET - budget;
        assert!(drawn <= 10_000, "drew {drawn}");
    }

    /// Whether the raw bytes of a run are one value is looked at for a run
    /// of letters only: any other byte is the same lowercased.
    #[test]
    fn the_raw_bytes_of_a_run_are_read_for_a_run_of_letters_only() {
        struct Counting<'a>(&'a [u8], std::cell::Cell<usize>);
        impl ByteSource for Counting<'_> {
            fn len(&self) -> usize {
                self.0.len()
            }
            fn window(&self, off: usize, len: usize) -> std::borrow::Cow<'_, [u8]> {
                let end = off.saturating_add(len).min(self.0.len());
                let w = &self.0[off.min(end)..end];
                self.1.set(self.1.get() + w.len());
                std::borrow::Cow::Borrowed(w)
            }
            fn identity(&self) -> (usize, usize) {
                (self as *const Self as usize, self.0.len())
            }
        }
        let mut b = EngineBuilder::new();
        b.add_ldb("A;Engine:81-255,Target:0;0>0;61616?6161::i", false);
        b.add_ldb("Z;Engine:81-255,Target:0;0>0;00006?0000::i", false);
        let e = b.build();
        for (run, letters) in [(b'a', true), (0u8, false)] {
            let body = e
                .bodies
                .iter()
                .find(|b| b.nocase && matches!(&b.elems, Some(el) if matches!(el.first(), Some(Elem::Bytes(x)) if x[0] == run)))
                .expect("the body");
            let buf = vec![run; 1 << 16];
            let src = Counting(&buf, std::cell::Cell::new(0));
            let (mut budget, mut occ) = (SIM_BUDGET, OccCache::new());
            let mut found = 0;
            verify_run(body, &src, 0, buf.len() - 1, None, &buf[..], &mut budget, &mut occ, &mut |_, n| {
                found += n;
                false
            });
            let read = src.1.get();
            if letters {
                assert_eq!(found, buf.len() as u64 - 4);
                assert!(read >= buf.len(), "the run was not read: {read}");
            } else {
                assert_eq!(found, 0);
                assert!(read < 4096, "read {read} bytes of a run of {run}");
            }
        }
    }

    /// Verifying a body at every hit inside a long run gives the matches a hit
    /// by hit verify gives, and draws work only near the run's edges and at
    /// the positions an offset allows.
    #[test]
    fn a_long_run_is_verified_at_its_edges() {
        let buf = vec![0u8; 1 << 20];
        let (start, count) = (0usize, 1usize << 19);
        for line in [
            "V:0:*:0000??0000",
            "V:0:*:0000{2-5}00ff",
            "V:0:*:000000",
            "V:0:EOF-600000,20:0000??0000",
            "V:0:300,5:0000{1-2}00",
        ] {
            let e = ndb(line);
            let body = &e.bodies[0];
            let (mut slow, mut fast) = (Vec::new(), Vec::new());
            let (mut b1, mut b2) = (SIM_BUDGET, SIM_BUDGET);
            let (mut o1, mut o2) = (OccCache::new(), OccCache::new());
            for s in start..start + count {
                if let Some(m) = verify(body, &buf[..], s, None, &buf[..], &mut b1, &mut o1) {
                    slow.push(m);
                }
            }
            let stopped = verify_run(body, &buf[..], start, count, None, &buf[..], &mut b2, &mut o2, &mut |m, n| {
                fast.extend(m..m + n);
                false
            });
            assert!(!stopped);
            assert_eq!(fast, slow, "{line}");
            let (d1, d2) = (SIM_BUDGET - b1, SIM_BUDGET - b2);
            assert!(d2 <= 10_000, "{line}: drew {d2} (hit by hit: {d1})");
        }
    }

    /// The positions a literal reaches inside a run of its own byte are
    /// consecutive, and the reachable set keeps them as one interval, found by
    /// the memoised search or the direct one alike. Held one by one, a verify
    /// after a gap over 120 MB of zeros asked for a gigabyte and the scan
    /// aborted on the allocation.
    #[test]
    fn a_run_of_reachable_positions_stays_one_interval() {
        let buf = vec![0u8; 1 << 20];
        let n = buf.len();
        let cur = [(0, n)];
        for cap in [0, MAX_OCC_TOTAL] {
            let (mut out, mut budget) = (Vec::new(), u64::MAX);
            let mut occ = OccCache::with_cap(cap);
            advance_literal(&cur, &buf[..], &buf[..], b"\0\0\0\0", false, &mut out, &mut budget, &mut occ);
            assert_eq!(out, [(4, n)], "literal, occurrence cache cap {cap}");
        }
        let (mut out, mut budget) = (Vec::new(), u64::MAX);
        advance_class(&cur, &buf[..], &Elem::HiNibble(0), &mut out, &mut budget, DEFAULT_REACH);
        assert_eq!(out, [(1, n)], "nibble");
        let (mut out, mut budget) = (Vec::new(), u64::MAX);
        advance_masked_alt(&cur, &buf[..], &[vec![(0, 0xf0), (0, 0)]], false, &mut out, &mut budget, DEFAULT_REACH);
        assert_eq!(out, [(2, n)], "masked alternation");

        reset_scan_truncated();
        let e = ndb("G:0:*:0102030405060708*00000000??ff");
        let mut hay = hx("0102030405060708");
        hay.extend(&buf);
        assert_eq!(e.scan(&hay, FileType::Unknown), None);
        assert!(!scan_was_truncated(), "the search completes");
    }

    /// The block memo gives what a direct search gives, for the same budget,
    /// across block seams (a literal straddling one, a run crossing several),
    /// for windows around one point and gaps to the end alike; and a check
    /// around one point searches the one block it lies in, not the object.
    #[test]
    fn occurrences_memoised_by_block_match_a_direct_search() {
        let mut rng = Rng(0x0cc_b10c);
        let n = 5 * OCC_BLOCK + 123;
        let mut buf: Vec<u8> = (0..n).map(|_| b"xyzab"[rng.below(5)]).collect();
        for seam in 1..5 {
            let at = seam * OCC_BLOCK;
            buf[at - 2..at + 2].copy_from_slice(b"abab");
        }
        buf[2 * OCC_BLOCK - 700..3 * OCC_BLOCK + 900].fill(b'a');
        let lower = buf.to_ascii_lowercase();
        for needle in [&b"ab"[..], b"aa", b"a", b"zab", b"AB"] {
            for _ in 0..40 {
                let mut cur: Vec<(usize, usize)> = Vec::new();
                let mut at = rng.below(n / 2);
                for _ in 0..1 + rng.below(4) {
                    let len = [0, 1, 30, 70_000, n][rng.below(5)];
                    let hi = (at + len).min(n);
                    cur.push((at, hi));
                    at = hi + 1 + rng.below(90_000);
                    if at >= n {
                        break;
                    }
                }
                let nocase = needle == b"AB";
                let run = |cap: usize, budget: u64| {
                    let (mut out, mut budget) = (Vec::new(), budget);
                    let mut occ = OccCache::with_cap(cap);
                    advance_literal(&cur, &buf[..], &lower[..], needle, nocase, &mut out, &mut budget, &mut occ);
                    (out, budget)
                };
                for budget in [u64::MAX, 50, 3] {
                    reset_scan_truncated();
                    let want = run(0, budget);
                    let want_trunc = scan_was_truncated();
                    reset_scan_truncated();
                    assert_eq!(run(MAX_OCC_TOTAL, budget), want, "{needle:?} over {cur:?}, budget {budget}");
                    assert_eq!(scan_was_truncated(), want_trunc);
                }
            }
        }
        reset_scan_truncated();
        let mut occ = OccCache::with_cap(MAX_OCC_TOTAL);
        let (mut out, mut budget) = (Vec::new(), u64::MAX);
        let point = 3 * OCC_BLOCK + 17;
        advance_literal(&[(point, point)], &buf[..], &lower[..], b"zab", false, &mut out, &mut budget, &mut occ);
        match occ.cs.get(&b"zab"[..]) {
            Some(OccEntry::Held(held)) => assert_eq!(held.searched.0, [(3, 4)]),
            _ => panic!("the token was not memoised"),
        }
    }

    /// A run of occurrence starts longer than one word holds is cached as
    /// consecutive words giving back exactly its starts, and a run that does
    /// not fit the room left is not cached in part.
    #[test]
    fn occurrence_runs_split_exactly() {
        let m = OccRun::MAX_LEN;
        let mut v = Vec::new();
        assert!(OccRun::push(&mut v, 10, 5, 5));
        assert!(OccRun::push(&mut v, 10, 7, 7 + 3 * m));
        let got: Vec<(usize, usize)> = v.iter().map(|r| (r.first(), r.last())).collect();
        assert_eq!(got, [(5, 5), (7, 6 + m), (7 + m, 6 + 2 * m), (7 + 2 * m, 6 + 3 * m), (7 + 3 * m, 7 + 3 * m)]);
        assert!(!OccRun::push(&mut v, 6, 1 << 30, (1 << 30) + m));
        assert_eq!(v.len(), 5);
    }

    /// A reachable set that cannot be merged, a two-byte pattern repeated for
    /// megabytes, stops at [`DEFAULT_REACH`] intervals with the scan flagged
    /// incomplete: `LIMITS-EXCEEDED`, never an allocation failure.
    #[test]
    fn a_reachable_set_is_capped() {
        reset_scan_truncated();
        let buf: Vec<u8> = std::iter::repeat_n([0u8, 1], DEFAULT_REACH + 10).flatten().collect();
        let (mut out, mut budget) = (Vec::new(), u64::MAX);
        let mut occ = OccCache::with_cap(0);
        advance_literal(&[(0, buf.len())], &buf[..], &buf[..], b"\0", false, &mut out, &mut budget, &mut occ);
        assert_eq!(out.len(), 1_048_576);
        assert!(scan_was_truncated());
        assert_eq!(
            scan_search_cut().as_deref(),
            Some("the body-signature verifier's set of reachable positions is full (1,048,576 intervals, a share of --max-object-bytes)")
        );
        reset_scan_truncated();
    }

    /// Every way a reachable set grows stops at the intervals it is given,
    /// and says how many: the search of a literal, with the memo and without
    /// it, a nibble, a masked alternation and a negated one.
    #[test]
    fn a_reachable_set_stops_at_the_intervals_it_is_given() {
        const ROOM: usize = 1000;
        let buf: Vec<u8> = std::iter::repeat_n([0u8, 1], ROOM + 10).flatten().collect();
        let cur = [(0, buf.len())];
        let why = "the body-signature verifier's set of reachable positions is full (1,000 intervals, a share of --max-object-bytes)";
        type Grow<'a> = Box<dyn Fn(&mut Vec<(usize, usize)>, &mut u64) + 'a>;
        let grows: Vec<(&str, Grow<'_>)> = vec![
            ("literal, memoised", Box::new(|out, budget| {
                let mut occ = OccCache::new().with_reach(ROOM);
                advance_literal(&cur, &buf[..], &buf[..], b"\0", false, out, budget, &mut occ);
            })),
            ("literal, direct", Box::new(|out, budget| {
                let mut occ = OccCache::with_cap(0).with_reach(ROOM);
                advance_literal(&cur, &buf[..], &buf[..], b"\0", false, out, budget, &mut occ);
            })),
            ("nibble", Box::new(|out, budget| {
                advance_class(&cur, &buf[..], &Elem::LoNibble(0), out, budget, ROOM);
            })),
            ("masked alternation", Box::new(|out, budget| {
                advance_masked_alt(&cur, &buf[..], &[vec![(0, 0xff)]], false, out, budget, ROOM);
            })),
            ("negated alternation", Box::new(|out, budget| {
                let mut occ = OccCache::new().with_reach(ROOM);
                advance_neg_alt(&cur, &buf[..], &buf[..], &[vec![1u8]], false, out, budget, &mut occ);
            })),
        ];
        for (name, grow) in &grows {
            reset_scan_truncated();
            let (mut out, mut budget) = (Vec::new(), u64::MAX);
            grow(&mut out, &mut budget);
            assert!(out.len() <= ROOM && scan_was_truncated(), "{name}: {} intervals", out.len());
            assert_eq!(scan_search_cut().as_deref(), Some(why), "{name}");
        }
        reset_scan_truncated();
    }

    /// The verifier takes the intervals of a reachable set from the limits of
    /// the scan: past them the scan is incomplete and the reason says so, and
    /// within them it is not.
    #[test]
    fn the_verifier_holds_the_reachable_set_the_limits_allow() {
        let zeros: Vec<u8> = std::iter::repeat_n([0u8, 1], 3000).flatten().collect();
        // The part of a body after the anchor is matched forward from it, the
        // part before it backward, and each reaches the position after every
        // zero byte, 3000 sets of one position, with no `ff` to follow: a
        // literal, a nibble, an alternation with nibbles and a negated one.
        let after = ([b"AAAA".as_slice(), &zeros].concat(), "41414141*{}*ff");
        let before = ([zeros.as_slice(), b"AAAA"].concat(), "{}*ff*41414141");
        let full = "the body-signature verifier's set of reachable positions is full (1,000 \
                    intervals, a share of --max-object-bytes)";
        let mut wrong = Vec::new();
        for (buf, line) in [after, before] {
            for body in ["00", "?0", "(?0|?f)", "!(01|02)"] {
                let e = ndb(&format!("T.Reach:0:*:{}", line.replace("{}", body)));
                let scan = |reach: usize| {
                    reset_scan_truncated();
                    let limits = WholeLimits { reach, ..WholeLimits::NONE };
                    let found = e.scan_first_source(&&buf[..], FileType::Unknown, None, None, None, &|_, _| false, limits, None);
                    (found.is_some(), scan_search_cut())
                };
                let (room, none, small) = (scan(DEFAULT_REACH), scan(usize::MAX), scan(1000));
                if room != (false, None) || none != (false, None) || small != (false, Some(full.into())) {
                    wrong.push(format!("{line} with {body}: {room:?}, {none:?}, {small:?}"));
                }
            }
        }
        reset_scan_truncated();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    fn ldb_matches(sub: &str, hay: &[u8]) -> bool {
        let mut b = EngineBuilder::new();
        b.add_ldb(&format!("S;Engine:81-255,Target:0;0;{sub}"), false);
        assert_eq!(b.unsupported(), 0, "{sub}");
        b.build().scan(hay, FileType::Unknown).is_some()
    }

    /// `::i` folds whole bytes: a nibble in an alternation is that of the raw
    /// byte, also where another branch has no nibble.
    #[test]
    fn a_nibble_in_an_alternation_is_not_folded() {
        for (sub, hay, want) in [
            ("7878(4?|3?)7878::i", b"xxAxx", true),
            ("7878(4?|3?)7878::i", b"xxaxx", false),
            ("7878(6?|3?)7878::i", b"XXaXX", true),
            ("7878(6?|3?)7878::i", b"XXAXX", false),
            ("7878(61|3?)7878::i", b"xxAxx", true),
        ] {
            assert_eq!(ldb_matches(sub, hay), want, "{sub} on {hay:?}");
        }
    }

    /// `::f` with a gap of a few widths looks at the characters around the
    /// match whatever width the gap took; without a bound it is refused.
    #[test]
    fn fullword_with_a_bounded_gap() {
        let sub = "636d643d{-1}2f63::f";
        for (hay, want) in [
            (" cmd=/c ", true),
            (" cmd=x/c ", true),
            (" cmd=xy/c ", false),
            ("xcmd=/c ", false),
            (" cmd=/cx", false),
            (" cmd=x/cx", false),
        ] {
            assert_eq!(ldb_matches(sub, hay.as_bytes()), want, "{hay:?}");
        }
        let mut b = EngineBuilder::new();
        b.add_ldb("S;Engine:81-255,Target:0;0;636d643d*2f63::f", false);
        assert_eq!(
            b.unsupported_reasons(),
            vec![("ldb: fullword (::f) on a pattern of too many widths", 1)]
        );
    }

    /// The word edges of a wide pattern are wide characters.
    #[test]
    fn fullword_of_a_wide_pattern() {
        for (hay, want) in [
            (b"a\0b\0c\0".as_slice(), true),
            (b"xya\0b\0c\0", true),
            (b"x\0a\0b\0c\0", false),
            (b"a\0b\0c\0xy", true),
            (b"a\0b\0c\0x\xff", true),
            (b"a\0b\0c\0x\0", false),
            (b"a\0b\0c\0x", false),
        ] {
            assert_eq!(ldb_matches("616263::fw", hay), want, "{hay:?}");
        }
    }

    /// A field that does not read as its kind leaves the signature out and
    /// counted.
    #[test]
    fn malformed_attributes_are_refused_and_counted() {
        for line in [
            "S:x:*:6162636465",
            "S:300:*:6162636465",
            "S:0:EP+0,x:6162636465",
            "S;Engine:81-255,Target:x;0;6162636465",
            "S;Engine:81,Target:0;0;6162636465",
            "S;Engine:x-255,Target:0;0;6162636465",
        ] {
            let mut b = EngineBuilder::new();
            if line.contains(';') {
                b.add_ldb(line, false);
            } else {
                b.add_ndb(line, false);
            }
            assert_eq!(b.unsupported(), 1, "{line}");
            assert!(b.build().scan(b"xabcdex", FileType::Unknown).is_none(), "{line}");
        }
        // The upper level left empty is 0.
        let mut b = EngineBuilder::new();
        b.add_ldb("S;Engine:81-,Target:0;0;6162636465", false);
        assert!(b.build().scan(b"xabcdex", FileType::Unknown).is_none());
        let mut b = EngineBuilder::new();
        b.add_literal("Short", b"a");
        assert_eq!(b.unsupported_reasons(), vec![("db: pattern too short", 1)]);
    }

    /// A negated alternation over a long interval reads its tokens from the
    /// memo, with the positions the direct search gives.
    #[test]
    fn a_negated_alternation_over_a_long_interval_uses_the_memo() {
        let mut buf = vec![b'.'; 3 * OCC_BLOCK];
        for at in [0, 5, OCC_BLOCK - 1, OCC_BLOCK, 2 * OCC_BLOCK + 9] {
            buf[at..at + 2].copy_from_slice(b"ab");
        }
        let run = |mut occ: OccCache| {
            let (mut out, mut budget) = (Vec::new(), u64::MAX);
            advance_neg_alt(&[(0, buf.len())], &buf[..], &buf[..], &[b"ab".to_vec()], false, &mut out, &mut budget, &mut occ);
            (out, occ.total)
        };
        let (memo, held) = run(OccCache::new());
        let (direct, none) = run(OccCache::with_cap(0));
        assert_eq!(memo, direct);
        assert!(memo.len() > 3 && held > 0 && none == 0, "{memo:?}, {held}, {none}");
    }

    /// `::f` reads the byte before a match and the one after it, so a run of
    /// hits hemmed in by word bytes is verified one by one at both edges.
    #[test]
    fn a_fullword_run_reads_past_its_edges() {
        let mut b = EngineBuilder::new();
        b.add_ldb("W;Engine:81-255,Target:0;0;00000000::f", false);
        let e = b.build();
        let body = &e.bodies[0];
        let mut buf = b"a".to_vec();
        buf.extend(std::iter::repeat_n(0u8, 1000));
        buf.push(b'a');
        // Every position the four-byte anchor fits at, and nothing more.
        let (start, count) = (1, 997);
        let (mut slow, mut fast) = (Vec::new(), Vec::new());
        let (mut b1, mut b2) = (SIM_BUDGET, SIM_BUDGET);
        let (mut o1, mut o2) = (OccCache::new(), OccCache::new());
        for s in start..start + count {
            slow.extend(verify(body, &buf[..], s, None, &buf[..], &mut b1, &mut o1));
        }
        verify_run(body, &buf[..], start, count, None, &buf[..], &mut b2, &mut o2, &mut |m, n| {
            fast.extend(m..m + n);
            false
        });
        assert_eq!(fast, slow);
        assert_eq!(slow.first(), Some(&2), "the fixture must hit both edges");
    }
}

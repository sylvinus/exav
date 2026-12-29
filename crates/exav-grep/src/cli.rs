//! What the `exav-grep` and `exav-qr` commands share: the flags that say how a
//! file is read and what is opened in it, the limits of the QR reading, the
//! walk over the paths named on the command line, and the exit code. Compiled
//! into each binary; it is not part of the library.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args;
use exav_grep::{Event, Options};
use exav_unpack::Limits;
use exav_unpack::limit_args::{
    FormatSetting, PerFormat, parse_count, parse_count_per_format, parse_size,
    parse_size_per_format,
};
use exav_unpack::tree::path_bytes;

/// How files are read and what is opened in them.
#[derive(Args)]
pub struct ReadArgs {
    /// Recurse into directories.
    #[arg(short = 'r', long)]
    pub recursive: bool,

    /// Most bytes held in memory at once for one file or member, with
    /// K/M/G/T suffixes (default 256M). A member up to it is held, so a
    /// container in it can be opened; a longer one is read as a stream (a
    /// file, or a stored member, where it lies, through a block cache: see
    /// --object-cache-bytes), and a container in it is opened through a spill
    /// file (--spill-dir), or, with none, by decoding the member again where a
    /// read needs it. `off` or `0` sets no limit.
    ///
    /// A member that is decoded as it is read is held whole, whatever this
    /// is, when it ends or fails within 4 MiB + 1 KiB: the start that is read
    /// to tell what it is.
    ///
    /// With `--text` or `--qr`, some bounds are shares of it and grow and
    /// shrink in proportion to it, `off` lifting them: the room the text of a
    /// document has beyond four times its size, a picture of a PDF read for
    /// its text, and in a drawing the entities, the items of one entity, one
    /// string and the warnings kept.
    ///
    /// A format can have a value of its own, in force while a container of it
    /// is read: `256M,ntfs=1G`. The names are those of --max-members.
    #[arg(
        long = "max-object-bytes",
        env = "EXAV_MAX_OBJECT_BYTES",
        value_name = "SIZE|off[,FORMAT=SIZE]"
    )]
    max_object_bytes: Option<String>,

    /// Most bytes of members that a format decodes into memory itself before
    /// handing them over (OLE streams, PDF streams, RTF objects, installers,
    /// decrypted members and the like), summed over one file and never
    /// released, with K/M/G/T suffixes (default 1G). The bytes a PDF is read
    /// again to follow its objects count too. A member handed over as a
    /// stream (ZIP, 7z, TAR, CAB and the stream codecs) is not counted. A file
    /// that reaches it is reported unreadable. `off` or `0` sets no limit.
    #[arg(
        long = "max-extracted-bytes",
        env = "EXAV_MAX_EXTRACTED_BYTES",
        value_name = "SIZE|off"
    )]
    max_extracted_bytes: Option<String>,

    /// Most bytes searched for one file named on the command line: its
    /// members, decoded or not, summed (default 10G). A CPU/time bound, not a
    /// memory one. A member decoded again for want of a spill file counts
    /// what goes back, what is skipped to reach a read ahead, and what its
    /// container's reader decodes to reach it each time the container is read
    /// again, as it decodes them. A file that reaches it is reported not
    /// fully read. K/M/G/T suffixes; `off` or `0` sets no limit. The scanner's
    /// `--max-matcher-bytes`.
    #[arg(
        long = "max-matcher-bytes",
        env = "EXAV_MAX_MATCHER_BYTES",
        value_name = "SIZE|off"
    )]
    max_matcher_bytes: Option<String>,

    /// Most bytes of holes (the unwritten stretches of a sparse file in a
    /// filesystem image) searched as zeros for one file named on the command
    /// line (default 10G). They count here instead of toward
    /// --max-matcher-bytes, so a large sparse file does not end the walk of the
    /// rest of the volume. K/M/G/T suffixes; `off` or `0` sets no limit.
    #[arg(
        long = "max-hole-bytes",
        env = "EXAV_MAX_HOLE_BYTES",
        value_name = "SIZE|off"
    )]
    max_hole_bytes: Option<String>,

    /// Max members to visit inside each input file (default 100000); `off` or
    /// `0` sets no limit. The budget is per file, not a total across the tree:
    /// a directory of N archives may yield N times this many members.
    ///
    /// A format can have a value of its own: `10000,ntfs=1000000`. Its members
    /// are then counted apart. FORMAT is the name of a format exav reads as a
    /// container: zip, 7z, ntfs, ole, email and so on (a .docx is a zip).
    #[arg(
        long = "max-members",
        env = "EXAV_MAX_MEMBERS",
        value_name = "N|off[,FORMAT=N]"
    )]
    max_members: Option<String>,

    /// Leave out a member that decodes to more than N times its size, once it
    /// is past --max-object-bytes (default 1000); the other members are still
    /// searched and the file is reported as not fully read. `off` or `0` sets
    /// no limit.
    ///
    /// A format can have a value of its own: `1000,zip=200`. The names are
    /// those of --max-members.
    #[arg(
        long = "max-compression-ratio",
        env = "EXAV_MAX_COMPRESSION_RATIO",
        value_name = "N|off[,FORMAT=N]"
    )]
    max_compression_ratio: Option<String>,

    /// Most x86 instructions the emulator that unpacks packed executables may
    /// run for one file named on the command line, summed over every packed
    /// executable in it (default 1000000000). A file that runs out is
    /// reported not fully read. `off` or `0` sets no limit.
    #[arg(
        long = "max-pe-emulation-steps",
        env = "EXAV_MAX_PE_EMULATION_STEPS",
        value_name = "N|off"
    )]
    max_pe_emulation_steps: Option<String>,

    /// Most x86 instructions the emulator that unpacks packed executables may
    /// run for one packed executable (default 1000000000). A run that reaches
    /// it is cut short: what the stub rebuilt is still searched, and the file
    /// is reported not fully read. `off` or `0` sets no limit.
    #[arg(
        long = "max-pe-stub-steps",
        env = "EXAV_MAX_PE_STUB_STEPS",
        value_name = "N|off"
    )]
    max_pe_stub_steps: Option<String>,

    /// Instructions a packed executable's stub may run in that emulator without
    /// writing a page it has not written before (default 64000000). A stub that
    /// goes that long is looping on nothing: the run stops and what it rebuilt
    /// is searched, and the file is reported not fully read unless the stub had
    /// written every page of the sections it was filling. `off` or `0` sets no
    /// limit.
    #[arg(
        long = "max-pe-idle-steps",
        env = "EXAV_MAX_PE_IDLE_STEPS",
        value_name = "N|off"
    )]
    max_pe_idle_steps: Option<String>,

    /// Most base64 assets (`data:` URIs, inline images) decoded from one page
    /// of HTML or flat-XML Office, and most Script Encoder scripts decoded
    /// from one text (default 256). A further one is left out and the file is
    /// reported not fully read. `off` or `0` sets no limit. The scanner's
    /// `--max-page-assets`.
    #[arg(
        long = "max-page-assets",
        env = "EXAV_MAX_PAGE_ASSETS",
        value_name = "N|off"
    )]
    max_page_assets: Option<String>,

    /// Most links whose label differs from their target kept from one
    /// document for the visible text (default 4096). A further one is left
    /// out and the file is reported not fully read. `off` or `0` sets no
    /// limit. The scanner's `--max-page-links`.
    #[arg(
        long = "max-page-links",
        env = "EXAV_MAX_PAGE_LINKS",
        value_name = "N|off"
    )]
    max_page_links: Option<String>,

    /// Password derivation work one file named on the command line may spend,
    /// in PBKDF2 iterations (RAR 5 and disk image passwords; 7z and RAR 3
    /// derivations count one sixteenth of their rounds), default 4194304. A
    /// derivation that would pass it is not made and the member is reported
    /// unreadable. `off` or `0` sets no limit. The scanner's `--max-kdf-rounds`.
    #[arg(
        long = "max-kdf-rounds",
        env = "EXAV_MAX_KDF_ROUNDS",
        value_name = "N|off"
    )]
    max_kdf_rounds: Option<String>,

    /// Max nesting depth of archives within archives. `0` opens no archive:
    /// each file is searched as it stands. There is no `off`: every level
    /// costs stack.
    ///
    /// Not directory depth, which `find`/`du`/`tree` spell `--max-depth`; named
    /// for what it bounds, and matching `exav --max-unpack-depth`.
    #[arg(
        long = "max-unpack-depth",
        env = "EXAV_MAX_UNPACK_DEPTH",
        value_name = "N"
    )]
    max_depth: Option<u32>,

    /// Directory for the anonymous temporary file a container inside a
    /// member over --max-object-bytes is written to so it can be opened
    /// (default: the system temporary directory). `off` writes nothing: such a
    /// container is read by decoding its member again from the start each time
    /// a read goes back, and what is decoded again counts toward
    /// --max-matcher-bytes.
    #[arg(long = "spill-dir", env = "EXAV_SPILL_DIR", value_name = "DIR|off")]
    spill_dir: Option<PathBuf>,

    /// Most the spill files open at once may hold, with K/M/G/T suffixes
    /// (default 2G). A container that would pass it is read by decoding its
    /// member again, as under `--spill-dir off`. `off` or `0` sets no ceiling.
    #[arg(
        long = "max-total-spill-bytes",
        env = "EXAV_MAX_TOTAL_SPILL_BYTES",
        value_name = "SIZE|off"
    )]
    max_spill_bytes: Option<String>,

    /// Memory of the block cache of an object that is read where it lies
    /// instead of being held: a file past --max-object-bytes, a container
    /// spilled to disk. One cache per such object being read, the nested ones
    /// included. K/M/G/T suffixes (default 32M). Never below two blocks; `off`
    /// or `0` is that least.
    #[arg(
        long = "object-cache-bytes",
        env = "EXAV_OBJECT_CACHE_BYTES",
        value_name = "SIZE|off"
    )]
    object_cache_bytes: Option<String>,

    /// One block of that cache: the unit read from the object at a time, with
    /// K/M/G/T suffixes (default 1M). `off` or `0` is a byte.
    #[arg(
        long = "object-cache-block-bytes",
        env = "EXAV_OBJECT_CACHE_BLOCK_BYTES",
        value_name = "SIZE|off"
    )]
    object_cache_block_bytes: Option<String>,

    /// Password to try on encrypted content (ZIP, 7z, RAR, DMG, PDF, Office,
    /// ARJ). Repeatable (comma-separated in the environment):
    /// `--passwords a --passwords b` builds a pool, tried in order, before the
    /// built-in passwords.
    #[arg(
        long = "passwords",
        value_name = "PW",
        env = "EXAV_PASSWORDS",
        value_delimiter = ','
    )]
    passwords: Vec<String>,

    /// Read passwords from FILE, one per line, appended after `--passwords`.
    /// Lines are kept verbatim (only the line ending is stripped), so a
    /// password containing a comma or leading/trailing spaces (inexpressible
    /// on the command line) goes here. Passwords on a command line stay
    /// visible in process listings; a file does not.
    #[arg(
        long = "passwords-from",
        value_name = "FILE",
        env = "EXAV_PASSWORDS_FROM"
    )]
    passwords_from: Option<PathBuf>,
}

impl ReadArgs {
    /// The options these flags set, the others being `Options::default()`'s,
    /// or the first flag whose value is refused.
    pub fn options(&self) -> Result<Options, String> {
        let defaults = Options::default();
        let mut limits = Limits::default();
        for (flag, value, setting, parse) in [
            (
                "--max-object-bytes",
                &self.max_object_bytes,
                FormatSetting::ObjectBytes,
                parse_size_per_format as fn(&str) -> Result<PerFormat, String>,
            ),
            (
                "--max-members",
                &self.max_members,
                FormatSetting::Members,
                parse_count_per_format,
            ),
            (
                "--max-compression-ratio",
                &self.max_compression_ratio,
                FormatSetting::CompressionRatio,
                parse_count_per_format,
            ),
        ] {
            if let Some(v) = value.as_deref() {
                parse(v.trim())
                    .map_err(|e| format!("{flag}: {e}"))?
                    .apply(setting, &mut limits);
            }
        }
        if let Some(v) = self.max_extracted_bytes.as_deref() {
            limits.max_extracted_bytes =
                size_limit("--max-extracted-bytes", v)?.unwrap_or(u64::MAX);
        }
        if let Some(v) = self.max_matcher_bytes.as_deref() {
            limits.max_scanned_bytes = size_limit("--max-matcher-bytes", v)?.unwrap_or(u64::MAX);
        }
        if let Some(v) = self.max_hole_bytes.as_deref() {
            limits.max_hole_bytes = size_limit("--max-hole-bytes", v)?.unwrap_or(u64::MAX);
        }
        if let Some(v) = self.max_pe_emulation_steps.as_deref() {
            limits.max_pe_emulation_steps =
                count_limit("--max-pe-emulation-steps", v)?.unwrap_or(u64::MAX);
        }
        if let Some(v) = self.max_pe_stub_steps.as_deref() {
            limits.max_pe_stub_steps = count_limit("--max-pe-stub-steps", v)?.unwrap_or(u64::MAX);
        }
        if let Some(v) = self.max_pe_idle_steps.as_deref() {
            limits.max_pe_idle_steps = count_limit("--max-pe-idle-steps", v)?.unwrap_or(u64::MAX);
        }
        if let Some(v) = self.max_page_assets.as_deref() {
            limits.max_page_assets = count_limit("--max-page-assets", v)?.unwrap_or(u64::MAX);
        }
        if let Some(v) = self.max_page_links.as_deref() {
            limits.max_page_links = count_limit("--max-page-links", v)?.unwrap_or(u64::MAX);
        }
        if let Some(v) = self.max_kdf_rounds.as_deref() {
            limits.max_kdf_rounds = count_limit("--max-kdf-rounds", v)?.unwrap_or(u64::MAX);
        }
        if let Some(d) = self.max_depth {
            limits.max_recursion = d;
        }
        // `off` and `0` are the least a cache can be: the library never goes
        // below two blocks of a byte.
        let size_or = |flag: &str, value: &Option<String>, default: u64| match value.as_deref() {
            None => Ok(default),
            Some(v) => size_limit(flag, v).map(|n| n.unwrap_or(0)),
        };
        let object_cache_bytes = size_or(
            "--object-cache-bytes",
            &self.object_cache_bytes,
            defaults.object_cache_bytes,
        )?;
        let object_cache_block_bytes = size_or(
            "--object-cache-block-bytes",
            &self.object_cache_block_bytes,
            defaults.object_cache_block_bytes,
        )?;
        let spill_dir = match self.spill_dir.as_deref() {
            Some(dir) if dir.as_os_str().eq_ignore_ascii_case("off") => None,
            Some(dir) => Some(dir.to_path_buf()),
            None => Some(std::env::temp_dir()),
        };
        let max_spill_bytes = match self.max_spill_bytes.as_deref() {
            None => Some(2 << 30),
            Some(v) => size_limit("--max-total-spill-bytes", v)?,
        };
        // The file's after the command line's, and a run that cannot read its
        // passwords does not search under fewer than it was given.
        let mut passwords = self.passwords.clone();
        if let Some(list) = &self.passwords_from {
            let mut more = exav_unpack::read_password_list(list, limits.max_buffer_bytes)
                .map_err(|e| format!("--passwords-from {}: {e}", list.display()))?;
            passwords.append(&mut more);
        }
        Ok(Options {
            limits,
            object_cache_bytes,
            object_cache_block_bytes,
            spill_dir,
            max_spill_bytes,
            passwords,
            ..defaults
        })
    }
}

/// The limits of the reading of the QR codes of an image. Without the `qr`
/// feature there are none, and the struct has no flags.
#[derive(Args)]
pub struct QrArgs {
    /// Pixels an image may have for its QR codes to be read (default
    /// 50000000). A larger one is reported unreadable. `off` or `0` sets no
    /// limit.
    #[cfg(feature = "qr")]
    #[arg(
        long = "max-qr-pixels",
        env = "EXAV_MAX_QR_PIXELS",
        value_name = "N|off"
    )]
    max_qr_pixels: Option<String>,

    /// Milliseconds the reading of the QR codes of one frame of an image may
    /// take (a picture has one; each frame of an animation or an icon file has
    /// its own time; default 5000). One cut short is reported unreadable.
    /// `off` or `0` sets no limit.
    #[cfg(feature = "qr")]
    #[arg(
        long = "max-qr-millis",
        env = "EXAV_MAX_QR_MILLIS",
        value_name = "MS|off"
    )]
    max_qr_millis: Option<String>,

    /// QR codes that may be read in one image (default 64). An image with
    /// more is reported unreadable. `off` or `0` reads them all.
    #[cfg(feature = "qr")]
    #[arg(long = "max-qr-codes", env = "EXAV_MAX_QR_CODES", value_name = "N|off")]
    max_qr_codes: Option<String>,

    /// Finder patterns (the square a QR code has in three corners) that may be
    /// found in one image (default 1000). An image with more is reported
    /// unreadable. `off` or `0` sets no limit.
    #[cfg(feature = "qr")]
    #[arg(
        long = "max-qr-finders",
        env = "EXAV_MAX_QR_FINDERS",
        value_name = "N|off"
    )]
    max_qr_finders: Option<String>,

    /// Groups of three finder patterns that may be tried as a QR code in one
    /// image (default 256). An image with more is reported unreadable. `off`
    /// or `0` sets no limit.
    #[cfg(feature = "qr")]
    #[arg(long = "max-qr-grids", env = "EXAV_MAX_QR_GRIDS", value_name = "N|off")]
    max_qr_grids: Option<String>,

    /// Frames or entries read from one image file that holds several (a GIF,
    /// an animated PNG or WebP, an ICO), each under the limits above
    /// (default 64). A file with more is reported unreadable. `off` or `0`
    /// sets no limit.
    #[cfg(feature = "qr")]
    #[arg(
        long = "max-qr-frames",
        env = "EXAV_MAX_QR_FRAMES",
        value_name = "N|off"
    )]
    max_qr_frames: Option<String>,

    /// Shapes that may be kept of one page of a PDF or drawing read for the codes it
    /// draws (each polygon a shape is made of counts; default 2000000). A
    /// page with more is reported unreadable. `off` or `0` keeps them all.
    #[cfg(feature = "qr")]
    #[arg(
        long = "max-qr-draw-ops",
        env = "EXAV_MAX_QR_DRAW_OPS",
        value_name = "N|off"
    )]
    max_qr_draw_ops: Option<String>,

    /// Pages of one PDF whose drawing is read for codes (default 32). A file
    /// with more is reported unreadable. `off` or `0` reads them all.
    #[cfg(feature = "qr")]
    #[arg(long = "max-qr-pages", env = "EXAV_MAX_QR_PAGES", value_name = "N|off")]
    max_qr_pages: Option<String>,

    /// Cells (squares of one module's size) of the grid a drawn code is read
    /// in (default 4000000). A larger grid is reported unreadable. `off` or
    /// `0` sets no limit.
    #[cfg(feature = "qr")]
    #[arg(
        long = "max-qr-grid-cells",
        env = "EXAV_MAX_QR_GRID_CELLS",
        value_name = "N|off"
    )]
    max_qr_grid_cells: Option<String>,
}

impl QrArgs {
    /// Set the QR limits of `opts` from these flags, or name the first flag
    /// whose value is refused.
    #[cfg(feature = "qr")]
    pub fn apply(&self, opts: &mut Options) -> Result<(), String> {
        use exav_render::qr::{
            DEFAULT_MAX_CELLS, DEFAULT_MAX_CODES, DEFAULT_MAX_FINDERS, DEFAULT_MAX_FRAMES,
            DEFAULT_MAX_GRIDS, DEFAULT_MAX_PAGES, DEFAULT_MAX_PIXELS, DEFAULT_MAX_SHAPES,
            DEFAULT_MAX_TIME,
        };
        opts.max_qr_pixels = limit_or_off(
            self.max_qr_pixels.as_deref(),
            DEFAULT_MAX_PIXELS,
            "--max-qr-pixels",
        )?;
        opts.max_qr_millis = limit_or_off(
            self.max_qr_millis.as_deref(),
            DEFAULT_MAX_TIME.as_millis() as u64,
            "--max-qr-millis",
        )?;
        opts.max_qr_codes = limit_or_off(
            self.max_qr_codes.as_deref(),
            DEFAULT_MAX_CODES as u64,
            "--max-qr-codes",
        )?;
        opts.max_qr_finders = limit_or_off(
            self.max_qr_finders.as_deref(),
            DEFAULT_MAX_FINDERS as u64,
            "--max-qr-finders",
        )?;
        opts.max_qr_grids = limit_or_off(
            self.max_qr_grids.as_deref(),
            DEFAULT_MAX_GRIDS as u64,
            "--max-qr-grids",
        )?;
        opts.max_qr_frames = limit_or_off(
            self.max_qr_frames.as_deref(),
            DEFAULT_MAX_FRAMES as u64,
            "--max-qr-frames",
        )?;
        opts.max_qr_draw_ops = limit_or_off(
            self.max_qr_draw_ops.as_deref(),
            DEFAULT_MAX_SHAPES,
            "--max-qr-draw-ops",
        )?;
        opts.max_qr_pages = limit_or_off(
            self.max_qr_pages.as_deref(),
            DEFAULT_MAX_PAGES,
            "--max-qr-pages",
        )?;
        opts.max_qr_grid_cells = limit_or_off(
            self.max_qr_grid_cells.as_deref(),
            DEFAULT_MAX_CELLS,
            "--max-qr-grid-cells",
        )?;
        Ok(())
    }

    /// Without the `qr` feature there is nothing to set.
    #[cfg(not(feature = "qr"))]
    pub fn apply(&self, _: &mut Options) -> Result<(), String> {
        Ok(())
    }
}

/// A limit given as a number or `off`: `None` for `off` or `0`, as `exav`
/// reads them, `default` when not given. `Err` names the flag.
#[cfg(feature = "qr")]
fn limit_or_off(v: Option<&str>, default: u64, flag: &str) -> Result<Option<u64>, String> {
    match v {
        None => Ok(Some(default)),
        Some(n) => count_limit(flag, n),
    }
}

/// A count given as a number or `off`: `None` for `off` or `0`, as `exav`
/// reads them. `Err` names the flag.
fn count_limit(flag: &str, value: &str) -> Result<Option<u64>, String> {
    let n = parse_count(value.trim()).map_err(|e| format!("{flag}: {e}"))?;
    Ok((n != 0).then_some(n))
}

/// A size given as the scanner's flags take one: bytes with an optional
/// K/M/G/T suffix (base 1024), where `off` and `0` mean no limit (`None`).
/// `Err` names the flag.
fn size_limit(flag: &str, value: &str) -> Result<Option<u64>, String> {
    let n = parse_size(value).map_err(|_| {
        format!("{flag}: expected a size (bytes, or K/M/G/T suffixes) or `off`, got `{value}`")
    })?;
    Ok((n != 0).then_some(n))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Command {
        #[command(flatten)]
        read: ReadArgs,
    }

    fn limits(args: &[&str]) -> Limits {
        let args = std::iter::once("exav-grep").chain(args.iter().copied());
        Command::try_parse_from(args)
            .unwrap()
            .read
            .options()
            .unwrap()
            .limits
    }

    /// The walk's limits as one tuple, in the order of the flags below.
    fn walk(l: &Limits) -> (u64, u64, u64, u64, u64, u64, u64) {
        (
            l.max_scanned_bytes,
            l.max_hole_bytes,
            l.max_members,
            l.max_compression_ratio,
            l.max_pe_emulation_steps,
            l.max_pe_stub_steps,
            l.max_pe_idle_steps,
        )
    }

    #[test]
    fn a_format_has_limits_of_its_own() {
        use exav_unpack::Format;
        let l = limits(&[
            "--max-members",
            "7,zip=off",
            "--max-object-bytes",
            "ntfs=2M",
            "--max-compression-ratio",
            "9,compress=3",
        ]);
        assert_eq!((l.max_members, l.max_compression_ratio), (7, 9));
        assert_eq!(l.max_buffer_bytes, Limits::default().max_buffer_bytes);
        let own = |f| l.per_format.get(&f).copied().unwrap_or_default();
        assert_eq!(own(Format::Zip).max_members, Some(u64::MAX));
        assert_eq!(own(Format::Ntfs).max_buffer_bytes, Some(2 << 20));
        assert_eq!(own(Format::Lzw).max_compression_ratio, Some(3));
    }

    #[test]
    fn the_walk_limits_are_set_by_their_flags() {
        let set = limits(&[
            "--max-matcher-bytes",
            "3K",
            "--max-hole-bytes",
            "2M",
            "--max-members",
            "7",
            "--max-compression-ratio",
            "9",
            "--max-pe-emulation-steps",
            "11",
            "--max-pe-stub-steps",
            "13",
            "--max-pe-idle-steps",
            "15",
        ]);
        assert_eq!(walk(&set), (3 << 10, 2 << 20, 7, 9, 11, 13, 15));
        let off = limits(&[
            "--max-matcher-bytes",
            "off",
            "--max-hole-bytes",
            "0",
            "--max-members",
            "off",
            "--max-compression-ratio",
            "0",
            "--max-pe-emulation-steps",
            "off",
            "--max-pe-stub-steps",
            "off",
            "--max-pe-idle-steps",
            "0",
        ]);
        let m = u64::MAX;
        assert_eq!(walk(&off), (m, m, m, m, m, m, m));
        assert_eq!(walk(&limits(&[])), walk(&Limits::default()));
        let l = Limits::default();
        assert_eq!(
            (l.max_pe_stub_steps, l.max_pe_idle_steps),
            (1_000_000_000, 64_000_000)
        );
    }

    #[test]
    fn page_assets_page_links_and_kdf_rounds_are_set_by_their_flags() {
        let pick = |l: &Limits| (l.max_page_assets, l.max_page_links, l.max_kdf_rounds);
        assert_eq!(pick(&limits(&[])), (256, 4096, 4_194_304));
        let set = limits(&[
            "--max-page-assets",
            "2",
            "--max-page-links",
            "3",
            "--max-kdf-rounds",
            "5",
        ]);
        assert_eq!(pick(&set), (2, 3, 5));
        let off = limits(&[
            "--max-page-assets",
            "off",
            "--max-page-links",
            "0",
            "--max-kdf-rounds",
            "off",
        ]);
        assert_eq!(pick(&off), (u64::MAX, u64::MAX, u64::MAX));
    }
}

/// What the walk over the paths of a command line left unsaid.
#[derive(Default)]
pub struct Walked {
    /// A path could not be searched, or is a directory without `-r`.
    pub io_error: bool,
    /// Paths of a directory the filesystem walk could not reach. Counted like
    /// an unreadable member, because it is the same fact one level up: a
    /// subtree nobody could open is not a subtree with nothing in it.
    pub unreachable: u64,
}

/// Call `search` on each file of `paths`, those of a directory too under
/// `recursive`, until it answers `Ok(false)`. An error from `search` is said
/// on stderr under the name of the command, `prog`, and ends in
/// [`Walked::io_error`]; so does a directory without `recursive`. A path the
/// walk of a directory could not reach is said too, unless `quiet`.
pub fn each_file(
    prog: &str,
    paths: &[PathBuf],
    recursive: bool,
    quiet: bool,
    mut search: impl FnMut(&Path) -> io::Result<bool>,
) -> Walked {
    let mut walked = Walked::default();
    for p in paths {
        let files: Vec<PathBuf> = if p.is_dir() {
            if !recursive {
                say(prog, &path_bytes(p), "is a directory (use -r)");
                walked.io_error = true;
                continue;
            }
            let mut files = Vec::new();
            for entry in walkdir::WalkDir::new(p) {
                match entry {
                    Ok(e) if e.file_type().is_file() => files.push(e.into_path()),
                    Ok(_) => {}
                    Err(e) => {
                        walked.unreachable += 1;
                        if !quiet {
                            // The error names the path too, as text: the path
                            // is said once, as its bytes.
                            let why = e
                                .io_error()
                                .map_or_else(|| e.to_string(), |io| io.to_string());
                            say(
                                prog,
                                &path_bytes(e.path().unwrap_or(p)),
                                &format!("unreadable: {why}"),
                            );
                        }
                    }
                }
            }
            files
        } else {
            vec![p.clone()]
        };
        for f in files {
            match search(&f) {
                // The sink asked to stop, a closed pipe say. Carrying on
                // writes into a pipe nobody is reading for the rest of the
                // tree.
                Ok(false) => return walked,
                Ok(true) => {}
                Err(e) => {
                    say(prog, &path_bytes(&f), &e.to_string());
                    walked.io_error = true;
                }
            }
        }
    }
    walked
}

/// Say on stderr, as `prog: path: what`, something about a file. The path is
/// written as its bytes, not as text.
pub fn say(prog: &str, path: &[u8], what: &str) {
    let line = [prog.as_bytes(), b": ", path, b": ", what.as_bytes(), b"\n"].concat();
    let _ = io::stderr().write_all(&line);
}

/// Say that the member `path` could not be read, and why.
pub fn unreadable(prog: &str, path: &[u8], reason: &str) {
    say(prog, path, &format!("could not read ({reason})"));
}

/// Write the line of `ev` and its terminator, the path and the line as the
/// bytes they are.
pub fn print(out: &mut dyn Write, ev: &Event) -> io::Result<()> {
    ev.write_to(out)?;
    out.write_all(b"\n")
}

/// The exit code of a run: 2 when a result could not be written or a path
/// could not be searched, 0 when something was `found`, 3 when nothing was
/// but some of the input was not examined (`unreadable` members, or paths the
/// walk could not reach), else 1. The 3 is the one a script has to handle:
/// "nothing found" is only an answer about what was read.
pub fn exit_code(
    prog: &str,
    walked: &Walked,
    write_failed: bool,
    found: usize,
    unreadable: usize,
) -> ExitCode {
    if write_failed {
        eprintln!("{prog}: could not write results");
        ExitCode::from(2)
    } else if walked.io_error {
        ExitCode::from(2)
    } else if found > 0 {
        ExitCode::SUCCESS
    } else if unreadable > 0 || walked.unreachable > 0 {
        ExitCode::from(3)
    } else {
        ExitCode::from(1)
    }
}

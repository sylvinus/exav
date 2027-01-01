#![forbid(unsafe_code)]

//! WebAssembly bindings for `exav-unpack`: memory-safe, in-browser archive
//! extraction with no native/C dependencies.
//!
//! This module is SYNCHRONOUS throughout, and that is the design rather than an
//! omission. `exav_unpack::walk` reads its source by offset, synchronously;
//! meeting it on its own terms is what lets a browser build share exav's
//! archive readers instead of carrying a second set, and a second set is a
//! second set of answers about the same bytes. Reading a `File` synchronously
//! needs `FileReaderSync`, which exists only inside a Worker, so the `File`
//! path runs in a Worker, and `js/index.js` presents the async API a caller on
//! the main thread uses. Bytes already in memory need no Worker.
//!
//! From JavaScript, through the facade:
//!
//! ```js
//! import init, { Archive, unpack } from "@exav/unpack-wasm";
//! await init();
//!
//! const archive = await Archive.open(file);
//! const members = archive.list();
//! const entry = await archive.extract(0);
//!
//! const entries = await unpack(bytes);
//! ```

mod source;

use exav_unpack::source::BlockCache;
use exav_unpack::{
    Budget, ByteSource, Entry as UnpackEntry, Format, Limits, Member, MemberMeta, read_entry, walk,
};
use js_sys::{Array, Object, Reflect, Uint8Array};
use source::Src;
use wasm_bindgen::prelude::*;

/// Memory of the block cache of an archive read from a `Blob` or a callback.
const BROWSER_CACHE_BYTES: usize = 8 * 1024 * 1024;

/// Bytes of one block of that cache, one read of the callback.
const BROWSER_BLOCK_BYTES: usize = 64 * 1024;

/// Carry any error's message out to JS.
fn err<E: std::fmt::Display>(e: E) -> JsValue {
    JsValue::from_str(&e.to_string())
}

// ---------------------------------------------------------------------------
// Helpers: format names, limits, JS conversions
// ---------------------------------------------------------------------------

fn format_name(fmt: Format) -> String {
    format!("{fmt:?}")
}

/// Refuse a format the caller excluded.
///
/// `allowedFormats` is a per-call control ("open only these; anything else is
/// reported"), and it has to be checked on the way IN. `Limits::allows` is also
/// consulted during extraction, but an archive that was never allowed should
/// not open at all.
fn check_allowed(fmt: Format, limits: &Limits) -> Result<(), JsValue> {
    if limits.allows(fmt) {
        Ok(())
    } else {
        Err(JsValue::from_str(&format!(
            "{} is not in allowedFormats",
            format_name(fmt)
        )))
    }
}

/// One extracted member, as JS receives it.
///
/// `data` is a `Uint8Array` rather than a stream: an entry crosses the Worker
/// boundary by structured clone, which a `ReadableStream` does not survive
/// without being transferred. `js/index.js` wraps it into the stream the public
/// API promises, on whichever side the caller is.
fn entry_to_js(
    name: &str,
    data: &[u8],
    encrypted: bool,
    unsupported: &str,
) -> Result<JsValue, JsValue> {
    let obj = Object::new();
    Reflect::set(&obj, &"name".into(), &JsValue::from_str(name))?;
    Reflect::set(&obj, &"data".into(), &Uint8Array::from(data))?;
    Reflect::set(&obj, &"encrypted".into(), &JsValue::from_bool(encrypted))?;
    Reflect::set(&obj, &"unsupported".into(), &JsValue::from_str(unsupported))?;
    Ok(obj.into())
}

fn unpack_entry_to_js(e: &UnpackEntry) -> Result<JsValue, JsValue> {
    #[cfg(feature = "_testing-faults")]
    provoke(&e.name);
    entry_to_js(&e.name, &e.data, e.encrypted, e.unsupported.unwrap_or(""))
}

/// Fail the way a decoder can, for a member named to ask for it.
///
/// Every one of these is beyond Rust's reach on this target: `panic = "abort"`
/// means no unwind to catch, a failed allocation aborts rather than returning,
/// and an exhausted stack traps. That is precisely why they are worth firing on
/// purpose: the containment for them lives in JS, and containment that has never
/// been triggered is an assumption.
///
/// Sited here because both `extract` and `extractAll` produce entries through
/// this function, so one hook covers both.
#[cfg(feature = "_testing-faults")]
fn provoke(name: &str) {
    match name {
        "__exav_panic__" => panic!("deliberate panic from the _testing-faults feature"),
        "__exav_oom__" => {
            // Reserved, never written: the point is to exhaust the address
            // space, and writing would only make it slower. wasm32 tops out at
            // 4 GiB, so this ends quickly.
            let mut held: Vec<Vec<u8>> = Vec::new();
            loop {
                held.push(Vec::<u8>::with_capacity(256 * 1024 * 1024));
                std::hint::black_box(&held);
            }
        }
        "__exav_stack__" => {
            // Not tail-recursive, and the result is used, so it cannot be
            // optimised into a loop.
            fn deeper(n: u64) -> u64 {
                if n == 0 {
                    0
                } else {
                    1 + std::hint::black_box(deeper(n + 1))
                }
            }
            std::hint::black_box(deeper(1));
        }
        _ => {}
    }
}

/// A member that could not be produced, reported as a member rather than
/// dropped.
///
/// A limit reached part-way through is not "the archive ends here". Returning
/// the members extracted so far and saying nothing about the rest turns "I
/// stopped" into "there was no more", which is the one answer this crate must
/// never give.
fn limit_marker_to_js(why: &str) -> Result<JsValue, JsValue> {
    entry_to_js(&format!("<{why}>"), &[], false, why)
}

/// One member's metadata, as JS receives it. `size` is its decoded size where
/// that is known without decoding it, else -1. `synthetic` is `stream_member`.
fn member_to_js(m: &MemberMeta, index: usize, size: Option<u64>) -> Result<JsValue, JsValue> {
    let obj = Object::new();
    Reflect::set(&obj, &"name".into(), &JsValue::from_str(&m.name))?;
    Reflect::set(&obj, &"index".into(), &JsValue::from_f64(index as f64))?;
    Reflect::set(
        &obj,
        &"compressedSize".into(),
        &JsValue::from_f64(m.comp_size as f64),
    )?;
    Reflect::set(
        &obj,
        &"uncompressedSize".into(),
        &JsValue::from_f64(size.map_or(-1.0, |n| n as f64)),
    )?;
    Reflect::set(&obj, &"encrypted".into(), &JsValue::from_bool(m.encrypted))?;
    Reflect::set(
        &obj,
        &"synthetic".into(),
        &JsValue::from_bool(m.stream_member),
    )?;
    Ok(obj.into())
}

fn parse_passwords(passwords: &JsValue) -> Vec<String> {
    let Some(arr) = passwords.dyn_ref::<Array>() else {
        return Vec::new();
    };
    arr.iter().filter_map(|v| v.as_string()).collect()
}

/// Bounds for a browser, which are not the bounds for a server.
///
/// `Limits::default()` is sized for a scanner on a host with real memory: 1 GiB
/// of extraction, 256 MiB for one member. wasm32 caps the whole address space
/// at 4 GiB and a browser commonly allows far less, so those defaults let a
/// page ask for more than the tab can give. Running out is not an error the
/// caller sees: the module aborts and takes its instance with it, so the JS
/// side gets no verdict at all.
///
/// The two byte budgets are therefore cut to an eighth, 128 MiB and 32 MiB. The
/// rest of `Limits` is kept as it stands: member count and recursion depth
/// bound counts and shapes rather than bytes, so the address space is not what
/// constrains them. Raise any of them through the `limits` argument if the page
/// can afford it.
fn browser_limits() -> Limits {
    let mut l = Limits::default();
    l.max_extracted_bytes = 128 * 1024 * 1024;
    l.max_buffer_bytes = 32 * 1024 * 1024;
    l
}

/// Read a `{ maxExtractedBytes, maxBufferBytes, maxScannedBytes, maxHoleBytes,
/// maxMembers, maxRecursion, allowedFormats }` object from JS. A key that is
/// absent, `undefined` or `null` keeps the browser default, and `Infinity`
/// lifts a limit other than `maxRecursion`. Anything else that is not a whole
/// number of zero or more, and any other key, is an error. The compression ratio
/// is not a key: it acts only on a member past `maxBufferBytes`, which is not
/// held.
fn limits_from_js(v: &JsValue) -> Result<Limits, JsValue> {
    let mut l = browser_limits();
    if v.is_undefined() || v.is_null() {
        return Ok(l);
    }
    // Not a `RangeError`: the JS side takes one for a trap.
    let bad = |why: String| JsValue::from(js_sys::Error::new(&why));
    if !v.is_object() || Array::is_array(v) {
        return Err(bad("limits must be an object".into()));
    }
    for key in Object::keys(v.unchecked_ref::<Object>()).iter() {
        let key = key.as_string().unwrap_or_default();
        let value = Reflect::get(v, &JsValue::from_str(&key))?;
        if value.is_undefined() || value.is_null() {
            continue;
        }
        // `as` saturates, so `Infinity` is the largest value of the field.
        let count = || match value.as_f64() {
            Some(n) if n >= 0.0 && (n == f64::INFINITY || n.fract() == 0.0) => Ok(n),
            _ => Err(bad(format!(
                "limits.{key} must be a whole number of 0 or more, or Infinity"
            ))),
        };
        match key.as_str() {
            "maxExtractedBytes" => l.max_extracted_bytes = count()? as u64,
            "maxBufferBytes" => l.max_buffer_bytes = count()? as u64,
            "maxScannedBytes" => l.max_scanned_bytes = count()? as u64,
            "maxHoleBytes" => l.max_hole_bytes = count()? as u64,
            "maxMembers" => l.max_members = count()? as u64,
            // Depth costs stack, so it always has an end.
            "maxRecursion" if value.as_f64() == Some(f64::INFINITY) => {
                return Err(bad("limits.maxRecursion cannot be Infinity".into()));
            }
            "maxRecursion" => l.max_recursion = count()? as u32,
            // Names as `detectFormat` reports them. An unknown name is ignored:
            // a page pinned to an older module should not fail because it
            // listed a format that build does not have.
            "allowedFormats" => {
                let names: Option<Vec<String>> = value
                    .dyn_ref::<Array>()
                    .and_then(|a| a.iter().map(|x| x.as_string()).collect());
                let Some(names) = names else {
                    return Err(bad("limits.allowedFormats must be an array of names".into()));
                };
                l.allowed_formats = Some(names.iter().filter_map(|n| format_by_name(n)).collect());
            }
            _ => return Err(bad(format!("limits.{key} is not a limit"))),
        }
    }
    Ok(l)
}

/// Look a `Format` up by the name `format_name` prints, so the JS side names
/// formats the same way it reads them back.
fn format_by_name(name: &str) -> Option<Format> {
    Format::ALL
        .iter()
        .copied()
        .find(|f| format_name(*f).eq_ignore_ascii_case(name))
}

// ---------------------------------------------------------------------------
// Archive
// ---------------------------------------------------------------------------

/// An open archive.
///
/// Every method is synchronous. On the main thread this type is reached only
/// with bytes already in memory; for a `File` it lives inside a Worker and
/// `js/index.js` is what a page talks to.
#[wasm_bindgen]
pub struct Archive {
    bytes: Bytes,
    fmt: Format,
    limits: Limits,
    /// Bytes extracted so far, across calls: `maxExtractedBytes` bounds the
    /// ARCHIVE rather than each call, so sequential extracts cannot exceed it.
    extracted: u64,
}

/// Where an archive's bytes are.
enum Bytes {
    Memory(Vec<u8>),
    /// Read by offset as a walk needs them, through a cache of bounded size.
    Reader(BlockCache<Src>),
}

impl Bytes {
    fn source(&self) -> &dyn ByteSource {
        match self {
            Bytes::Memory(v) => v,
            Bytes::Reader(c) => c,
        }
    }
}

impl Archive {
    /// The budget for one walk. Each call walks the archive afresh, so member
    /// counts are per walk; extracted bytes are counted across calls.
    fn budget(&self, passwords: Option<JsValue>) -> Budget {
        let mut limits = self.limits.clone();
        limits.max_extracted_bytes = limits.max_extracted_bytes.saturating_sub(self.extracted);
        let passwords = passwords.map(|p| parse_passwords(&p)).unwrap_or_default();
        let mut budget = Budget::with_passwords(limits, passwords);
        budget.set_object_cache_bytes(BROWSER_CACHE_BYTES as u64);
        budget
    }
}

#[wasm_bindgen]
impl Archive {
    /// Open from a `Uint8Array`, a `File`/`Blob` inside a Worker, or a
    /// caller-supplied `{ read(offset, length): Uint8Array, size: number }`.
    ///
    /// A supplied `read` is SYNCHRONOUS and returns bytes rather than a promise
    /// of them: the archive readers read by offset, synchronously, and there is
    /// nowhere in a `read` that returns bytes to await anything.
    ///
    /// `limits` is optional and bounds every extraction from this archive:
    /// `{ maxExtractedBytes, maxBufferBytes, maxScannedBytes, maxMembers,
    /// maxRecursion, allowedFormats }`. Absent keys keep the browser
    /// default, which for the two byte budgets is an eighth of the library's: a tab
    /// has far less room than a server, and running out of it aborts the module
    /// rather than returning an error.
    #[wasm_bindgen(js_name = "open")]
    pub fn open(source: JsValue, limits: Option<JsValue>) -> Result<Archive, JsValue> {
        let limits = limits_from_js(&limits.unwrap_or(JsValue::UNDEFINED))?;
        // A tab has far less memory than the 32 MiB library default of the
        // cache, so the browser keeps 8 MiB.
        let reader = |src: Src| {
            BlockCache::with_sizes(src, BROWSER_BLOCK_BYTES, BROWSER_CACHE_BYTES)
                .map(Bytes::Reader)
                .map_err(err)
        };
        let bytes = if let Some(bytes) = source.dyn_ref::<Uint8Array>() {
            Bytes::Memory(bytes.to_vec())
        } else if let Some(blob) = source.dyn_ref::<web_sys::Blob>() {
            // `File` is a `Blob`, so one branch covers both.
            reader(Src::from_blob(blob.clone())?)?
        } else if let Some(obj) = source.dyn_ref::<Object>() {
            reader(Src::from_js_reader(obj)?)?
        } else {
            return Err(JsValue::from_str(
                "expected a Uint8Array, a File/Blob inside a Worker, \
                 or a { read(offset, length), size } object",
            ));
        };
        let fmt = exav_unpack::detect_named(bytes.source())
            .ok_or_else(|| JsValue::from_str("unrecognised archive format"))?;
        check_allowed(fmt, &limits)?;
        Ok(Archive {
            bytes,
            fmt,
            limits,
            extracted: 0,
        })
    }

    /// The detected format's name.
    pub fn format(&self) -> String {
        format_name(self.fmt)
    }

    /// The members, as metadata.
    ///
    /// A listing decodes nothing it can avoid: a member decoded as it is read
    /// is left unread, and its size is what the archive declares for it. Where
    /// the archive carries an index (a ZIP's central directory, a tar's
    /// headers) that is all there is to it; a format read whole is decoded to
    /// be listed.
    pub fn list(&mut self, passwords: Option<JsValue>) -> Result<Array, JsValue> {
        let mut budget = self.budget(passwords);
        let out = Array::new();
        let mut index = 0;
        let mut failed = None;
        let walked = walk::<()>(
            self.fmt,
            self.bytes.source(),
            &mut budget,
            &mut |meta, content, _| {
                let size = match &content {
                    Some(Member::Bytes(data)) => Some(data.len() as u64),
                    _ => meta.size,
                };
                match member_to_js(meta, index, size) {
                    Ok(m) => out.push(&m),
                    Err(e) => {
                        failed = Some(e);
                        return Some(());
                    }
                };
                index += 1;
                None
            },
        );
        if let Some(e) = failed {
            return Err(e);
        }
        // A list cut short by a limit says so, rather than reading as the
        // whole archive. It has a member's fields, and the index after the last:
        // `extract` of it meets the same limit.
        if let Err(hit) = walked {
            let marker = limit_marker_to_js(&hit.to_string())?;
            for (key, n) in [
                ("index", index as f64),
                ("compressedSize", 0.0),
                ("uncompressedSize", -1.0),
            ] {
                Reflect::set(&marker, &key.into(), &JsValue::from_f64(n))?;
            }
            Reflect::set(&marker, &"synthetic".into(), &JsValue::FALSE)?;
            out.push(&marker);
        }
        Ok(out)
    }

    /// Extract one member by index: the archive is walked up to it.
    pub fn extract(
        &mut self,
        index: usize,
        passwords: Option<JsValue>,
    ) -> Result<JsValue, JsValue> {
        let mut budget = self.budget(passwords);
        let mut at = 0;
        let mut read = None;
        let walked = walk::<()>(
            self.fmt,
            self.bytes.source(),
            &mut budget,
            &mut |meta, content, b| {
                if at < index {
                    at += 1;
                    return None;
                }
                read = Some(read_entry(meta, content, b));
                Some(())
            },
        );
        match (walked, read) {
            (Err(hit), _) | (_, Some(Err(hit))) => Err(err(hit)),
            (Ok(_), Some(Ok(entry))) => {
                self.extracted += entry.data.len() as u64;
                unpack_entry_to_js(&entry)
            }
            (Ok(_), None) => Err(JsValue::from_str(&format!("index {index} out of bounds"))),
        }
    }

    /// Extract every member.
    ///
    /// One budget across the walk, so `maxMembers` and `maxExtractedBytes`
    /// bound the ARCHIVE rather than each member of it.
    /// A member over `maxBufferBytes` is returned with no bytes and its
    /// `unsupported` set, and the walk goes on.
    /// A limit reached part-way is reported as a final member saying so,
    /// because a list that simply ends reads as an archive that simply ended.
    #[wasm_bindgen(js_name = "extractAll")]
    pub fn extract_all(&mut self, passwords: Option<JsValue>) -> Result<Array, JsValue> {
        let mut budget = self.budget(passwords);
        let out = Array::new();
        let mut taken = 0;
        let mut failed = None;
        let mut limit = None;
        let walked = walk::<()>(
            self.fmt,
            self.bytes.source(),
            &mut budget,
            &mut |meta, content, b| {
                let entry = match read_entry(meta, content, b) {
                    Ok(entry) => entry,
                    Err(hit) => {
                        limit = Some(hit);
                        return Some(());
                    }
                };
                taken += entry.data.len() as u64;
                match unpack_entry_to_js(&entry) {
                    Ok(e) => {
                        out.push(&e);
                        None
                    }
                    Err(e) => {
                        failed = Some(e);
                        Some(())
                    }
                }
            },
        );
        self.extracted += taken;
        if let Some(e) = failed {
            return Err(e);
        }
        if let Some(hit) = limit.or(walked.err()) {
            out.push(&limit_marker_to_js(&hit.to_string())?);
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Standalone functions
// ---------------------------------------------------------------------------

/// Detect the archive/container format from magic bytes.
#[wasm_bindgen(js_name = "detectFormat")]
pub fn detect_format(data: &[u8]) -> Option<String> {
    exav_unpack::detect_named(&data).map(format_name)
}

/// A ZIP's central directory from the last bytes of a `size`-byte file, for
/// a reader that fetches by ranges: `{ headers }`, where its members' local
/// headers are; `{ needs }`, the offset from which more bytes are needed; or
/// `undefined` for what the ZIP reader does not open.
#[cfg(feature = "zip")]
#[wasm_bindgen(js_name = "zipTail")]
pub fn zip_tail(tail: &[u8], size: f64) -> Result<JsValue, JsValue> {
    use exav_unpack::TailDirectory;
    let obj = Object::new();
    match exav_unpack::directory_in_tail(tail, size as u64) {
        TailDirectory::Found(d) => {
            let headers = Array::new();
            for m in &d.members {
                headers.push(&JsValue::from_f64(m.header as f64));
            }
            Reflect::set(&obj, &"headers".into(), &headers)?;
        }
        TailDirectory::Needs(at) => {
            Reflect::set(&obj, &"needs".into(), &JsValue::from_f64(at as f64))?;
        }
        TailDirectory::NotZip => return Ok(JsValue::UNDEFINED),
    }
    Ok(obj.into())
}

/// Extract every member from bytes already in memory.
///
/// `limits` takes the same object as [`Archive::open`].
#[wasm_bindgen]
pub fn unpack(
    data: Uint8Array,
    passwords: Option<JsValue>,
    limits: Option<JsValue>,
) -> Result<Array, JsValue> {
    let mut archive = Archive::open(data.into(), limits)?;
    archive.extract_all(passwords)
}

/// Rejoin the **multi-volume archives** among a group of files handed over
/// together: a multi-file drop, a directory picker, a set of uploads.
///
/// A set like `big.7z.001`, `.002`, `.003` is one archive cut into pieces at
/// arbitrary byte offsets. Opened one file at a time, none of them is a
/// recognisable archive at all; only the whole set is. This is what turns the
/// group back into files [`Archive::open`] can take.
///
/// Input: an array of `{ name: string, data: Uint8Array }`.
///
/// Output: an array of `{ name, data: Uint8Array, parts: string[], incomplete }`
/// with one entry per set. `incomplete` is `null` for a set that rejoined, and
/// otherwise a string saying why it could not, with `data` holding the pieces
/// that were present. Those pieces are returned rather than dropped on purpose:
/// their bytes belong to an archive nothing can now read, and letting them
/// vanish is precisely the failure this crate exists to prevent.
///
/// Files that are not part of a set are simply absent from the result: the
/// caller already has them. Names are labels: nothing here resolves a path.
///
/// Format-aware volumes (RAR `.partN`, ZIP `.zNN`) are not rejoined here. Each
/// carries its own headers and a member's data resumes *past* the next volume's
/// header, so concatenating them yields garbage that still looks like an
/// archive; that join belongs to the format's decoder.
#[wasm_bindgen(js_name = "joinVolumes")]
pub fn join_volumes(files: &Array) -> Result<Array, JsValue> {
    // No cap of its own: the caller already holds every one of these buffers, so
    // holding them once more is what it asked for.
    let mut collector = exav_unpack::volume::Collector::new(u64::MAX);
    for f in files.iter() {
        let obj = f
            .dyn_ref::<Object>()
            .ok_or_else(|| JsValue::from_str("each file must be { name, data }"))?;
        let name = Reflect::get(obj, &"name".into())?
            .as_string()
            .ok_or_else(|| JsValue::from_str("`name` must be a string"))?;
        let data = Reflect::get(obj, &"data".into())?;
        let data = data
            .dyn_ref::<Uint8Array>()
            .ok_or_else(|| JsValue::from_str("`data` must be a Uint8Array"))?
            .to_vec();
        collector.offer(&name, data);
    }
    let held = collector.finish();
    let out = Array::new();
    for j in held.joined {
        let obj = Object::new();
        Reflect::set(&obj, &"name".into(), &JsValue::from_str(&j.name))?;
        Reflect::set(&obj, &"data".into(), &Uint8Array::from(j.data.as_slice()))?;
        let parts = Array::new();
        for p in &j.parts {
            parts.push(&JsValue::from_str(p));
        }
        Reflect::set(&obj, &"parts".into(), &parts)?;
        Reflect::set(&obj, &"incomplete".into(), &JsValue::NULL)?;
        out.push(&obj);
    }
    for u in held.unjoined {
        // A lone numbered file is not a set (plenty of ordinary files end in
        // `.001`), and the caller already has it.
        let Some(reason) = u.incomplete_set else {
            continue;
        };
        let obj = Object::new();
        Reflect::set(&obj, &"name".into(), &JsValue::from_str(&u.name))?;
        Reflect::set(&obj, &"data".into(), &Uint8Array::from(u.data.as_slice()))?;
        let parts = Array::new();
        parts.push(&JsValue::from_str(&u.name));
        Reflect::set(&obj, &"parts".into(), &parts)?;
        Reflect::set(&obj, &"incomplete".into(), &JsValue::from_str(reason))?;
        out.push(&obj);
    }
    Ok(out)
}

/// Whether a filename marks a file as one part of a **byte-split** archive
/// (`big.7z.001`). Names only: nothing is read, so this is cheap enough to run
/// over a whole directory listing before deciding what to load.
#[wasm_bindgen(js_name = "isVolumePart")]
pub fn is_volume_part(name: &str) -> bool {
    exav_unpack::volume::parse(name).is_some_and(|v| v.scheme.is_byte_split())
}

/// The volumes of the set `name` belongs to, among `names` (the file names of
/// one directory): `{ parts, scheme, complete }`, `parts` in volume order,
/// `scheme` "split" (`big.7z.001`), "rar" (`x.part1.rar`, `x.rar` and
/// `x.r00`) or "zip" (`x.z01` ... `x.zip`), and `complete` whether the set has
/// every volume from the first to the last. `null` where `name` is not one of
/// two or more volumes: a lone `x.rar` or `x.zip` is an archive on its own.
///
/// Names only, matched as `volume::parse` reads them: nothing is opened, and
/// nothing outside `names` can be named.
#[wasm_bindgen(js_name = "volumeSet")]
pub fn volume_set(name: &str, names: Vec<String>) -> JsValue {
    use exav_unpack::volume::{self, Scheme};
    let ci = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
    // `x.zip` is the last volume of `x.z01`, `x.z02` ...
    let zip_last = name
        .len()
        .checked_sub(4)
        .and_then(|at| name.get(..at).zip(name.get(at..)))
        .filter(|(_, ext)| ci(ext, ".zip"))
        .map(|(stem, _)| stem.to_string());
    let seed = match volume::parse(name) {
        Some(v) => v,
        None => match zip_last {
            Some(stem) => volume::VolumeName {
                stem,
                index: 0,
                scheme: Scheme::ZipSplit,
            },
            None => return JsValue::NULL,
        },
    };
    let mut found: Vec<(usize, String)> = Vec::new();
    for n in &names {
        if let Some(v) = volume::parse(n)
            && seed.same_set_as(&v)
        {
            found.push((v.index, n.clone()));
        }
    }
    let mut last_zip = None;
    if matches!(seed.scheme, Scheme::ZipSplit) {
        last_zip = names
            .iter()
            .find(|n| ci(n, &format!("{}.zip", seed.stem)))
            .cloned();
    }
    found.sort_by_key(|(i, _)| *i);
    // Two names for one position: the shape is not the one a writer made.
    let clash = found.array_windows().any(|[a, b]| a.0 == b.0);
    let mut parts: Vec<String> = found.iter().map(|(_, n)| n.clone()).collect();
    let mut complete = !clash && found.iter().enumerate().all(|(k, (i, _))| k == *i);
    if matches!(seed.scheme, Scheme::ZipSplit) {
        // The central directory is in the last part: no `.zip`, no archive.
        complete &= last_zip.is_some();
        parts.extend(last_zip);
    }
    if parts.len() < 2 {
        return JsValue::NULL;
    }
    let scheme = match seed.scheme {
        Scheme::NumberedSuffix { .. } => "split",
        Scheme::RarPart { .. } | Scheme::RarOld => "rar",
        Scheme::ZipSplit => "zip",
    };
    let out = Object::new();
    let list = Array::new();
    for p in &parts {
        list.push(&JsValue::from_str(p));
    }
    let _ = Reflect::set(&out, &"parts".into(), &list);
    let _ = Reflect::set(&out, &"scheme".into(), &JsValue::from_str(scheme));
    let _ = Reflect::set(&out, &"complete".into(), &JsValue::from_bool(complete));
    out.into()
}

/// The volumes of a complete set, given in volume order, as the one archive
/// they make: "split" parts end to end, a "rar" set through the RAR decoder's
/// joiner, a "zip" set (`.z01` ... `.zip`) read as one stream. The result is
/// what `Archive.open` takes.
#[wasm_bindgen(js_name = "joinSet")]
pub fn join_set(scheme: &str, parts: &Array) -> Result<Uint8Array, JsValue> {
    let mut volumes: Vec<Vec<u8>> = Vec::new();
    for p in parts.iter() {
        let bytes = p
            .dyn_ref::<Uint8Array>()
            .ok_or_else(|| JsValue::from_str("each part must be a Uint8Array"))?;
        volumes.push(bytes.to_vec());
    }
    let joined: Vec<u8> = match scheme {
        "split" => volumes.concat(),
        #[cfg(feature = "rar")]
        "rar" => {
            let slices: Vec<&[u8]> = volumes.iter().map(Vec::as_slice).collect();
            exav_unpack::join_rar_volumes(&slices).map_err(err)?
        }
        #[cfg(feature = "zip")]
        "zip" => {
            let boxed: Vec<Box<dyn ByteSource>> = volumes
                .into_iter()
                .map(|v| Box::new(v) as Box<dyn ByteSource>)
                .collect();
            let span = exav_unpack::span::ZipSpan::new(boxed).map_err(err)?;
            span.window(0, span.len()).into_owned()
        }
        other => {
            return Err(JsValue::from_str(&format!(
                "a \"{other}\" set cannot be joined by this build"
            )));
        }
    };
    Ok(Uint8Array::from(joined.as_slice()))
}

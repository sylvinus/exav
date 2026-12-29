//! VBA macro extraction for OLE2 Office documents.
//!
//! Office stores VBA project metadata and module source code compressed with
//! the run-length "compressed container" scheme described in the open
//! [MS-OVBA] specification (§2.4.1). Plain-text macro signatures cannot match
//! that compressed form, so this module decompresses the `dir` stream, walks
//! its records to find each module's stream and source offset, decompresses the
//! per-module source, and emits a single text artifact that mirrors the layout
//! widely used by macro signatures (`REM`-prefixed project/module headers
//! followed by the decompressed source). Everything here works from documented
//! record layouts; the source text is emitted verbatim.

use crate::Budget;
use std::collections::{HashMap, HashSet};

/// Decompress an MS-OVBA "CompressedContainer" ([MS-OVBA] §2.4.1.1).
///
/// Returns `None` if the signature byte is not 0x01. On truncated/corrupt
/// input it returns whatever was decoded so far (malware often ships
/// deliberately damaged containers).
pub(crate) fn decompress(data: &[u8], cap: u64) -> Option<Vec<u8>> {
    if data.first() != Some(&0x01) {
        return None;
    }
    let mut out = Vec::new();
    let mut pos = 1usize;
    while pos + 2 <= data.len() {
        // The RLE copy tokens can amplify output far beyond the input; bound the
        // decompressed container at the global peak-buffer limit. Each chunk adds
        // ≤ 4096 bytes, so stopping here caps `out` at `cap + 4096`.
        if out.len() as u64 >= cap {
            return Some(out);
        }
        let header = u16::from_le_bytes([data[pos], data[pos + 1]]);
        pos += 2;
        // CompressedChunkSize, then the signature bits (0b011), which are fixed
        // and which nothing reads: Emotet documents set them otherwise to stop
        // analysis tools, Office runs the macros all the same, so they are not
        // checked.
        let size = (header & 0x0FFF) as usize;
        let compressed = (header >> 15) & 0x01;
        let chunk_data_len = size + 1; // bytes of chunk data following the header
        let chunk_end = (pos + chunk_data_len).min(data.len());
        let chunk_start = out.len();
        if compressed == 0 {
            // Raw chunk: copy up to 4096 verbatim bytes.
            let n = (chunk_end - pos).min(4096);
            out.extend_from_slice(&data[pos..pos + n]);
        } else {
            while pos < chunk_end {
                let flags = data[pos];
                pos += 1;
                for bit in 0..8 {
                    if pos >= chunk_end {
                        break;
                    }
                    if (flags >> bit) & 1 == 0 {
                        // Literal token.
                        out.push(data[pos]);
                        pos += 1;
                    } else {
                        // Copy token.
                        if pos + 2 > chunk_end {
                            return Some(out);
                        }
                        let token = u16::from_le_bytes([data[pos], data[pos + 1]]);
                        pos += 2;
                        let diff = out.len() - chunk_start;
                        let bits = copy_token_bits(diff);
                        let len_mask = 0xFFFFu16 >> bits;
                        let length = (token & len_mask) as usize + 3;
                        let offset = ((token & !len_mask) >> (16 - bits)) as usize + 1;
                        if offset > out.len() {
                            return Some(out);
                        }
                        let src = out.len() - offset;
                        // Copy byte-by-byte: ranges may overlap (RLE runs).
                        for j in 0..length {
                            let b = out[src + j];
                            out.push(b);
                        }
                    }
                }
            }
        }
        pos = chunk_end;
    }
    Some(out)
}

/// `BitCount = max(ceil(log2(difference)), 4)` ([MS-OVBA] §2.4.1.3.19.3).
fn copy_token_bits(difference: usize) -> u32 {
    let mut w = 0u32;
    while (1usize << w) < difference {
        w += 1;
    }
    w.max(4)
}

/// A module discovered in the `dir` stream.
struct Module {
    name: String,
    stream_name: String,
    unicode_stream_name: String,
    text_offset: u32,
    is_class: bool,
    private: bool,
    cookie: u16,
    help_context: u32,
}

/// Parsed `dir`-stream contents needed to render the dump.
struct DirInfo {
    headers: Vec<String>, // project-level "REM ..." lines, in emission order
    modules: Vec<Module>,
    /// The number of modules `PROJECTMODULES` says there are.
    declared: Option<u16>,
}

fn read_u16(d: &[u8], p: usize) -> Option<u16> {
    crate::bytes::at(d, p, 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}
fn read_u32(d: &[u8], p: usize) -> Option<u32> {
    crate::bytes::at(d, p, 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
fn read_str(d: &[u8], p: usize, n: usize) -> String {
    String::from_utf8_lossy(crate::bytes::at(d, p, n).unwrap_or(&[])).into_owned()
}

/// Parse the decompressed `dir` stream ([MS-OVBA] §2.3.4.2). Best-effort: an
/// unrecognised record is skipped using its declared size so one malformed
/// field doesn't abort the whole walk.
fn parse_dir(d: &[u8]) -> DirInfo {
    let mut headers = Vec::new();
    let mut modules: Vec<Module> = Vec::new();
    let mut cur: Option<Module> = None;
    let mut declared = None;
    let mut p = 0usize;
    while p.saturating_add(6) <= d.len() {
        let record = p;
        let id = read_u16(d, p).unwrap();
        let size = read_u32(d, p + 2).unwrap() as usize;
        let body = p + 6;
        // Records whose 32-bit field after the id is NOT a plain size need
        // special handling; everything else advances by `size`.
        match id {
            0x0001 => {
                // PROJECTSYSKIND
                let k = read_u32(d, body).unwrap_or(0);
                let s = match k {
                    0 => "Windows 16 bit",
                    1 => "Windows 32 bit",
                    2 => "Macintosh",
                    3 => "Windows 64 bit",
                    _ => "Unknown",
                };
                headers.push(format!("REM PROJECTSYSKIND: {s}"));
                p = body + size;
            }
            0x0002 => {
                headers.push(format!(
                    "REM PROJECTLCID: 0x{:08x}",
                    read_u32(d, body).unwrap_or(0)
                ));
                p = body + size;
            }
            0x0014 => {
                headers.push(format!(
                    "REM PROJECTLCIDINVOKE: 0x{:08x}",
                    read_u32(d, body).unwrap_or(0)
                ));
                p = body + size;
            }
            0x0003 => {
                headers.push(format!(
                    "REM PROJECTCODEPAGE: 0x{:04x}",
                    read_u16(d, body).unwrap_or(0)
                ));
                p = body + size;
            }
            0x0004 => {
                // PROJECTNAME: size is the name length
                headers.push(format!("REM PROJECTNAME: {}", read_str(d, body, size)));
                p = body + size;
            }
            0x0005 => {
                // PROJECTDOCSTRING: DocString[size], Reserved(0x0040) u16,
                // SizeOfDocStringUnicode u32, DocStringUnicode[..]
                headers.push(format!("REM PROJECTDOCSTRING: {}", read_str(d, body, size)));
                let u_off = body + size + 2;
                let u_sz = read_u32(d, u_off).unwrap_or(0) as usize;
                headers.push(format!(
                    "REM PROJECTDOCSTRINGUNICODE: {}",
                    decode_utf16(d, u_off + 4, u_sz)
                ));
                p = u_off + 4 + u_sz;
            }
            0x0006 => {
                // PROJECTHELPFILEPATH: HelpFile1[size], Reserved(0x003D) u16,
                // SizeOfHelpFile2 u32, HelpFile2[..]
                headers.push(format!(
                    "REM PROJECTHELPFILEPATH: {}",
                    read_str(d, body, size)
                ));
                let h2_off = body + size + 2;
                let h2_sz = read_u32(d, h2_off).unwrap_or(0) as usize;
                headers.push(format!(
                    "REM PROJECTHELPFILEPATH2: {}",
                    read_str(d, h2_off + 4, h2_sz)
                ));
                p = h2_off + 4 + h2_sz;
            }
            0x0007 => {
                headers.push(format!(
                    "REM PROJECTHELPCONTEXT: 0x{:04x}",
                    read_u32(d, body).unwrap_or(0)
                ));
                p = body + size;
            }
            0x0008 => {
                headers.push(format!(
                    "REM PROJECTLIBFLAGS: 0x{:04x}",
                    read_u32(d, body).unwrap_or(0)
                ));
                p = body + size;
            }
            0x0009 => {
                // PROJECTVERSION: Reserved u32 (==4), VersionMajor u32,
                // VersionMinor u16; the 32-bit field here is Reserved, not size.
                let major = read_u32(d, body).unwrap_or(0);
                let minor = read_u16(d, body + 4).unwrap_or(0);
                headers.push(format!("REM PROJECTVERSION: {major}.{minor}"));
                p = body + 6;
            }
            0x000F => {
                // PROJECTMODULES: Count u16
                declared = read_u16(d, body);
                headers.push(format!("REM PROJECTMODULES: {}", declared.unwrap_or(0)));
                p = body + size;
            }
            0x0013 => {
                // ProjectCookie
                headers.push(format!(
                    "REM PROJECTCOOKIE: 0x{:04x}",
                    read_u16(d, body).unwrap_or(0)
                ));
                p = body + size;
            }
            0x0019 => {
                // MODULENAME: begins a new module record group.
                if let Some(m) = cur.take() {
                    modules.push(m);
                }
                cur = Some(Module {
                    name: read_str(d, body, size),
                    stream_name: String::new(),
                    unicode_stream_name: String::new(),
                    text_offset: 0,
                    is_class: false,
                    private: false,
                    cookie: 0,
                    help_context: 0,
                });
                p = body + size;
            }
            0x001A => {
                // MODULESTREAMNAME: StreamName[size], Reserved(0x0032) u16,
                // SizeOfStreamNameUnicode u32, StreamNameUnicode[..]
                let u_off = body + size + 2;
                let u_sz = read_u32(d, u_off).unwrap_or(0) as usize;
                if let Some(m) = cur.as_mut() {
                    m.stream_name = read_str(d, body, size);
                    // The same name in UTF-16: the one the compound file has
                    // when the code page one is not ASCII.
                    m.unicode_stream_name = decode_utf16(d, u_off + 4, u_sz);
                }
                p = u_off + 4 + u_sz;
            }
            0x001C => {
                // MODULEDOCSTRING: DocString[size], Reserved(0x0048) u16,
                // SizeOfDocStringUnicode u32, DocStringUnicode[..]
                let u_off = body + size + 2;
                let u_sz = read_u32(d, u_off).unwrap_or(0) as usize;
                p = u_off + 4 + u_sz;
            }
            0x0031 => {
                // MODULEOFFSET: TextOffset u32
                if let Some(m) = cur.as_mut() {
                    m.text_offset = read_u32(d, body).unwrap_or(0);
                }
                p = body + size;
            }
            0x001E => {
                if let Some(m) = cur.as_mut() {
                    m.help_context = read_u32(d, body).unwrap_or(0);
                }
                p = body + size;
            }
            0x002C => {
                if let Some(m) = cur.as_mut() {
                    m.cookie = read_u16(d, body).unwrap_or(0);
                }
                p = body + size;
            }
            0x0021 | 0x0022 => {
                // MODULETYPE: 0x0021 Procedural, 0x0022 Document/Class.
                // The 32-bit field is Reserved (0), not a size.
                if let Some(m) = cur.as_mut() {
                    m.is_class = id == 0x0022;
                }
                p = body;
            }
            0x0025 => {
                // MODULEREADONLY: Reserved u32 (0), no payload.
                p = body;
            }
            0x0028 => {
                // MODULEPRIVATE: Reserved u32 (0), no payload.
                if let Some(m) = cur.as_mut() {
                    m.private = true;
                }
                p = body;
            }
            0x002B => {
                // Module terminator: Reserved u32 (0).
                if let Some(m) = cur.take() {
                    modules.push(m);
                }
                p = body;
            }
            0x0010 => break, // PROJECTTERMINATOR
            _ => {
                // Unknown/uninteresting record: skip its declared size.
                p = body + size;
            }
        }
        // Sums of 32-bit sizes wrap on a 32-bit build and can land behind the
        // record; every record is at least six bytes long.
        if p <= record {
            break;
        }
    }
    if let Some(m) = cur.take() {
        modules.push(m);
    }
    DirInfo {
        headers,
        modules,
        declared,
    }
}

fn decode_utf16(d: &[u8], p: usize, n: usize) -> String {
    let bytes = crate::bytes::at(d, p, n).unwrap_or(&[]);
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .collect();
    String::from_utf16_lossy(&units)
}

/// ASCII-lowercase VBA source EXCEPT inside double-quoted string literals.
/// `Doc.*` macro signatures are written against a dump that lowercases code
/// tokens (keywords/identifiers) but leaves string-literal contents intact, so a
/// signature can match a lowercased identifier next to a case-sensitive string
/// (e.g. `environ("WINDIR")`); we produce that form for compatibility. A bare
/// `"` toggles in/out of a string; `""` (an escaped quote) toggles twice, which
/// keeps the state correct.
fn normalize_vba_code(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len());
    let mut in_str = false;
    let mut prev_ws = false;
    let mut i = 0;
    while i < src.len() {
        let b = src[i];
        if b == b'"' {
            in_str = !in_str;
            prev_ws = false;
            out.push(b);
            i += 1;
        } else if in_str {
            out.push(b);
            i += 1;
        } else if b == b'_' {
            // VBA line continuation: an underscore followed by optional trailing
            // spaces/tabs then a line terminator joins the next physical line into
            // one logical line. ClamAV resolves these before matching, so a macro
            // subsig written as one line (`sub userform_activate`) matches source
            // split as `Sub _<newline>UserForm_Activate`. A `_` that is part of an
            // identifier (followed by more code) is left alone.
            let mut j = i + 1;
            while j < src.len() && (src[j] == b' ' || src[j] == b'\t') {
                j += 1;
            }
            if j < src.len() && (src[j] == b'\r' || src[j] == b'\n') {
                if src[j] == b'\r' && j + 1 < src.len() && src[j + 1] == b'\n' {
                    j += 2;
                } else {
                    j += 1;
                }
                i = j;
                // Join the lines with a single separating space.
                if !prev_ws {
                    out.push(b' ');
                    prev_ws = true;
                }
            } else {
                out.push(b'_');
                prev_ws = false;
                i += 1;
            }
        } else if b == b' ' || b == b'\t' {
            // Collapse each run of spaces/tabs to a single space (ClamAV's VBA
            // dump does the same), so a macro subsig written with canonical single
            // spacing matches source aligned/indented with runs of whitespace
            // (e.g. `suhq as long` vs source `SUHq  As Long`).
            if !prev_ws {
                out.push(b' ');
                prev_ws = true;
            }
            i += 1;
        } else {
            prev_ws = false;
            out.push(b.to_ascii_lowercase());
            i += 1;
        }
    }
    out
}

/// What [`build_artifacts`] makes of the VBA project of a compound file.
#[derive(Default)]
pub(crate) struct Artifacts {
    /// The `REM`-headed layout with code-lowercased source (string literals
    /// preserved) that `Doc.*` macro signatures match. Empty when there is no
    /// project to list.
    pub dump: Vec<u8>,
    /// The decompressed module source in original case, which `Target:2` (OLE)
    /// signatures match (e.g. `Attribute VB_Name =`/`CreateObject`).
    pub raw: Vec<u8>,
    /// Why some of the source was not read.
    pub unread: Option<&'static str>,
    /// The budget that left source unread, and why.
    pub limit: Option<(crate::LimitKind, &'static str)>,
}

const NO_DIR: &str = "VBA project whose dir stream is missing or cannot be read";
const NO_MODULE: &str =
    "VBA module that cannot be decompressed: no stream, or no source at its offset";

/// The source containers of the streams of a `VBA` storage, decompressed for
/// each (stream, offset) once: the bytes of each are charged to the scan.
struct Containers<'a> {
    budget: &'a mut Budget,
    done: HashSet<(*const u8, usize)>,
    cap: u64,
    limit: Option<(crate::LimitKind, &'static str)>,
    /// The source read, original case.
    raw: Vec<u8>,
}

impl Containers<'_> {
    /// The source in the container of `stream` at `offset`, `None` when there
    /// is none there. One already read gives nothing again.
    fn read(&mut self, stream: &[u8], offset: usize) -> Option<Vec<u8>> {
        if !self.done.insert((stream.as_ptr(), offset)) {
            return Some(Vec::new());
        }
        let data = stream.get(offset..).filter(|d| d.first() == Some(&0x01))?;
        if let Err(hit) = self.budget.charge_scan(data.len() as u64) {
            self.limit = Some((hit.kind, "VBA source not read: the scan budget is spent"));
            return Some(Vec::new());
        }
        let src = decompress(data, self.cap)?;
        if let Err(hit) = self.budget.charge_scan(src.len() as u64) {
            self.limit = Some((hit.kind, "VBA source not read: the scan budget is spent"));
            return Some(Vec::new());
        }
        if src.len() as u64 >= self.cap {
            self.limit = Some((
                crate::LimitKind::MaxFileSize,
                "VBA source over the size limit, cut",
            ));
        }
        Some(src)
    }

    /// Whether the source read is all the caller can hold.
    fn full(&mut self) -> bool {
        let full = self.raw.len() as u64 >= self.cap;
        if full {
            self.limit = Some((
                crate::LimitKind::MaxFileSize,
                "VBA source over the size limit, cut",
            ));
        }
        full
    }
}

/// Where the source containers of `stream` are, told by the text every module
/// begins with, `Attribute`, and the container and chunk headers before it.
fn source_containers(stream: &[u8]) -> impl Iterator<Item = usize> + '_ {
    memchr::memmem::find_iter(stream, b"Attribut").filter_map(move |at| {
        let header = |back: usize| at.checked_sub(back).and_then(|i| stream.get(i..at));
        // Compressed, the chunk opens with a byte of flags, all literals; raw,
        // with the text itself.
        match header(4) {
            Some(&[0x01, _, high, 0x00]) if high & 0x80 != 0 => return Some(at - 4),
            _ => {}
        }
        match header(3) {
            Some(&[0x01, _, high]) if high & 0x80 == 0 => Some(at - 3),
            _ => None,
        }
    })
}

/// The path of a stream as its components.
fn components(path: &str) -> Vec<&str> {
    path.split(['/', '\\']).filter(|s| !s.is_empty()).collect()
}

/// Whether `path` is of a stream of a storage named `VBA`.
fn in_vba_storage(path: &str) -> bool {
    let c = components(path);
    c.len() >= 2 && c[c.len() - 2].eq_ignore_ascii_case("vba")
}

/// Build the macro-source artifacts from the OLE project's streams. Where a
/// module cannot be read as the `dir` stream says, the source containers of the
/// `VBA` storage are found by what they begin with, and the failure is said.
/// `None` if there is no VBA project.
pub(crate) fn build_artifacts(
    streams: &[(String, &[u8])],
    budget: &mut Budget,
) -> Option<Artifacts> {
    let cap = budget.limits().max_buffer_bytes;
    // The compressed `dir` stream, under a `VBA` storage.
    let dir = streams.iter().find(|(path, _)| {
        in_vba_storage(path)
            && components(path)
                .last()
                .is_some_and(|s| s.eq_ignore_ascii_case("dir"))
    });
    // A `_VBA_PROJECT` stream says a project is there without its `dir`.
    if dir.is_none()
        && !streams.iter().any(|(path, data)| {
            in_vba_storage(path)
                && (components(path)
                    .last()
                    .is_some_and(|s| s.eq_ignore_ascii_case("_VBA_PROJECT"))
                    || source_containers(data).next().is_some())
        })
    {
        return None;
    }
    let dir_parent = dir.map(|(path, _)| {
        let c = components(path);
        c[..c.len() - 1].join("/")
    });
    let info = dir
        .and_then(|(_, data)| decompress(data, cap))
        .map(|d| parse_dir(&d));
    // A project that says it has no module has none to read.
    let dir_read = info.as_ref().is_some_and(|i| {
        i.declared
            .map_or(!i.modules.is_empty(), |n| usize::from(n) <= i.modules.len())
    });
    let mut out = String::new();
    let mut unread = (!dir_read).then_some(NO_DIR);

    // Streams by lowercased path, and by lowercased final component.
    let mut by_path: HashMap<String, &[u8]> = HashMap::new();
    let mut by_name: HashMap<String, &[u8]> = HashMap::new();
    for (path, data) in streams {
        let lower = path.to_lowercase();
        let name = components(&lower).last().map(|s| (*s).to_string());
        by_path.entry(lower).or_insert(data);
        by_name.entry(name.unwrap_or_default()).or_insert(data);
    }
    let find_stream = |stream_name: &str| -> Option<&[u8]> {
        let name = stream_name.to_lowercase();
        let path = dir_parent
            .as_ref()
            .map(|p| format!("{}/{name}", p.to_lowercase()));
        path.and_then(|p| by_path.get(&p))
            .or_else(|| by_name.get(&name))
            .copied()
    };

    let mut containers = Containers {
        budget,
        done: HashSet::new(),
        cap,
        limit: None,
        raw: Vec::new(),
    };
    let modules = info.as_ref().map_or(&[][..], |i| &i.modules);
    if !modules.is_empty() {
        out.push_str("REM VBA project extracted from Microsoft Office document\n\n");
        for h in info.iter().flat_map(|i| &i.headers) {
            out.push_str(h);
            out.push('\n');
        }
        out.push_str("\n\n");
    }

    for m in modules {
        out.push_str(&format!("REM MODULENAME: {}\n", m.name));
        out.push_str(&format!("REM MODULENAMEUNICODE: {}\n", m.name));
        out.push_str(&format!("REM MODULESTREAMNAME: {}\n", m.stream_name));
        out.push_str(&format!("REM MODULESTREAMNAMEUNICODE: {}\n", m.stream_name));
        out.push_str("REM MODULEDOCSTRING: \n");
        out.push_str("REM MODULEDOCSTRINGUNICODE: \n");
        out.push_str(&format!("REM MODULEOFFSET: 0x{:08x}\n", m.text_offset));
        out.push_str(&format!(
            "REM MODULEHELPCONTEXT: 0x{:08x}\n",
            m.help_context
        ));
        out.push_str(&format!("REM MODULECOOKIE: 0x{:04x}\n", m.cookie));
        out.push_str(if m.is_class {
            "REM MODULETYPE: Class\n"
        } else {
            "REM MODULETYPE: Procedural\n"
        });
        if m.private {
            out.push_str("REM MODULEPRIVATE\n");
        }
        out.push_str("REM ##################################################\n");
        let stream = find_stream(&m.unicode_stream_name).or_else(|| find_stream(&m.stream_name));
        let offset = m.text_offset as usize;
        match stream.and_then(|stream| containers.read(stream, offset)) {
            Some(src) => {
                // An offset into something else decompresses to something: a
                // source starting elsewhere in the stream says which.
                if !src.is_empty()
                    && !src.starts_with(b"Attribut")
                    && stream.is_some_and(|s| source_containers(s).any(|at| at != offset))
                {
                    unread = unread.or(Some(NO_MODULE));
                }
                // Dump: code lowercased + whitespace-collapsed (string literals
                // preserved) after the uppercase REM headers, so a header+source
                // logical sig matches in one buffer. Raw: original case, for
                // Target:2 OLE sigs.
                out.push_str(&String::from_utf8_lossy(&normalize_vba_code(&src)));
                if !src.is_empty() {
                    containers.raw.extend_from_slice(&src);
                    containers.raw.push(b'\n');
                }
            }
            None => unread = unread.or(Some(NO_MODULE)),
        }
        out.push('\n');
        // Bound the combined artifact buffers by the global peak-buffer limit:
        // many modules, each ≤ `cap`, must not sum without limit.
        if containers.full() || out.len() as u64 >= cap {
            containers.limit = containers.limit.or(Some((
                crate::LimitKind::MaxFileSize,
                "VBA project listing over the size limit, cut",
            )));
            break;
        }
    }

    // What the `dir` stream did not lead to.
    if unread.is_some() {
        let storage = streams.iter().filter(|(path, _)| in_vba_storage(path));
        for (_, data) in storage {
            for at in source_containers(data) {
                if containers.full() {
                    break;
                }
                if let Some(src) = containers.read(data, at)
                    && !src.is_empty()
                {
                    out.push_str(&String::from_utf8_lossy(&normalize_vba_code(&src)));
                    out.push('\n');
                    containers.raw.extend_from_slice(&src);
                    containers.raw.push(b'\n');
                }
            }
        }
    }

    Some(Artifacts {
        dump: out.into_bytes(),
        raw: containers.raw,
        unread,
        limit: containers.limit,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn norm(s: &str) -> String {
        String::from_utf8(normalize_vba_code(s.as_bytes())).unwrap()
    }

    /// Records are read at offsets the project's own sizes add up to: past the
    /// top of the address space there is nothing, not a wrapped read.
    #[test]
    fn a_record_at_the_top_of_the_address_space_reads_as_absent() {
        let d = [0u8; 64];
        for p in [usize::MAX, usize::MAX - 1, usize::MAX - 3] {
            assert_eq!(read_u16(&d, p), None);
            assert_eq!(read_u32(&d, p), None);
            assert_eq!(read_str(&d, p, 4), "");
            assert_eq!(decode_utf16(&d, p, 4), "");
        }
        assert_eq!(read_str(&d, 8, usize::MAX), "");
    }

    #[test]
    fn vba_normalize_lowercases_and_collapses_whitespace() {
        // Case-fold code + collapse runs of spaces/tabs to one space, so a subsig
        // written `private const suhq as long = &h100` matches aligned source.
        assert_eq!(
            norm("Private Const SUHq  As Long = &H100"),
            "private const suhq as long = &h100"
        );
        assert_eq!(norm("A\t\tB   C"), "a b c");
    }

    #[test]
    fn vba_normalize_resolves_line_continuation() {
        // `_` at line end joins the next physical line (VBA continuation), so a
        // one-line subsig matches `Sub _<newline>UserForm_Activate()`.
        assert_eq!(
            norm("Sub _\nUserForm_Activate()"),
            "sub userform_activate()"
        );
        assert_eq!(norm("Sub _\r\nFoo"), "sub foo");
        // Trailing spaces between `_` and the newline are tolerated.
        assert_eq!(norm("a + _  \n  b"), "a + b");
    }

    #[test]
    fn vba_normalize_preserves_identifiers_and_strings() {
        // A `_` inside an identifier (followed by code, not a newline) is kept.
        assert_eq!(norm("user_form = 1"), "user_form = 1");
        // String literals keep original case and internal spacing.
        assert_eq!(norm("MsgBox \"A  B\" & X"), "msgbox \"A  B\" & x");
    }

    #[test]
    fn copy_token_bit_allocation() {
        assert_eq!(copy_token_bits(1), 4);
        assert_eq!(copy_token_bits(16), 4);
        assert_eq!(copy_token_bits(17), 5);
        assert_eq!(copy_token_bits(4096), 12);
    }

    #[test]
    fn decompress_rejects_bad_signature() {
        assert!(decompress(&[0x00, 0x01, 0x02], u64::MAX).is_none());
        assert!(decompress(&[], u64::MAX).is_none());
    }

    #[test]
    fn decompress_literal_only_chunk() {
        // SignatureByte 0x01, header for a compressed chunk holding the
        // literal bytes "abcd" (FlagByte 0x00 => 8 literals, but only 4 here).
        // ChunkData = FlagByte(0x00) + 'a','b','c','d' = 5 bytes.
        // CompressedChunkSize = data_len - 1 = 4; signature 0b011, flag 1.
        let header: u16 = 0b1011_0000_0000_0000 | 4;
        let mut buf = vec![0x01u8];
        buf.extend_from_slice(&header.to_le_bytes());
        buf.push(0x00); // flag byte: all literals
        buf.extend_from_slice(b"abcd");
        assert_eq!(decompress(&buf, u64::MAX).unwrap(), b"abcd");
    }

    /// From live Emotet documents: a chunk header whose signature bits are
    /// 0b100, not 0b011. Office runs the macros all the same, and the whole
    /// VBA project was dropped.
    #[test]
    fn a_chunk_signature_other_than_0b011_still_decodes() {
        let header: u16 = 0b1100_0000_0000_0000 | 4;
        let mut buf = vec![0x01u8];
        buf.extend_from_slice(&header.to_le_bytes());
        buf.push(0x00);
        buf.extend_from_slice(b"abcd");
        assert_eq!(decompress(&buf, u64::MAX).unwrap(), b"abcd");
    }

    #[test]
    fn decompress_copy_token_run() {
        // Encode "aaaaaaaa" (8 a's): literal 'a', then a copy token of
        // length 7 offset 1. FlagByte bit0=0 (literal), bit1=1 (copy).
        // After the literal, difference=1 => BitCount=4, LengthMask=0x0FFF.
        // Length=7 => token length field = 4; Offset=1 => offset field = 0.
        // OffsetMask high bits, shift (16-4)=12. token = (0<<12)|4 = 4.
        let token: u16 = 4;
        let mut chunk = vec![0b0000_0010u8]; // flags: bit0 literal, bit1 copy
        chunk.push(b'a');
        chunk.extend_from_slice(&token.to_le_bytes());
        let header: u16 = 0b1011_0000_0000_0000 | (chunk.len() as u16 - 1);
        let mut buf = vec![0x01u8];
        buf.extend_from_slice(&header.to_le_bytes());
        buf.extend_from_slice(&chunk);
        assert_eq!(decompress(&buf, u64::MAX).unwrap(), b"aaaaaaaa");
    }
}

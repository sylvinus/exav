// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! OPC (DOCX) container read/write, compiled to WASM.
//!
//! Replaces jszip at the unzip/rezip trust boundary. The decompression budget
//! (total inflated bytes + entry count) and path-traversal rejection are
//! enforced here by construction, so a malicious `.docx` cannot exhaust memory
//! or carry out-of-tree part names into the parser. The pure `*_parts` functions
//! hold the logic and are unit-tested natively; the `#[wasm_bindgen]` wrappers
//! only marshal to/from JS `{ path: Uint8Array }` objects.

use std::collections::HashSet;
use std::io::{Cursor, Read, Write};

pub mod progress;
mod retained;
mod sanitize;
mod source_bytes;

pub use retained::{PackageBytes, RetainedPackage};
pub use source_bytes::SourceContainerBuilder;
#[doc(hidden)]
pub use source_bytes::SourceContainerInitializer;

pub use sanitize::{
    ContentTypes, DocumentKind, DocumentKindError, detect_package_kind, parse_content_types,
    sanitize_package, sanitize_package_for_format,
};

/// A well-formed document stays far under this; a decompression bomb blows past it.
/// The most bytes one package may inflate to.
pub const MAX_TOTAL_UNCOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;

/// No legitimate package carries this many parts.
const MAX_ENTRY_COUNT: usize = 5000;

/// Normalize only for security comparisons. Returned archive paths retain
/// their authored spelling; this key catches slash/case/dot aliases that could
/// otherwise name the same security-sensitive OPC part twice.
fn normalized_security_path(name: &str) -> Option<String> {
    let normalized = name.replace('\\', "/");
    if normalized.starts_with('/') {
        return None;
    }
    if normalized.len() >= 2 && normalized.as_bytes()[1] == b':' {
        return None;
    }
    let mut segments = Vec::new();
    for segment in normalized.split('/') {
        match segment {
            "" | "." => {}
            ".." => return None,
            segment => segments.push(segment),
        }
    }
    if segments.is_empty() {
        return None;
    }
    Some(segments.join("/").to_lowercase())
}

/// Extract every non-directory entry as `(path, bytes)`, enforcing the
/// decompression budget and path-traversal guard. Reading is bounded by the
/// remaining byte budget so a lying size header cannot force unbounded output.
pub fn unzip_parts(data: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let memory = crate::shim::guard::limits().file_memory;
    unzip_parts_with_limits(data, memory.unwrap_or(MAX_TOTAL_UNCOMPRESSED_BYTES))
}

/// As [`unzip_parts`], with a caller-supplied expanded-data budget. The budget only
/// tightens: it is capped at the container ceiling, never raised above it.
pub fn unzip_parts_with_limits(
    data: &[u8],
    max_expanded_bytes: u64,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    unzip_parts_where(data, max_expanded_bytes, |_| true)
}

/// As [`unzip_parts_with_limits`], inflating only the entries `keep` accepts.
/// Every entry's path is still checked.
pub fn unzip_parts_where(
    data: &[u8],
    max_expanded_bytes: u64,
    keep: impl Fn(&str) -> bool,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let budget = max_expanded_bytes.min(MAX_TOTAL_UNCOMPRESSED_BYTES);
    let mut archive =
        crate::shim::zip::ZipArchive::new(Cursor::new(data)).map_err(|e| format!("bad zip: {e}"))?;

    if archive.len() > MAX_ENTRY_COUNT {
        return Err(format!("zip entry count exceeds {MAX_ENTRY_COUNT}"));
    }

    let mut parts = Vec::with_capacity(archive.len());
    let mut total: u64 = 0;
    let mut seen_paths = HashSet::new();

    for i in 0..archive.len() {
        progress::pulse();
        let Ok(mut entry) = archive.by_index(i) else {
            crate::shim::guard::left_out(crate::shim::guard::Reason::LeftOut);
            continue;
        };
        if entry.is_dir() {
            continue;
        }
        let name = entry
            .name()
            .map_err(|e| format!("bad zip entry name: {e}"))?
            .into_owned();
        let Some(security_path) = normalized_security_path(&name) else {
            return Err(format!("unsafe zip entry path: {name}"));
        };
        if !seen_paths.insert(security_path) {
            return Err(format!("duplicate normalized zip entry path: {name}"));
        }
        if !keep(&name) {
            continue;
        }

        // read at most (budget - total) + 1 bytes: one over the limit proves a bomb
        let remaining = budget.saturating_sub(total);
        let mut buf = Vec::new();
        if entry.by_ref().take(remaining + 1).read_to_end(&mut buf).is_err() {
            total += buf.len() as u64;
            crate::shim::guard::left_out(crate::shim::guard::Reason::LeftOut);
            continue;
        }
        if buf.len() as u64 > remaining {
            return Err(format!("inflated size exceeds {budget} bytes"));
        }
        total += buf.len() as u64;
        parts.push((name, buf));
    }

    Ok(parts)
}

/// Write `(path, bytes)` entries into a deflated zip, in the given order.
pub fn rezip_parts(entries: &[(String, Vec<u8>)]) -> Result<Vec<u8>, String> {
    rezip_parts_borrowed(entries)
}

/// `rezip_parts` over borrowed entry bytes.
pub fn rezip_parts_borrowed<S: AsRef<[u8]>>(entries: &[(String, S)]) -> Result<Vec<u8>, String> {
    validate_parts(entries)?;

    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = crate::shim::zip::ZipWriter::new(&mut cursor);
        for (name, bytes) in entries {
            progress::pulse();
            write_deflated(&mut writer, name, bytes.as_ref())?;
        }
        writer.finish().map_err(|e| format!("finish: {e}"))?;
    }
    Ok(cursor.into_inner())
}

fn validate_parts<S: AsRef<[u8]>>(entries: &[(String, S)]) -> Result<(), String> {
    if entries.len() > MAX_ENTRY_COUNT {
        return Err(format!("zip entry count exceeds {MAX_ENTRY_COUNT}"));
    }
    let mut seen_paths = HashSet::new();
    let mut total = 0_u64;
    for (name, bytes) in entries {
        let bytes = bytes.as_ref();
        let Some(security_path) = normalized_security_path(name) else {
            return Err(format!("unsafe zip entry path: {name}"));
        };
        if !seen_paths.insert(security_path) {
            return Err(format!("duplicate normalized zip entry path: {name}"));
        }
        total = total
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| format!("inflated size exceeds {MAX_TOTAL_UNCOMPRESSED_BYTES} bytes"))?;
        if total > MAX_TOTAL_UNCOMPRESSED_BYTES {
            return Err(format!(
                "inflated size exceeds {MAX_TOTAL_UNCOMPRESSED_BYTES} bytes"
            ));
        }
    }
    Ok(())
}

fn write_deflated(
    writer: &mut crate::shim::zip::ZipWriter<&mut Cursor<Vec<u8>>>,
    name: &str,
    bytes: &[u8],
) -> Result<(), String> {
    writer
        .start_file(
            name,
            crate::shim::zip::write::SimpleFileOptions::default()
                .compression_method(crate::shim::zip::CompressionMethod::Deflated)
                .system(crate::shim::zip::System::Unix),
        )
        .map_err(|e| format!("start_file {name}: {e}"))?;
    writer
        .write_all(bytes)
        .map_err(|e| format!("write {name}: {e}"))
}

/// Source bytes retained so unchanged members re-emit verbatim on save; equality is always true.
#[derive(Clone, Default)]
pub struct SourceContainer(std::sync::Arc<[u8]>);

impl SourceContainer {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes.into())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Whether the archive's members are exactly `names` plus directory entries, each
    /// listed once, as both a strict central-directory walk and the ZIP reader see them.
    /// False for anything either reads differently or cannot read, ZIP64 included.
    pub fn holds_exactly<'a>(&self, names: impl IntoIterator<Item = &'a str>) -> bool {
        let Some(members) = central_directory_entries(self.as_bytes()) else {
            return false;
        };
        let Ok(mut archive) = crate::shim::zip::ZipArchive::new(Cursor::new(self.as_bytes())) else {
            return false;
        };
        if archive.len() != members.len() {
            return false;
        }
        let mut files = HashSet::with_capacity(members.len());
        for (index, (name, header)) in members.iter().enumerate() {
            match archive.by_index_raw(index) {
                Ok(file)
                    if file.name().is_ok_and(|entry| entry == name.as_str())
                        && file.header_start() == *header => {}
                _ => return false,
            }
            if !files.insert(name.as_str()) {
                return false;
            }
        }
        files.retain(|name| !name.ends_with('/') && !name.ends_with('\\'));
        let mut count = 0;
        for name in names {
            if !files.contains(name) {
                return false;
            }
            count += 1;
        }
        count == files.len()
    }
}

/// The member names and local header offsets of a single-disk, non-ZIP64 archive whose
/// central directory ends where its only end-of-central-directory record starts.
fn central_directory_entries(bytes: &[u8]) -> Option<Vec<(String, u64)>> {
    const EOCD: u32 = 0x0605_4b50;
    const ENTRY: u32 = 0x0201_4b50;
    let u16_at = |at: usize| Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?));
    let u32_at = |at: usize| Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?));
    let last = bytes.len().checked_sub(22)?;
    let mut found = None;
    for pos in (last.saturating_sub(u16::MAX as usize)..=bytes.len() - 4).rev() {
        if u32_at(pos)? == EOCD {
            if found.is_some()
                || pos > last
                || pos + 22 + usize::from(u16_at(pos + 20)?) != bytes.len()
            {
                return None;
            }
            found = Some(pos);
        }
    }
    let eocd = found?;
    let total = u16_at(eocd + 10)?;
    let size = u32_at(eocd + 12)?;
    let offset = u32_at(eocd + 16)?;
    if u16_at(eocd + 4)? != 0
        || u16_at(eocd + 6)? != 0
        || u16_at(eocd + 8)? != total
        || total == u16::MAX
        || size == u32::MAX
        || offset == u32::MAX
        || (offset as usize).checked_add(size as usize)? != eocd
    {
        return None;
    }
    let mut at = offset as usize;
    let mut entries = Vec::with_capacity(usize::from(total));
    for _ in 0..total {
        if u32_at(at)? != ENTRY {
            return None;
        }
        let name_len = usize::from(u16_at(at + 28)?);
        let rest = usize::from(u16_at(at + 30)?) + usize::from(u16_at(at + 32)?);
        let header = u32_at(at + 42)?;
        if header == u32::MAX {
            return None;
        }
        let name = bytes.get(at + 46..at + 46 + name_len)?;
        entries.push((String::from_utf8(name.to_vec()).ok()?, u64::from(header)));
        at += 46 + name_len + rest;
    }
    (at == eocd).then_some(entries)
}

impl std::fmt::Debug for SourceContainer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SourceContainer")
            .field(&self.0.len())
            .finish()
    }
}

impl PartialEq for SourceContainer {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for SourceContainer {}

/// As [`rezip_parts`], but unchanged members copy the source's compressed
/// payload verbatim; unreadable `source` falls back to full rezip.
pub fn rezip_parts_preserving<S: AsRef<[u8]>>(
    entries: &[(String, S)],
    source: &[u8],
) -> Result<Vec<u8>, String> {
    validate_parts(entries)?;

    let Ok(mut archive) = crate::shim::zip::ZipArchive::new(Cursor::new(source)) else {
        return rezip_parts_borrowed(entries);
    };
    if archive.len() > MAX_ENTRY_COUNT {
        return rezip_parts_borrowed(entries);
    }

    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = crate::shim::zip::ZipWriter::new(&mut cursor);
        for (name, bytes) in entries {
            progress::pulse();
            let bytes = bytes.as_ref();
            if !copy_unchanged_member(&mut archive, &mut writer, name, bytes)? {
                write_deflated(&mut writer, name, bytes)?;
            }
        }
        writer.finish().map_err(|e| format!("finish: {e}"))?;
    }
    Ok(cursor.into_inner())
}

/// Copy `name`'s compressed source member into `writer`; false means re-deflate.
fn copy_unchanged_member(
    archive: &mut crate::shim::zip::ZipArchive<Cursor<&[u8]>>,
    writer: &mut crate::shim::zip::ZipWriter<&mut Cursor<Vec<u8>>>,
    name: &str,
    bytes: &[u8],
) -> Result<bool, String> {
    let Some(index) = archive.index_for_name(name) else {
        return Ok(false);
    };
    let Ok(mut file) = archive.by_index(index) else {
        return Ok(false);
    };
    if file.is_dir()
        || file.size() != bytes.len() as u64
        || file
            .extra_data_fields()
            .any(|field| matches!(field, crate::shim::zip::ExtraField::UnicodePath(_)))
        || !inflated_matches(&mut file, bytes)
    {
        return Ok(false);
    }
    drop(file);
    let file = archive
        .by_index(index)
        .map_err(|e| format!("reopen {name}: {e}"))?;
    writer
        .raw_copy_file_rename(file, name)
        .map_err(|e| format!("copy {name}: {e}"))?;
    Ok(true)
}

fn inflated_matches(file: &mut crate::shim::zip::read::ZipFile<'_, Cursor<&[u8]>>, bytes: &[u8]) -> bool {
    let mut rest = bytes;
    let mut chunk = [0u8; 64 * 1024];
    loop {
        progress::tick();
        match file.read(&mut chunk) {
            Ok(0) => return rest.is_empty(),
            Ok(n) => {
                if rest.len() < n || rest[..n] != chunk[..n] {
                    return false;
                }
                rest = &rest[n..];
            }
            Err(_) => return false,
        }
    }
}


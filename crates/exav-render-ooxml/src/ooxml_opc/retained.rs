// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::HashSet;
use std::io::{Cursor, Read};
use std::sync::Arc;

use crate::ooxml_opc::{MAX_ENTRY_COUNT, MAX_TOTAL_UNCOMPRESSED_BYTES, normalized_security_path};

/// The most a read reserves before the part's bytes arrive.
const PREALLOCATED: u64 = 32 * 1024 * 1024;

/// Shared package bytes, retaining owned buffers without copying.
#[derive(Clone, Debug)]
pub struct PackageBytes(PackageBacking);

#[derive(Clone, Debug)]
enum PackageBacking {
    Shared(Arc<[u8]>),
    Owned(Arc<Vec<u8>>),
}

impl From<Arc<[u8]>> for PackageBytes {
    fn from(bytes: Arc<[u8]>) -> Self {
        Self(PackageBacking::Shared(bytes))
    }
}

impl From<Vec<u8>> for PackageBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(PackageBacking::Owned(Arc::new(bytes)))
    }
}

impl From<Box<[u8]>> for PackageBytes {
    fn from(bytes: Box<[u8]>) -> Self {
        Self::from(bytes.into_vec())
    }
}

impl From<&[u8]> for PackageBytes {
    fn from(bytes: &[u8]) -> Self {
        Self::from(Arc::<[u8]>::from(bytes))
    }
}

impl AsRef<[u8]> for PackageBytes {
    fn as_ref(&self) -> &[u8] {
        match &self.0 {
            PackageBacking::Shared(bytes) => bytes,
            PackageBacking::Owned(bytes) => bytes.as_slice(),
        }
    }
}

impl std::ops::Deref for PackageBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_ref()
    }
}

/// A package kept whole, its parts inflated one at a time when read. Opening
/// it checks every entry name as [`crate::unzip_parts`] does. A read inflates
/// at most the part's declared size, so a part whose size header lies fails
/// that read.
#[derive(Clone)]
pub struct RetainedPackage {
    archive: crate::shim::zip::ZipArchive<Cursor<PackageBytes>>,
    parts: Arc<[PackagePart]>,
}

#[derive(Clone, Debug)]
struct PackagePart {
    name: String,
    index: usize,
    size: u64,
}

impl RetainedPackage {
    pub fn new(bytes: Arc<[u8]>) -> Result<Self, String> {
        Self::from_bytes(bytes.into())
    }

    pub fn from_bytes(bytes: PackageBytes) -> Result<Self, String> {
        let mut archive =
            crate::shim::zip::ZipArchive::new(Cursor::new(bytes)).map_err(|e| format!("bad zip: {e}"))?;
        if archive.len() > MAX_ENTRY_COUNT {
            return Err(format!("zip entry count exceeds {MAX_ENTRY_COUNT}"));
        }
        let mut parts = Vec::with_capacity(archive.len());
        let mut seen_paths = HashSet::new();
        for index in 0..archive.len() {
            let entry = archive
                .by_index_raw(index)
                .map_err(|e| format!("bad zip entry: {e}"))?;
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
            parts.push(PackagePart {
                name,
                index,
                size: entry.size(),
            });
        }
        Ok(Self {
            archive,
            parts: parts.into(),
        })
    }

    /// The name and declared inflated size of every part, in archive order.
    pub fn parts(&self) -> impl ExactSizeIterator<Item = (&str, u64)> {
        self.parts
            .iter()
            .map(|part| (part.name.as_str(), part.size))
    }

    /// The inflated bytes of the part at `position` in [`RetainedPackage::parts`].
    pub fn read(&self, position: usize) -> Result<Vec<u8>, String> {
        let part = self.part(position)?;
        let mut bytes =
            Vec::with_capacity(usize::try_from(part.size.min(PREALLOCATED)).unwrap_or(0));
        self.inflate(part, part.size + 1, &mut bytes)?;
        if bytes.len() as u64 != part.size {
            return Err(format!(
                "{} inflates to other than its declared {} bytes",
                part.name, part.size
            ));
        }
        Ok(bytes)
    }

    /// At most the first `len` inflated bytes of the part at `position`.
    pub fn read_prefix(&self, position: usize, len: usize) -> Result<Vec<u8>, String> {
        let part = self.part(position)?;
        let limit = part.size.min(len as u64);
        let mut bytes = Vec::with_capacity(usize::try_from(limit.min(PREALLOCATED)).unwrap_or(0));
        self.inflate(part, limit, &mut bytes)?;
        Ok(bytes)
    }

    fn part(&self, position: usize) -> Result<&PackagePart, String> {
        let part = self
            .parts
            .get(position)
            .ok_or_else(|| format!("no package part at {position}"))?;
        if part.size > MAX_TOTAL_UNCOMPRESSED_BYTES {
            return Err(format!(
                "inflated size exceeds {MAX_TOTAL_UNCOMPRESSED_BYTES} bytes"
            ));
        }
        Ok(part)
    }

    fn inflate(&self, part: &PackagePart, limit: u64, out: &mut Vec<u8>) -> Result<(), String> {
        let mut archive = self.archive.clone();
        let entry = archive
            .by_index(part.index)
            .map_err(|e| format!("bad zip entry {}: {e}", part.name))?;
        entry
            .take(limit)
            .read_to_end(out)
            .map_err(|e| format!("read failed for {}: {e}", part.name))?;
        Ok(())
    }
}

impl std::fmt::Debug for RetainedPackage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RetainedPackage")
            .field("parts", &self.parts.len())
            .finish()
    }
}


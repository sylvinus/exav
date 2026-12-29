//! The records at the end of a ZIP: the end-of-central-directory record and,
//! before it, the ZIP64 end record and its locator. Every reader of a ZIP's
//! end in this crate takes them from here, so that they agree on which record
//! is one and where its fields are.

fn le<const N: usize>(b: &[u8], at: usize) -> [u8; N] {
    let mut v = [0u8; N];
    v.copy_from_slice(&b[at..at + N]);
    v
}

/// The ZIP64 end of central directory locator (APPNOTE 4.3.15).
#[cfg_attr(not(feature = "zip"), allow(dead_code))]
pub(crate) struct Zip64Locator {
    /// The disk the ZIP64 end record is on.
    pub(crate) disk: u32,
    /// Where that record is, as the archive counts.
    pub(crate) offset: u64,
    /// Number of disks.
    pub(crate) disks: u32,
}

impl Zip64Locator {
    pub(crate) const LEN: usize = 20;
    pub(crate) const SIG: &[u8; 4] = b"PK\x06\x07";

    /// The locator at the start of `b`; `None` when it is not one or is cut.
    pub(crate) fn parse(b: &[u8]) -> Option<Self> {
        let b = b.get(..Self::LEN)?;
        b.starts_with(Self::SIG).then(|| Zip64Locator {
            disk: u32::from_le_bytes(le(b, 4)),
            offset: u64::from_le_bytes(le(b, 8)),
            disks: u32::from_le_bytes(le(b, 16)),
        })
    }
}

/// The fixed part of the ZIP64 end of central directory record (APPNOTE
/// 4.3.14).
#[cfg_attr(not(feature = "zip"), allow(dead_code))]
pub(crate) struct Zip64End {
    /// Bytes of the record after this field.
    pub(crate) record_size: u64,
    /// Number of this disk, and of the one the directory starts on.
    pub(crate) disk: u32,
    pub(crate) directory_disk: u32,
    /// Entries of the directory held on this disk, and of the whole of it.
    pub(crate) entries_here: u64,
    pub(crate) entries: u64,
    /// Length of the central directory, and where it starts as the archive
    /// counts.
    pub(crate) size: u64,
    pub(crate) offset: u64,
}

impl Zip64End {
    pub(crate) const LEN: usize = 56;
    pub(crate) const SIG: &[u8; 4] = b"PK\x06\x06";

    /// The record at the start of `b`; `None` when it is not one or is cut.
    pub(crate) fn parse(b: &[u8]) -> Option<Self> {
        let b = b.get(..Self::LEN)?;
        b.starts_with(Self::SIG).then(|| Zip64End {
            record_size: u64::from_le_bytes(le(b, 4)),
            disk: u32::from_le_bytes(le(b, 16)),
            directory_disk: u32::from_le_bytes(le(b, 20)),
            entries_here: u64::from_le_bytes(le(b, 24)),
            entries: u64::from_le_bytes(le(b, 32)),
            size: u64::from_le_bytes(le(b, 40)),
            offset: u64::from_le_bytes(le(b, 48)),
        })
    }
}

/// An end-of-central-directory record found at the end of a file. The span
/// reads only where it is; the ZIP reader and the detection read its fields.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "zip"), allow(dead_code))]
pub(crate) struct EndRecord {
    /// Where the record starts, from the start of the file.
    pub(crate) at: u64,
    /// Number of this disk, and of the one the directory starts on.
    pub(crate) disk: u16,
    pub(crate) directory_disk: u16,
    /// Entries of the directory held on this disk.
    pub(crate) entries_here: u16,
    /// Entries of the whole directory.
    pub(crate) entries: u16,
    /// Length of the central directory, which ends where the record starts.
    pub(crate) size: u32,
    /// Where the directory starts, as the record counts.
    pub(crate) offset: u32,
    /// Length of the comment after the record.
    pub(crate) comment: u16,
}

#[cfg_attr(not(feature = "zip"), allow(dead_code))]
impl EndRecord {
    pub(crate) const LEN: usize = 22;

    /// The record at the start of `bytes`, found `at` bytes into a file with
    /// `room` bytes from there to its end; `None` unless its comment ends
    /// within the file.
    pub(crate) fn parse(at: u64, bytes: &[u8], room: u64) -> Option<Self> {
        let b = bytes.get(..Self::LEN)?;
        if !b.starts_with(b"PK\x05\x06") {
            return None;
        }
        let record = EndRecord {
            at,
            disk: u16::from_le_bytes([b[4], b[5]]),
            directory_disk: u16::from_le_bytes([b[6], b[7]]),
            entries_here: u16::from_le_bytes([b[8], b[9]]),
            entries: u16::from_le_bytes([b[10], b[11]]),
            size: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
            offset: u32::from_le_bytes([b[16], b[17], b[18], b[19]]),
            comment: u16::from_le_bytes([b[20], b[21]]),
        };
        (Self::LEN as u64 + u64::from(record.comment) <= room).then_some(record)
    }

    /// Whether its 16 and 32 bit fields describe a directory: some entries,
    /// and no field that defers to a ZIP64 end record.
    pub(crate) fn has_directory(&self) -> bool {
        self.entries != 0
            && self.entries != u16::MAX
            && self.size != u32::MAX
            && self.offset != u32::MAX
    }

    /// Where the central directory starts, which ends where this record
    /// starts, as Info-ZIP reckons it. `None` if it would start before the
    /// file.
    pub(crate) fn directory_start(&self) -> Option<u64> {
        self.at.checked_sub(u64::from(self.size))
    }

    /// Where the archive starts, its records' offsets counting from there:
    /// the directory's start less the offset the record gives it. `None` if
    /// that is before the file; the directory is then not where its record
    /// says, or the archive lost its start.
    pub(crate) fn origin(&self) -> Option<u64> {
        self.directory_start()?.checked_sub(u64::from(self.offset))
    }
}

/// The end records in `window`, the last bytes of a file whose first byte is
/// `base` bytes into it, the last one first. Only records whose comment ends
/// within the file: anything after a record's comment is not part of it.
pub(crate) fn end_records(window: &[u8], base: u64) -> impl Iterator<Item = EndRecord> + '_ {
    memchr::memmem::rfind_iter(window, b"PK\x05\x06").filter_map(move |p| {
        EndRecord::parse(base + p as u64, &window[p..], (window.len() - p) as u64)
    })
}

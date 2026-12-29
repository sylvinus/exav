#![allow(unused_imports)]
// Every sum and product on a header's number is checked or saturating here; a
// plain one fails the build, so the next edit cannot add the unchecked kind.
#![deny(clippy::arithmetic_side_effects)]
use crate::*;
use std::collections::HashSet;
use std::io::{BufReader, Cursor, Read, Seek, Write};

const SECTOR: u64 = 2048;

/// Decode a directory-record file identifier. Joliet supplementary descriptors
/// store names as UCS-2 (UTF-16) big-endian; the primary descriptor uses a
/// byte string. A trailing `;1` version suffix is stripped either way.
fn decode_name(raw: &[u8], joliet: bool) -> String {
    let name = if joliet {
        let units: Vec<u16> = raw
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_be_bytes)
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(raw).into_owned()
    };
    name.split(';').next().unwrap_or("").to_string()
}

/// The root directory records worth walking, as `(joliet, root_lba, root_len)`.
///
/// A malicious ISO commonly lists its payload in only ONE directory tree (often
/// the Joliet supplementary tree, leaving the primary tree empty) to hide from
/// readers that parse only the other. So we enumerate every volume descriptor
/// (they run from sector 16 until a terminator, type 255) and return the root of
/// each primary (type 1) and Joliet (type 2) tree. Joliet roots come first so
/// their long, real names win when a file appears in both trees. `read(off,len)`
/// fetches raw bytes; a short/`CD001`-less read ends enumeration.
fn vd_roots(read: &mut dyn FnMut(u64, usize) -> Vec<u8>) -> Vec<(bool, u64, u64)> {
    let mut primary = Vec::new();
    let mut joliet = Vec::new();
    for i in 0..32u64 {
        let vd = read(i.saturating_add(16).saturating_mul(SECTOR), 190);
        if vd.len() < 190 || vd.get(1..6) != Some(b"CD001") {
            break;
        }
        let ty = vd[0];
        if ty == 255 {
            break; // volume-descriptor set terminator
        }
        if ty != 1 && ty != 2 {
            continue; // boot record or something we don't walk
        }
        let le32 = |o: usize| {
            crate::bytes::at(&vd, o, 4).map_or(0, |s| {
                u64::from(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
            })
        };
        let root = (le32(156 + 2), le32(156 + 10));
        // A Joliet SVD carries a UCS-2 escape sequence (`%/@`, `%/C`, `%/E`) at
        // offset 88; that flags UTF-16 names. A type-2 without it is treated as a
        // plain (byte-named) tree.
        if ty == 2 && vd.get(88) == Some(&0x25) {
            joliet.push((true, root.0, root.1));
        } else {
            primary.push((false, root.0, root.1));
        }
    }
    joliet.into_iter().chain(primary).collect()
}

/// Walk a disc image: the ISO 9660 trees, then UDF, skipping the files the
/// first already emitted (the order `extract_iso` uses). Each file is streamed
/// from where it lies.
pub(crate) fn walk(
    src: &dyn crate::source::ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let mut source = crate::source::Reader::new(src);
    let StreamedTree {
        members,
        mut seen,
        cut,
        unreadable,
    } = stream_offsets(&mut source, budget)?;
    if let Some(t) = crate::stream::stream_stored_ranges(src, budget, visit, members)? {
        return Ok(Some(t));
    }
    if let Some(hit) = cut {
        return Err(hit);
    }
    // A UDF tree may list what an ISO 9660 one that cannot be read names.
    let mut udf_members = 0usize;
    let t = crate::formats::udf::stream_udf(
        &mut source,
        budget,
        &mut |meta, content, budget| {
            udf_members = udf_members.saturating_add(1);
            visit(meta, content, budget)
        },
        &mut seen,
    )?;
    if t.is_some() || !unreadable || udf_members > 0 {
        return Ok(t);
    }
    crate::stream::stream_stored_ranges(
        src,
        budget,
        visit,
        vec![Region::Unwalked(
            "<iso-tree>".to_string(),
            "ISO 9660 directory tree that cannot be read; its files were not examined",
        )],
    )
}

pub(crate) struct StreamedTree {
    /// The ISO 9660 regions.
    members: Vec<Region>,
    /// The sectors the files start at.
    seen: HashSet<(u64, u64)>,
    /// The limit that left directories unread.
    cut: Option<LimitHit>,
    /// The image has volume descriptors and a tree of them that gives no
    /// record: no root, or one outside the image, empty or not a directory.
    unreadable: bool,
}

/// Walk the ISO 9660 directory tree(s) via targeted reads (directory records
/// are small) and return each file as a region; file extents, the bulk of a
/// disc image, are streamed by the caller. The buffer limit bounds each
/// directory read, and one cut by it is a limit. Each directory walked is a
/// member of the budget, and its bytes are charged to the scan budget: directories may overlap on the image,
/// so how many are read is no measure of its size. Both the primary and Joliet
/// trees are walked; a file present in both (by extent and length) is emitted
/// once. The extents emitted come back too, for the UDF walk that follows to
/// skip.
pub(crate) fn stream_offsets<R: Read + Seek>(
    source: &mut R,
    budget: &mut Budget,
) -> Result<StreamedTree, LimitHit> {
    let max_buffer = budget.limits().max_buffer_bytes;
    let total_len = source
        .seek(std::io::SeekFrom::End(0))
        .map_err(|e| LimitHit::corrupt(format!("iso: {e}")))?;
    // `vd_roots` is shared with the in-memory walk and reads infallibly, so a
    // failure is kept here and reported after the read that hit it.
    let failed = std::cell::Cell::new(None);
    let mut read_at = |off: u64, len: usize| -> Vec<u8> {
        crate::read_at(source, off, len).unwrap_or_else(|e| {
            failed.set(Some(e));
            Vec::new()
        })
    };
    let le32 = |b: &[u8], o: usize| -> u64 {
        crate::bytes::at(b, o, 4)
            .map(|s| u32::from_le_bytes(s.try_into().unwrap()) as u64)
            .unwrap_or(0)
    };
    let roots = vd_roots(&mut read_at);
    if let Some(e) = failed.take() {
        return Err(e);
    }
    let mut out = Vec::new();
    let mut seen_files: HashSet<(u64, u64)> = HashSet::new();
    let mut cut = None;
    if roots.is_empty() {
        // A descriptor set that names no tree; an image without one has its
        // files in UDF alone.
        let unreadable = read_at(16 * SECTOR + 1, 5) == b"CD001";
        return Ok(StreamedTree {
            members: out,
            seen: seen_files,
            cut,
            unreadable,
        });
    }
    let mut unreadable = false;
    // Each queued dir carries the Joliet flag of the tree it belongs to.
    // A directory is walked once per tree, however many records name it: a
    // record can point back at its own extent.
    let mut queued: HashSet<(bool, u64)> = roots.iter().map(|&(j, lba, _)| (j, lba)).collect();
    // Popped from the end: the Joliet roots, which `vd_roots` puts first, are
    // walked first, and a file in both trees takes its long name.
    // The last flag says the directory is the root of a tree.
    let mut dirs: Vec<(bool, u64, u64, bool)> = roots
        .into_iter()
        .rev()
        .map(|(joliet, lba, len)| (joliet, lba, len, true))
        .collect();
    while let Some((joliet, lba, len, root)) = dirs.pop() {
        let mut records = 0usize;
        // A walk past the member limit ends, not quietly: the directories left
        // are not read. It ends while the files found before them still fit,
        // so that they are visited first.
        if let Err(hit) = budget.entries_fit((out.len() as u64).saturating_add(1)) {
            cut = Some(hit);
            break;
        }
        budget.count_entry()?;
        let start = lba.saturating_mul(SECTOR);
        let avail = total_len.saturating_sub(start);
        // What lies past the end of the image is in no byte of it; what the
        // buffer limit cuts off is left unread.
        if len.min(avail) > max_buffer && cut.is_none() {
            cut = Some(LimitHit::new(format!(
                "iso: a directory is over the {max_buffer}-byte buffer limit"
            )));
        }
        let read_len = len.min(avail).min(max_buffer) as usize;
        budget.charge_scan(read_len as u64)?;
        let dir = read_at(start, read_len);
        if let Some(e) = failed.take() {
            return Err(e);
        }
        let mut p = 0usize;
        while p < dir.len() {
            let rec_len = dir[p] as usize;
            if rec_len == 0 {
                let next = p
                    .checked_div(SECTOR as usize)
                    .unwrap_or(0)
                    .saturating_add(1)
                    .saturating_mul(SECTOR as usize);
                if next <= p {
                    break;
                }
                p = next;
                continue;
            }
            if rec_len < 33 || p.saturating_add(rec_len) > dir.len() {
                // Everything after a corrupt record is unreachable.
                out.push(Region::Unwalked(
                    format!("<iso-directory@lba{lba}-truncated>"),
                    "corrupt ISO directory record; remaining entries unreadable",
                ));
                break;
            }
            records = records.saturating_add(1);
            let rec = &dir[p..p.saturating_add(rec_len)];
            let child_lba = le32(rec, 2);
            let child_len = le32(rec, 10);
            let name_len = rec[32] as usize;
            let flags = rec[25];
            let is_self_or_parent = name_len == 1 && matches!(rec.get(33), Some(0) | Some(1));
            if is_self_or_parent {
                p = p.saturating_add(rec_len);
                continue;
            }
            if flags & 0x02 != 0 {
                if queued.insert((joliet, child_lba)) {
                    dirs.push((joliet, child_lba, child_len, false));
                }
            // A file is its extent and its length: two records at one start with
            // different lengths are two files, and the empty one must not take
            // the place of the other.
            } else if seen_files.insert((child_lba, child_len)) {
                let raw = rec
                    .get(33..33usize.saturating_add(name_len.min(rec_len.saturating_sub(33))))
                    .unwrap_or(&[]);
                let name = decode_name(raw, joliet);
                let fstart = child_lba.saturating_mul(SECTOR);
                let fend = fstart.saturating_add(child_len).min(total_len);
                if fend > fstart {
                    out.push(Region::Member(name, fstart, fend.saturating_sub(fstart)));
                }
            }
            p = p.saturating_add(rec_len);
        }
        unreadable |= root && records == 0;
    }
    Ok(StreamedTree {
        members: out,
        seen: seen_files,
        cut,
        unreadable,
    })
}

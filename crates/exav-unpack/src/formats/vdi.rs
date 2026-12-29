//! VirtualBox VDI: a header, a map with one entry per block, and the blocks.
//! Layout as the VirtualBox forum's "All about VDIs" describes it, checked
//! against images `qemu-img` writes.
//!
//! A differencing or undo image holds only what changed from a parent, so it is
//! reported and its blocks are not assembled.

// Every number here is the file's own.
#![deny(clippy::arithmetic_side_effects)]

use super::vdisk::{self, Layout, Map, VDisk, bytes_at, le32, le64};
use super::volumes::report;
use crate::source::ByteSource;
use crate::stream::Visit;
use crate::{Budget, LimitHit};

/// Whether `head` starts a VDI image: the text `<<< `, the signature at 64 and
/// a version 1.
pub(crate) fn is_vdi(head: &[u8]) -> bool {
    head.starts_with(b"<<< ")
        && head.get(64..68) == Some(&0xBEDA_107Fu32.to_le_bytes()[..])
        && head.get(70..72) == Some(&1u16.to_le_bytes()[..])
}

/// A block that reads as zeros: never written, or discarded.
const NO_BLOCK: u32 = 0xFFFF_FFFE;

struct Image<'a> {
    src: &'a dyn ByteSource,
    map: u64,
    data: u64,
    size: u64,
    block: u64,
    extra: u64,
}

impl Layout for Image<'_> {
    fn name(&self) -> &'static str {
        "vdi-disk"
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn unit(&self) -> u64 {
        self.block
    }

    fn map(&self, idx: u64) -> Map {
        let at = idx
            .checked_mul(4)
            .and_then(|o| self.map.checked_add(o))
            .and_then(|o| le32(self.src, o));
        let Some(entry) = at.filter(|&e| e < NO_BLOCK) else {
            return Map::Zero;
        };
        let start = self
            .block
            .checked_add(self.extra)
            .and_then(|step| step.checked_mul(entry.into()))
            .and_then(|o| o.checked_add(self.data))
            .and_then(|o| o.checked_add(self.extra));
        start.map_or(Map::Zero, |at| Map::plain(at, self.src.len() as u64))
    }
}

pub(crate) fn walk(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    if !bytes_at(src, 0, 72).is_some_and(|h| is_vdi(&h)) {
        return Ok(None);
    }
    let corrupt = |why: &str| LimitHit::corrupt(format!("VDI: {why}"));
    let short = || corrupt("the header is cut short");
    let kind = le32(src, 0x4C).ok_or_else(short)?;
    if !matches!(kind, 1 | 2) {
        return report(
            "vdi-disk",
            src.len() as u64,
            "VDI differencing or undo image: what it holds is a delta against a parent \
             image, so the disk was not examined",
            budget,
            visit,
        );
    }
    let image = Image {
        src,
        map: le32(src, 0x154).ok_or_else(short)?.into(),
        data: le32(src, 0x158).ok_or_else(short)?.into(),
        size: le64(src, 0x170).ok_or_else(short)?,
        block: le32(src, 0x178).ok_or_else(short)?.into(),
        extra: le32(src, 0x17C).ok_or_else(short)?.into(),
    };
    if image.block < vdisk::MIN_UNIT || image.size == 0 {
        return Err(corrupt("no disk, or blocks smaller than a sector"));
    }
    let allowance = budget.remaining_scan();
    vdisk::walk(VDisk::new(src, Box::new(image), allowance), budget, visit)
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use crate::{Budget, Format, Limits, detect, extract};

    /// A dynamic disk of two blocks of 512 bytes, stored in the other order.
    fn image() -> (Vec<u8>, Vec<u8>) {
        let disk: Vec<u8> = (0..1024u32).map(|i| (i % 251) as u8).collect();
        let mut out = vec![0u8; 0x400];
        let mut put = |at: usize, v: &[u8]| out[at..at + v.len()].copy_from_slice(v);
        put(0, b"<<< Oracle VM VirtualBox Disk Image >>>\n");
        for (at, word) in [
            (0x40, 0xBEDA_107Fu32),
            (0x44, 0x0001_0001),
            (0x4C, 1),
            (0x154, 0x200),
            (0x158, 0x400),
            (0x170, 1024),
            (0x178, 512),
            (0x200, 1),
            (0x204, 0),
        ] {
            put(at, &word.to_le_bytes());
        }
        out.extend_from_slice(&disk[512..]);
        out.extend_from_slice(&disk[..512]);
        (out, disk)
    }

    #[test]
    fn the_blocks_of_a_disk_are_put_back_in_order() {
        let (file, disk) = image();
        assert_eq!(detect(&file), Some(Format::Vdi));
        let got = extract(Format::Vdi, &file, &mut Budget::new(Limits::default())).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].data, disk);
    }

    /// A block the file ends inside gives the bytes that are there.
    #[test]
    fn the_start_of_a_cut_block_is_read() {
        let (file, disk) = image();
        let cut = &file[..file.len() - 100];
        let got = extract(Format::Vdi, &cut, &mut Budget::new(Limits::default())).unwrap();
        let want = [&disk[..412], &[0; 100], &disk[512..]].concat();
        assert_eq!(got[0].data, want);
    }

    #[test]
    fn blocks_smaller_than_a_sector_are_refused() {
        let (mut file, _) = image();
        file[0x178..0x17C].copy_from_slice(&1u32.to_le_bytes());
        let end = extract(Format::Vdi, &file, &mut Budget::new(Limits::default()));
        assert!(end.unwrap_err().is_corrupt());
    }
}

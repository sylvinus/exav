//! Android sparse images, as fastboot sends them: a header, then chunks that
//! are stored blocks, one word repeated, or blocks left unwritten (AOSP
//! `libsparse/sparse_format.h`, Apache-2.0).

// Every number here is the file's own.
#![deny(clippy::arithmetic_side_effects)]

use super::vdisk::{self, Health, Layout, Map, Unpacked, VDisk, bytes_at};
use crate::source::ByteSource;
use crate::stream::Visit;
use crate::{Budget, LimitHit};

const MAGIC: u32 = 0xED26_FF3A;
const RAW: u16 = 0xCAC1;
const FILL: u16 = 0xCAC2;
const DONT_CARE: u16 = 0xCAC3;
const CRC32: u16 = 0xCAC4;

/// Whether `head` starts a sparse image: the magic, major version 1, headers of
/// at least the sizes the format has and a block size that is a multiple of 4.
pub(crate) fn is_android_sparse(head: &[u8]) -> bool {
    header(head).is_some()
}

struct Header {
    file_header: u64,
    chunk_header: u64,
    block: u64,
    blocks: u64,
    chunks: u32,
}

fn header(d: &[u8]) -> Option<Header> {
    let h = d.get(..28)?;
    let u16_at = |at: usize| u16::from_le_bytes([h[at], h[at.wrapping_add(1)]]);
    let u32_at = |at: usize| {
        h.get(at..at.wrapping_add(4))
            .and_then(|b| b.first_chunk::<4>())
            .map_or(0, |b| u32::from_le_bytes(*b))
    };
    let out = Header {
        file_header: u16_at(8).into(),
        chunk_header: u16_at(10).into(),
        block: u32_at(12).into(),
        blocks: u32_at(16).into(),
        chunks: u32_at(20),
    };
    (u32_at(0) == MAGIC
        && u16_at(4) == 1
        && out.file_header >= 28
        && out.chunk_header >= 12
        && out.block != 0
        && out.block.is_multiple_of(4))
    .then_some(out)
}

/// Where the blocks from `first` on come from.
struct Chunk {
    first: u64,
    blocks: u64,
    from: From,
}

enum From {
    /// Stored, from this offset.
    Raw(u64),
    /// The four bytes at this offset, repeated.
    Fill(u64),
}

struct Image<'a> {
    src: &'a dyn ByteSource,
    block: u64,
    size: u64,
    /// In the order of the disk; blocks in none read as zeros.
    chunks: Vec<Chunk>,
    /// The chunks do not describe the whole image.
    broken: bool,
}

impl Layout for Image<'_> {
    fn name(&self) -> &'static str {
        "sparse-disk"
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn unit(&self) -> u64 {
        self.block
    }

    fn map(&self, idx: u64) -> Map {
        let after = self.chunks.partition_point(|c| c.first <= idx);
        let Some(chunk) = after.checked_sub(1).and_then(|i| self.chunks.get(i)) else {
            return Map::Zero;
        };
        let into = idx.saturating_sub(chunk.first);
        if into >= chunk.blocks {
            return Map::Zero;
        }
        match chunk.from {
            From::Raw(at) => {
                let at = into.saturating_mul(self.block).saturating_add(at);
                Map::plain(at, self.src.len() as u64)
            }
            From::Fill(at) => Map::Packed {
                at,
                stored: 4,
                cut: false,
            },
        }
    }

    fn unpack(&self, _idx: u64, at: u64, _stored: u64, _cut: bool, out: usize) -> Unpacked {
        match bytes_at(self.src, at, 4) {
            Some(word) => Unpacked {
                data: word.iter().copied().cycle().take(out).collect(),
                damaged: false,
            },
            None => Unpacked {
                data: Vec::new(),
                damaged: true,
            },
        }
    }

    fn reports(&self, _health: &Health) -> Vec<(u64, &'static str)> {
        if !self.broken {
            return Vec::new();
        }
        vec![(
            self.src.len() as u64,
            "Android sparse image cut short or with a bad chunk: the blocks past it were \
             not examined",
        )]
    }
}

/// The chunks of the image, and whether all of them are there.
fn chunks(
    src: &dyn ByteSource,
    h: &Header,
    budget: &mut Budget,
) -> Result<(Vec<Chunk>, bool), LimitHit> {
    let len = src.len() as u64;
    let (mut at, mut first) = (h.file_header, 0u64);
    let mut out = Vec::new();
    for _ in 0..h.chunks {
        let Some(head) = bytes_at(src, at, 12) else {
            return Ok((out, false));
        };
        let kind = u16::from_le_bytes([head[0], head[1]]);
        let word = |i: usize| {
            head.get(i..i.wrapping_add(4))
                .and_then(|b| b.first_chunk::<4>())
                .map_or(0, |b| u64::from(u32::from_le_bytes(*b)))
        };
        let (blocks, total) = (word(4), word(8));
        let Some(body) = total.checked_sub(h.chunk_header) else {
            return Ok((out, false));
        };
        let data = at.saturating_add(h.chunk_header);
        let from = match kind {
            RAW if body == blocks.saturating_mul(h.block) => Some(From::Raw(data)),
            FILL if body == 4 => Some(From::Fill(data)),
            DONT_CARE if body == 0 => None,
            CRC32 if body == 4 => None,
            _ => return Ok((out, false)),
        };
        // A fill of zeros is what an unwritten block reads as.
        let from = match from {
            Some(From::Fill(at)) if bytes_at(src, at, 4).is_some_and(|w| *w == [0; 4]) => None,
            other => other,
        };
        if let Some(from) = from {
            // Each chunk held costs memory; as many as the members allowed.
            budget.entries_fit(out.len() as u64)?;
            out.push(Chunk {
                first,
                blocks,
                from,
            });
        }
        if kind != CRC32 {
            first = first.saturating_add(blocks);
        }
        let Some(next) = at.checked_add(total) else {
            return Ok((out, false));
        };
        // The last stored chunk may run past the end of a cut file.
        if next > len {
            return Ok((out, false));
        }
        at = next;
    }
    Ok((out, first == h.blocks))
}

pub(crate) fn walk(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let Some(h) = bytes_at(src, 0, 28).and_then(|d| header(&d)) else {
        return Ok(None);
    };
    let (chunks, whole) = chunks(src, &h, budget)?;
    let size = h.blocks.saturating_mul(h.block);
    // A unit is a block, which a fill decodes into the cache.
    if h.block > vdisk::max_packed_unit(budget.object_cache_bytes()) {
        return Err(LimitHit::new(format!(
            "Android sparse image: a block of {} bytes is over what the buffer limit \
             (--max-object-bytes) lets the cache hold",
            h.block
        )));
    }
    if h.block < vdisk::MIN_UNIT {
        return Err(LimitHit::corrupt(format!(
            "Android sparse image: a block of {} bytes is less than a sector",
            h.block
        )));
    }
    if size == 0 {
        return match whole {
            true => Ok(None),
            false => Err(LimitHit::corrupt(
                "Android sparse image: the header says it has no blocks, the chunks have some"
                    .into(),
            )),
        };
    }
    let image = Image {
        src,
        block: h.block,
        size,
        chunks,
        broken: !whole,
    };
    let allowance = budget.remaining_scan();
    vdisk::walk(VDisk::new(src, Box::new(image), allowance), budget, visit)
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use crate::{Format, Limits, detect, extract};

    /// An image of blocks of `block` bytes holding `chunks` (kind, blocks,
    /// data) of `blocks` blocks in all.
    fn image(block: u32, blocks: u32, chunks: &[(u16, u32, &[u8])]) -> Vec<u8> {
        let mut out = MAGIC.to_le_bytes().to_vec();
        for half in [1u16, 0, 28, 12] {
            out.extend_from_slice(&half.to_le_bytes());
        }
        for word in [block, blocks, chunks.len() as u32, 0] {
            out.extend_from_slice(&word.to_le_bytes());
        }
        for &(kind, blocks, data) in chunks {
            out.extend_from_slice(&kind.to_le_bytes());
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(&blocks.to_le_bytes());
            out.extend_from_slice(&(12 + data.len() as u32).to_le_bytes());
            out.extend_from_slice(data);
        }
        out
    }

    #[test]
    fn the_chunks_make_the_image() {
        let (first, last) = (b"sparse i".repeat(64), b"mage end".repeat(64));
        let file = image(
            512,
            5,
            &[
                (RAW, 1, &first),
                (FILL, 2, b"abcd"),
                (DONT_CARE, 1, b""),
                (RAW, 1, &last),
            ],
        );
        assert_eq!(detect(&file), Some(Format::AndroidSparse));
        let got = |file: &[u8]| {
            extract(
                Format::AndroidSparse,
                &file,
                &mut Budget::new(Limits::default()),
            )
            .unwrap()
        };
        let whole = got(&file);
        assert_eq!(whole.len(), 1);
        let want = [first, b"abcd".repeat(256), vec![0; 512], last].concat();
        assert_eq!(whole[0].data, want);
        // Cut inside its last chunk: said, and what is there handed over.
        let cut = got(&file[..file.len() - 4]);
        assert!(cut.iter().any(|e| e.unsupported.is_some()), "{cut:?}");
        let there = [&want[..want.len() - 4], &[0; 4]].concat();
        assert!(cut.iter().any(|e| e.data == there));
    }

    /// An image that says it has no blocks and has some is not an empty one,
    /// and blocks smaller than a sector are not read.
    #[test]
    fn an_image_with_no_blocks_or_tiny_ones_is_said() {
        for file in [
            image(512, 0, &[(RAW, 1, &[b'x'; 512])]),
            image(4, 1 << 30, &[(FILL, 1 << 30, b"abcd")]),
        ] {
            let end = extract(
                Format::AndroidSparse,
                &file,
                &mut Budget::new(Limits::default()),
            );
            assert!(end.unwrap_err().is_corrupt());
        }
    }
}

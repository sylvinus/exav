//! 7z header parsing: signature header, streams info, folders, files, stream map.

use super::parse::*;
use crate::LimitHit;

/// The most coders a folder may chain.
const MAX_CODERS: usize = 64;

// ─── Data structures ───────────────────────────────────────────────────────

pub(super) struct Coder {
    pub method_id: Vec<u8>,
    pub num_in_streams: u64,
    pub num_out_streams: u64,
    pub properties: Vec<u8>,
}

pub(super) struct BindPair {
    pub in_index: u64,
    pub out_index: u64,
}

pub(super) struct Block {
    pub coders: Vec<Coder>,
    pub bind_pairs: Vec<BindPair>,
    pub packed_streams: Vec<i64>,
    pub unpack_sizes: Vec<u64>,
    pub num_unpack_sub_streams: usize,
    pub has_crc: bool,
    pub crc: u32,
}

pub(super) struct FileEntry {
    pub name: String,
    pub has_stream: bool,
    pub is_directory: bool,
    pub size: u64,
    pub has_crc: bool,
    pub crc: u32,
}

pub(super) struct StreamMap {
    pub block_first_pack_stream: Vec<usize>,
    pub pack_stream_offsets: Vec<u64>,
    pub block_first_file: Vec<usize>,
    pub file_block: Vec<Option<usize>>,
}

pub(super) struct Archive {
    pub pack_pos: u64,
    pub pack_sizes: Vec<u64>,
    pub blocks: Vec<Block>,
    pub files: Vec<FileEntry>,
    pub stream_map: StreamMap,
}

// ─── Public entry point ────────────────────────────────────────────────────

/// [`parse_archive_with`] with a scan of its own (the one that reads only this
/// archive).
#[cfg(test)]
pub(super) fn parse_archive(data: &[u8], passwords: &[String]) -> Result<Archive, LimitHit> {
    parse_archive_with(
        &data,
        passwords,
        &crate::kdf::Kdf::default(),
        &mut crate::Budget::new(crate::Limits::default()),
    )
}

/// Where the 7z archive that `src` starts with ends, counted from its start:
/// after its header, which its signature header places. `None` when it is not
/// within `src`.
pub(crate) fn archive_len(src: &dyn crate::source::ByteSource) -> Option<u64> {
    let head = src.window(0, 32);
    let data: &[u8] = &head;
    if data.len() < 32 || data[0..6] != SIGNATURE {
        return None;
    }
    let offset = u64::from_le_bytes(data[12..20].try_into().ok()?);
    let size = u64::from_le_bytes(data[20..28].try_into().ok()?);
    let end = SIGNATURE_HEADER_SIZE
        .checked_add(offset)?
        .checked_add(size)?;
    (end <= src.len() as u64).then_some(end)
}

/// The archive's structure, its encrypted header opened with the first of
/// `passwords` that does it (one whose header has the folder's CRC before one
/// that only parses); the derivations count against `kdf`, the scan's.
/// Only the signature header, the header and the packed header are read from
/// `src`, and the header is held up to `max_buffer_bytes` of `budget`'s
/// limits. What an encoded header decodes to is charged to the scan as it is
/// decoded, whichever password it is decoded with.
pub(super) fn parse_archive_with(
    src: &dyn crate::source::ByteSource,
    passwords: &[String],
    kdf: &crate::kdf::Kdf,
    budget: &mut crate::Budget,
) -> Result<Archive, LimitHit> {
    let max_buffer = budget.limits.max_buffer_bytes;
    let head = src.window(0, 32);
    let data: &[u8] = &head;
    if data.len() < 32 {
        return Err(LimitHit::corrupt("7z: file too small".into()));
    }

    if data[0..6] != SIGNATURE {
        return Err(LimitHit::corrupt("7z: invalid signature".into()));
    }

    let version_major = data[6];
    let version_minor = data[7];
    if version_major != 0 {
        return Err(LimitHit::corrupt(format!(
            "7z: unsupported version {version_major}.{version_minor}"
        )));
    }

    let next_header_offset = u64::from_le_bytes(data[12..20].try_into().unwrap());
    let next_header_size = u64::from_le_bytes(data[20..28].try_into().unwrap());

    let nh_start = SIGNATURE_HEADER_SIZE
        .checked_add(next_header_offset)
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| LimitHit::corrupt("7z: next header offset overflow".into()))?;
    let nh_end = usize::try_from(next_header_size)
        .ok()
        .and_then(|n| nh_start.checked_add(n))
        .ok_or_else(|| LimitHit::corrupt("7z: next header offset overflow".into()))?;
    if nh_end > src.len() {
        return Err(LimitHit::corrupt(
            "7z: next header extends past end of file".into(),
        ));
    }
    // The header is parsed from memory, whole.
    if next_header_size > max_buffer {
        return Err(LimitHit::new(format!(
            "7z header is {next_header_size} bytes, over the {max_buffer}-byte buffer limit"
        )));
    }

    // An archive of nothing is the signature header alone.
    if next_header_size == 0 {
        return Ok(Archive {
            pack_pos: 0,
            pack_sizes: Vec::new(),
            blocks: Vec::new(),
            files: Vec::new(),
            stream_map: calculate_stream_map(&[], &[], &[]),
        });
    }

    let nh_bytes = src.window(nh_start, nh_end.saturating_sub(nh_start));
    if nh_bytes.len() != nh_end.saturating_sub(nh_start) {
        return Err(LimitHit::corrupt(
            "7z: next header could not be read".into(),
        ));
    }
    let nh: &[u8] = &nh_bytes;
    let mut nr = SevenZReader::new(nh);

    let first_nid = nr.read_nid()?;

    let streams_data = match first_nid {
        NID_ENCODED_HEADER => {
            let streams_info = parse_streams_info(&mut nr)?;
            let uses_aes = streams_info
                .blocks
                .first()
                .map(|b| {
                    b.coders
                        .iter()
                        .any(|c| c.method_id.as_slice() == super::parse::ID_AES)
                })
                .unwrap_or(false);
            if uses_aes && !passwords.is_empty() {
                // Encrypted header (`-mhe=on`).
                open_header(passwords, streams_info.blocks.first(), max_buffer, |word| {
                    let pass = crate::kdf::Pass { word, kdf };
                    decompress_encoded_header(src, &streams_info, Some(pass), budget)
                })?
            } else {
                // No password (or no AES): a `-mhe` header without a password
                // surfaces as unsupported via the AES coder, never a silent clean.
                decompress_encoded_header(src, &streams_info, None, budget)?
            }
        }
        NID_HEADER => nh.to_vec(),
        _ => {
            return Err(LimitHit::corrupt(format!(
                "7z: unexpected NID {first_nid:#04x} at start of next header"
            )));
        }
    };

    parse_header(&streams_data, max_buffer)
}

// ─── Streams info parsing ──────────────────────────────────────────────────

struct StreamsInfo {
    pack_pos: u64,
    pack_sizes: Vec<u64>,
    blocks: Vec<Block>,
    sub_streams_info: Option<SubStreamsInfo>,
}

struct SubStreamsInfo {
    unpack_sizes: Vec<u64>,
    has_crc: Vec<bool>,
    crcs: Vec<u32>,
}

impl SubStreamsInfo {
    /// One sub-stream for each of `blocks`, as an archive that has no
    /// sub-streams info means: the size and the CRC of the folder.
    fn of_folders(blocks: &[Block]) -> Self {
        SubStreamsInfo {
            unpack_sizes: blocks.iter().map(folder_out_size).collect(),
            has_crc: blocks.iter().map(|b| b.has_crc).collect(),
            crcs: blocks.iter().map(|b| b.crc).collect(),
        }
    }
}

fn parse_streams_info(r: &mut SevenZReader) -> Result<StreamsInfo, LimitHit> {
    let mut pack_pos = 0u64;
    let mut pack_sizes = Vec::new();
    let mut blocks = Vec::new();
    let mut sub_streams_info = None;

    loop {
        let nid = r.read_nid()?;
        match nid {
            NID_END => break,
            NID_PACK_INFO => {
                let info = parse_pack_info(r)?;
                pack_pos = info.0;
                pack_sizes = info.1;
            }
            NID_UNPACK_INFO => {
                blocks = parse_unpack_info(r)?;
            }
            NID_SUB_STREAMS_INFO => {
                sub_streams_info = Some(parse_sub_streams_info(r, &mut blocks)?);
            }
            NID_ADDITIONAL_STREAMS_INFO => {
                // An encoded header chain, whose length is only knowable by
                // decoding it. There is no way to step over it, so continuing
                // would leave the reader misaligned and every field after this
                // point would be read from the wrong offset, which does not
                // announce itself, and can end as a short member list rather
                // than an error.
                //
                // Reporting is the safer half of that trade: an archive using
                // this comes back `Unscannable`, which says "nobody looked
                // inside", where a misaligned parse can say "looked, found
                // nothing".
                return Err(LimitHit::corrupt(
                    "7z: additional-streams info (encoded header chain) is not decoded".into(),
                ));
            }
            _ => {
                return Err(LimitHit::corrupt(format!(
                    "7z: unexpected NID {nid:#04x} in streams info"
                )));
            }
        }
    }

    // With no sub-streams info each folder is one sub-stream, of the folder's
    // size and with its CRC.
    let sub_streams_info = sub_streams_info.unwrap_or_else(|| SubStreamsInfo::of_folders(&blocks));
    // The CRC of a folder with one sub-stream may be recorded there instead.
    let mut first = 0usize;
    for block in &mut blocks {
        if block.num_unpack_sub_streams == 1
            && !block.has_crc
            && sub_streams_info.has_crc.get(first) == Some(&true)
        {
            block.has_crc = true;
            block.crc = sub_streams_info.crcs[first];
        }
        first = first.saturating_add(block.num_unpack_sub_streams);
    }

    Ok(StreamsInfo {
        pack_pos,
        pack_sizes,
        blocks,
        sub_streams_info: Some(sub_streams_info),
    })
}

fn parse_pack_info(r: &mut SevenZReader) -> Result<(u64, Vec<u64>), LimitHit> {
    let pack_pos = read_var_u64(r)?;
    let num_pack_streams = read_var_usize(r)?;

    let mut pack_sizes = Vec::with_capacity(num_pack_streams.min(r.remaining()));

    loop {
        let nid = r.read_nid()?;
        match nid {
            NID_END => break,
            NID_SIZE => {
                for _ in 0..num_pack_streams {
                    pack_sizes.push(read_var_u64(r)?);
                }
            }
            NID_CRC => {
                let _all_defined = r.read_byte()?;
                for _ in 0..num_pack_streams {
                    let _crc = r.read_u32()?;
                }
            }
            _ => {
                return Err(LimitHit::corrupt(format!(
                    "7z: unexpected NID {nid:#04x} in pack info"
                )));
            }
        }
    }

    Ok((pack_pos, pack_sizes))
}

fn parse_unpack_info(r: &mut SevenZReader) -> Result<Vec<Block>, LimitHit> {
    let nid = r.read_nid()?;
    if nid != NID_FOLDER {
        return Err(LimitHit::corrupt(format!(
            "7z: expected NID_FOLDER in unpack info, got {nid:#04x}"
        )));
    }

    let num_blocks = read_var_usize(r)?;
    let _external = r.read_byte()?;

    let mut blocks = Vec::with_capacity(num_blocks.min(r.remaining()));
    for _ in 0..num_blocks {
        blocks.push(read_block(r)?);
    }

    loop {
        let nid = r.read_nid()?;
        match nid {
            NID_END => break,
            NID_CODERS_UNPACK_SIZE => {
                for block in &mut blocks {
                    let num_out = block
                        .coders
                        .iter()
                        .map(|c| c.num_out_streams as usize)
                        .sum::<usize>();
                    block.unpack_sizes = Vec::with_capacity(num_out.min(r.remaining()));
                    for _ in 0..num_out {
                        block.unpack_sizes.push(read_var_u64(r)?);
                    }
                }
            }
            NID_CRC => {
                let crcs_defined = BitSet::read_all_or_bits(r, num_blocks)?;
                for (i, block) in blocks.iter_mut().enumerate() {
                    if crcs_defined.get(i) {
                        block.has_crc = true;
                        block.crc = r.read_u32()?;
                    }
                }
            }
            _ => {
                return Err(LimitHit::corrupt(format!(
                    "7z: unexpected NID {nid:#04x} in unpack info"
                )));
            }
        }
    }

    Ok(blocks)
}

fn read_block(r: &mut SevenZReader) -> Result<Block, LimitHit> {
    let num_coders = read_var_usize(r)?;
    // Decoding a folder recurses once per coder along its chain, and a real
    // folder has a handful (a filter, a compressor, perhaps a cipher).
    if num_coders > MAX_CODERS {
        return Err(LimitHit::corrupt("7z: too many coders in a folder".into()));
    }
    let mut coders = Vec::with_capacity(num_coders.min(r.remaining()));
    let mut total_in_streams: u64 = 0;
    let mut total_out_streams: u64 = 0;

    for _ in 0..num_coders {
        let bits = r.read_byte()?;
        let id_size = (bits & 0x0F) as usize;
        let is_simple = bits & 0x10 == 0;
        let has_attributes = bits & 0x20 != 0;
        let _more_methods = bits & 0x80 != 0;

        let method_id = r.read_bytes(id_size)?.to_vec();

        let (num_in, num_out) = if is_simple {
            (1u64, 1u64)
        } else {
            let ni = read_var_u64(r)?;
            let no = read_var_u64(r)?;
            (ni, no)
        };

        let properties = if has_attributes {
            let prop_size = read_var_usize(r)?;
            r.read_bytes(prop_size)?.to_vec()
        } else {
            Vec::new()
        };

        // A real 7z coder has a small, fixed number of in/out streams (at most
        // ~4, e.g. BCJ2). Reject absurd fuzzer-supplied counts: without this the
        // `total_*_streams` accumulation overflows `u64` (a panic under
        // overflow-checks) and the bind-pair / unpack-size allocations that use
        // the totals blow up.
        const MAX_CODER_STREAMS: u64 = 64;
        if num_in > MAX_CODER_STREAMS || num_out > MAX_CODER_STREAMS {
            return Err(LimitHit::corrupt("7z: coder stream count too large".into()));
        }
        total_in_streams += num_in;
        total_out_streams += num_out;

        coders.push(Coder {
            method_id,
            num_in_streams: num_in,
            num_out_streams: num_out,
            properties,
        });
    }

    let num_bind_pairs = (total_out_streams as usize)
        .saturating_sub(1)
        .min(num_coders);
    let mut bind_pairs = Vec::with_capacity(num_bind_pairs.min(r.remaining()));
    for _ in 0..num_bind_pairs {
        let in_index = read_var_u64(r)?;
        let out_index = read_var_u64(r)?;
        bind_pairs.push(BindPair {
            in_index,
            out_index,
        });
    }

    let num_packed_streams = (total_in_streams as usize).saturating_sub(num_bind_pairs);
    let packed_streams = if num_packed_streams == 1 {
        // `total_in_streams` is `MAX_CODER_STREAMS * num_coders`, i.e. up to ~64×
        // the input; bound the scratch allocation by the bytes left. A legitimate
        // folder has a tiny stream count so this never clamps real input, and the
        // `bp.in_index` bounds check below rejects any index past the clamp.
        let used_len = (total_in_streams as usize).min(r.remaining());
        let mut used = vec![false; used_len];
        for bp in &bind_pairs {
            // `in_index` is read from the input; reject an out-of-range value
            // rather than panic (fuzz-found: index underflow → OOB index).
            let i = bp.in_index as usize;
            if i >= used.len() {
                return Err(LimitHit::corrupt(
                    "7z: bind-pair in_index out of range".into(),
                ));
            }
            used[i] = true;
        }
        let idx = used.iter().position(|&u| !u).unwrap_or(0) as i64;
        vec![idx]
    } else {
        let mut ps = Vec::with_capacity(num_packed_streams.min(r.remaining()));
        for _ in 0..num_packed_streams {
            ps.push(read_var_u64(r)? as i64);
        }
        ps
    };

    Ok(Block {
        coders,
        bind_pairs,
        packed_streams,
        unpack_sizes: Vec::new(),
        num_unpack_sub_streams: 1,
        has_crc: false,
        crc: 0,
    })
}

fn parse_sub_streams_info(
    r: &mut SevenZReader,
    blocks: &mut [Block],
) -> Result<SubStreamsInfo, LimitHit> {
    let mut total_sub_streams: usize = blocks.iter().map(|b| b.num_unpack_sub_streams).sum();
    let mut unpack_sizes = vec![0u64; total_sub_streams];
    let mut has_crc = vec![false; total_sub_streams];
    let mut crcs = vec![0u32; total_sub_streams];

    // Read NID_NUM_UNPACK_STREAM first
    let mut nid = r.read_nid()?;
    if nid == NID_NUM_UNPACK_STREAM {
        total_sub_streams = 0;
        // `num_streams` is an attacker-controlled var-int. Without a bound the
        // running `total_sub_streams` accumulation overflows `usize` (a panic
        // under overflow-checks) and the `resize` calls below try to allocate an
        // astronomical number of elements (capacity-overflow / OOM abort, not
        // caught by the panic boundary). Every declared sub-stream ultimately
        // consumes header bytes (a size and/or CRC), so cap the total at the
        // bytes left to parse; the per-block value is clamped to whatever budget
        // remains so the stored `num_unpack_sub_streams` stays consistent with
        // the vector lengths used everywhere downstream.
        let cap = r.remaining();
        for block in blocks.iter_mut() {
            let num_streams = read_var_usize(r)?.min(cap.saturating_sub(total_sub_streams));
            block.num_unpack_sub_streams = num_streams;
            total_sub_streams += num_streams;
        }
        unpack_sizes.resize(total_sub_streams, 0);
        has_crc.resize(total_sub_streams, false);
        crcs.resize(total_sub_streams, 0);
        nid = r.read_nid()?;
    }

    // Read NID_SIZE: N-1 sizes per block (last is derived)
    let mut next_unpack_stream = 0usize;
    // The first sub-stream of each folder of several that has no sizes.
    let mut whole_folders: Vec<usize> = Vec::new();
    if nid == NID_SIZE {
        for block in blocks.iter() {
            if block.num_unpack_sub_streams == 0 {
                continue;
            }
            let mut sum: u64 = 0;
            for _ in 0..block.num_unpack_sub_streams - 1 {
                if next_unpack_stream < unpack_sizes.len() {
                    let size = read_var_u64(r)?;
                    unpack_sizes[next_unpack_stream] = size;
                    // `size` is an attacker-controlled var-int; a bare `+=` of two
                    // near-`u64::MAX` sizes overflows (panic under overflow-checks).
                    sum = sum.saturating_add(size);
                }
                next_unpack_stream += 1;
            }
            // Last size = folder output size - sum of the N-1 explicit sizes.
            let block_total: u64 = folder_out_size(block);
            if next_unpack_stream < unpack_sizes.len() {
                unpack_sizes[next_unpack_stream] = block_total.saturating_sub(sum);
            }
            next_unpack_stream += 1;
        }
        nid = r.read_nid()?;
    } else {
        // No NID_SIZE: a folder of one sub-stream gives it the folder's size, a
        // folder of none has no size to give, and one of several cannot say
        // where they end. 7-Zip refuses it; what the folder decodes to is
        // scanned: the first of its files has it whole, with no checksum (the
        // digests are of the sub-streams), and the others have nothing.
        for block in blocks.iter() {
            let n = block.num_unpack_sub_streams;
            if n > 0 && next_unpack_stream < unpack_sizes.len() {
                unpack_sizes[next_unpack_stream] = folder_out_size(block);
            }
            if n > 1 {
                whole_folders.push(next_unpack_stream);
            }
            next_unpack_stream += n;
        }
    }

    // Read NID_CRC if present
    // num_digests = sub-streams in blocks with >1 sub-stream or no folder CRC
    let mut num_digests = 0usize;
    for block in blocks.iter() {
        if block.num_unpack_sub_streams != 1 || !block.has_crc {
            num_digests += block.num_unpack_sub_streams;
        }
    }

    if nid == NID_CRC {
        let crc_defined = BitSet::read_all_or_bits(r, num_digests)?;
        let mut missing_crcs = vec![0u32; num_digests];
        for (i, crc) in missing_crcs.iter_mut().enumerate() {
            if crc_defined.get(i) {
                *crc = r.read_u32()?;
            }
        }

        // Map CRCs back to sub-streams
        let mut next_crc = 0usize;
        let mut next_missing_crc = 0usize;
        for block in blocks.iter() {
            if block.num_unpack_sub_streams == 1 && block.has_crc {
                // Use folder CRC
                if next_crc < has_crc.len() {
                    has_crc[next_crc] = true;
                    crcs[next_crc] = block.crc;
                }
                next_crc += 1;
            } else {
                for _ in 0..block.num_unpack_sub_streams {
                    if next_crc < has_crc.len() {
                        if next_missing_crc < num_digests && crc_defined.get(next_missing_crc) {
                            has_crc[next_crc] = true;
                        }
                        if next_missing_crc < num_digests {
                            crcs[next_crc] = missing_crcs[next_missing_crc];
                        }
                    }
                    next_crc += 1;
                    next_missing_crc += 1;
                }
            }
        }
        nid = r.read_nid()?;
    }

    if nid != NID_END {
        return Err(LimitHit::corrupt(format!(
            "7z: expected NID_END in sub-streams info, got {nid:#04x}"
        )));
    }

    for first in whole_folders {
        if let Some(has) = has_crc.get_mut(first) {
            *has = false;
        }
    }

    Ok(SubStreamsInfo {
        unpack_sizes,
        has_crc,
        crcs,
    })
}

// ─── Files info parsing ────────────────────────────────────────────────────

fn parse_files_info(
    r: &mut SevenZReader,
    blocks: &[Block],
    sub_streams_info: &Option<SubStreamsInfo>,
    max_buffer: u64,
) -> Result<Vec<FileEntry>, LimitHit> {
    // Bound by the bytes left in the header: every file consumes at least some
    // header bytes (name table / bit vectors), so a count larger than that is
    // malformed. Without this the `collect()` and `BitSet::new` below try to
    // pre-allocate an astronomical count and hit `capacity overflow`.
    let num_files = read_var_usize(r)?.min(r.remaining());
    // A small archive can declare millions of files: what is kept of them is
    // held like any buffer.
    if (num_files as u64).saturating_mul(size_of::<FileEntry>() as u64) > max_buffer {
        return Err(LimitHit::new(format!(
            "7z header declares {num_files} files, too many to hold in the \
             {max_buffer}-byte buffer limit (--max-object-bytes)"
        )));
    }
    let mut files: Vec<FileEntry> = (0..num_files)
        .map(|_| FileEntry {
            name: String::new(),
            has_stream: false,
            is_directory: false,
            size: 0,
            has_crc: false,
            crc: 0,
        })
        .collect();

    let mut empty_streams = BitSet::new(num_files);
    let mut empty_files = BitSet::new(num_files);
    let mut num_empty = 0usize;

    loop {
        let prop_type = r.read_nid()?;
        if prop_type == NID_END {
            break;
        }
        let _prop_size = read_var_u64(r)?;
        let prop_start = r.pos;

        match prop_type {
            NID_EMPTY_STREAM => {
                empty_streams = BitSet::read_bits(r, num_files, BitSet::new(num_files))?;
                // EmptyFile and Anti have one bit per entry that has no
                // stream, not one per entry.
                num_empty = (0..num_files).filter(|&i| empty_streams.get(i)).count();
            }
            NID_EMPTY_FILE => {
                empty_files = BitSet::read_bits(r, num_empty, BitSet::new(num_empty))?;
            }
            NID_ANTI => {
                let _ = BitSet::read_bits(r, num_empty, BitSet::new(num_empty))?;
            }
            NID_NAME => {
                let external = r.read_byte()?;
                if external != 0 {
                    return Err(LimitHit::corrupt(
                        "7z: NID_NAME external != 0 not supported".into(),
                    ));
                }
                let name_bytes_size = (_prop_size as usize).saturating_sub(1);
                if name_bytes_size & 1 != 0 {
                    return Err(LimitHit::corrupt(
                        "7z: file names length is not even".into(),
                    ));
                }
                let name_data = r.read_bytes(name_bytes_size)?;
                // Parse UTF-16LE null-terminated strings, one per file
                let mut names = Vec::new();
                let mut i = 0;
                while i + 2 <= name_data.len() {
                    let mut code_units = Vec::new();
                    while i + 2 <= name_data.len() {
                        let cu = u16::from_le_bytes([name_data[i], name_data[i + 1]]);
                        i += 2;
                        if cu == 0 {
                            break;
                        }
                        code_units.push(cu);
                    }
                    names.push(String::from_utf16_lossy(&code_units));
                }
                for (idx, name) in names.into_iter().enumerate() {
                    if idx < num_files {
                        files[idx].name = name;
                    }
                }
            }
            NID_C_TIME | NID_A_TIME | NID_M_TIME => {
                let times_defined = BitSet::read_all_or_bits(r, num_files)?;
                let _external = r.read_byte()?;
                for i in 0..num_files {
                    if times_defined.get(i) {
                        let _ = r.read_u64()?;
                    }
                }
            }
            NID_WIN_ATTRIBUTES => {
                let attrs_defined = BitSet::read_all_or_bits(r, num_files)?;
                let _external = r.read_byte()?;
                for i in 0..num_files {
                    if attrs_defined.get(i) {
                        let _ = r.read_u32()?;
                    }
                }
            }
            _ => {
                // Skip unknown property
                let _ = r.read_bytes(_prop_size as usize)?;
            }
        }
        // A property ends where its size says, whatever was read of it.
        if let Some(end) = prop_start
            .checked_add(_prop_size as usize)
            .filter(|&e| e <= r.data.len())
        {
            r.pos = end;
        }
    }

    // Post-process: determine has_stream / is_directory for each file
    let mut non_empty_counter = 0usize;
    let mut empty_counter = 0usize;

    let total_unpack_sub_streams: usize = blocks.iter().map(|b| b.num_unpack_sub_streams).sum();

    for (i, file) in files.iter_mut().enumerate().take(num_files) {
        if !empty_streams.get(i) {
            file.has_stream = true;
            file.is_directory = false;

            if non_empty_counter < total_unpack_sub_streams {
                file.size = sub_streams_info
                    .as_ref()
                    .and_then(|ssi| ssi.unpack_sizes.get(non_empty_counter).copied())
                    .unwrap_or(0);
                file.has_crc = sub_streams_info
                    .as_ref()
                    .and_then(|ssi| ssi.has_crc.get(non_empty_counter).copied())
                    .unwrap_or(false);
                file.crc = sub_streams_info
                    .as_ref()
                    .and_then(|ssi| ssi.crcs.get(non_empty_counter).copied())
                    .unwrap_or(0);
            }
            non_empty_counter += 1;
        } else {
            file.has_stream = false;
            file.is_directory = !empty_files.get(empty_counter);
            empty_counter += 1;
            file.size = 0;
        }
    }

    Ok(files)
}

// ─── Stream map ────────────────────────────────────────────────────────────

fn calculate_stream_map(blocks: &[Block], files: &[FileEntry], pack_sizes: &[u64]) -> StreamMap {
    let num_blocks = blocks.len();
    let num_files = files.len();

    let mut block_first_pack_stream = Vec::with_capacity(num_blocks);
    let mut cumulative = 0usize;
    for block in blocks {
        block_first_pack_stream.push(cumulative);
        cumulative += block.packed_streams.len();
    }

    let mut pack_stream_offsets = Vec::with_capacity(pack_sizes.len());
    let mut offset = 0u64;
    for &size in pack_sizes {
        pack_stream_offsets.push(offset);
        // `size` is an attacker-controlled var-int; a bare `+=` overflows `u64`
        // (panic under overflow-checks) once the running offset gets large.
        offset = offset.saturating_add(size);
    }

    let mut block_first_file = vec![0usize; num_blocks];
    let mut file_block = vec![None::<usize>; num_files];

    let mut current_block = 0usize;
    let mut sub_stream_in_block = 0usize;

    for (file_idx, file) in files.iter().enumerate() {
        if !file.has_stream {
            continue;
        }
        // A folder with no sub-stream holds no file.
        while current_block < num_blocks && blocks[current_block].num_unpack_sub_streams == 0 {
            current_block += 1;
        }
        if current_block < num_blocks {
            if sub_stream_in_block == 0 {
                block_first_file[current_block] = file_idx;
            }
            file_block[file_idx] = Some(current_block);
            sub_stream_in_block += 1;
            if sub_stream_in_block >= blocks[current_block].num_unpack_sub_streams {
                current_block += 1;
                sub_stream_in_block = 0;
            }
        }
    }

    StreamMap {
        block_first_pack_stream,
        pack_stream_offsets,
        block_first_file,
        file_block,
    }
}

// ─── Decompress encoded header ─────────────────────────────────────────────

/// The header of an encrypted archive, as `decode` gives it for each of the
/// candidate `passwords`: the correct one yields bytes that parse as a 7z
/// header. A wrong one can parse too, so when `folder` (the folder of the
/// encoded header) has a CRC, the first candidate whose header has it wins
/// over the first that merely parses, which is the choice when none does. The
/// CRC only chooses among passwords.
fn open_header(
    passwords: &[String],
    folder: Option<&Block>,
    max_buffer: u64,
    mut decode: impl FnMut(&str) -> Result<Vec<u8>, LimitHit>,
) -> Result<Vec<u8>, LimitHit> {
    let mut first_parsed = None;
    for pw in passwords {
        match decode(pw) {
            Ok(bytes) if parse_header(&bytes, max_buffer).is_ok() => {
                if !folder.is_some_and(|b| refuses_folder_crc(b, &bytes)) {
                    return Ok(bytes);
                }
                first_parsed.get_or_insert(bytes);
            }
            // The scan limit ends the search, as it ends any read.
            Err(hit) if hit.kind == crate::LimitKind::MaxScanSize => return Err(hit),
            _ => {}
        }
    }
    first_parsed
        .ok_or_else(|| LimitHit::corrupt("7z: encrypted header (no password matched)".into()))
}

/// Whether `block` (the folder of an encoded header) declares a CRC that
/// `decoded`, what the folder decoded to, does not have. An AES coder alone
/// leaves padding after the header, which the folder's size cuts off.
fn refuses_folder_crc(block: &Block, decoded: &[u8]) -> bool {
    block.has_crc
        && !usize::try_from(folder_out_size(block))
            .ok()
            .and_then(|n| decoded.get(..n))
            .is_some_and(|header| crc32fast::hash(header) == block.crc)
}

fn decompress_encoded_header(
    src: &dyn crate::source::ByteSource,
    streams_info: &StreamsInfo,
    password: Option<crate::kdf::Pass<'_>>,
    budget: &mut crate::Budget,
) -> Result<Vec<u8>, LimitHit> {
    if streams_info.blocks.is_empty() {
        return Err(LimitHit::corrupt("7z: encoded header has no blocks".into()));
    }

    let block = &streams_info.blocks[0];
    if block.packed_streams.is_empty() {
        return Err(LimitHit::corrupt(
            "7z: encoded header block has no packed streams".into(),
        ));
    }

    let pack_idx = block.packed_streams[0] as usize;
    if pack_idx >= streams_info.pack_sizes.len() {
        return Err(LimitHit::corrupt("7z: invalid pack stream index".into()));
    }

    // Compute pack_stream_offsets on the fly from pack_sizes. All of pack_pos /
    // pack_sizes are attacker-controlled var-ints, so every add below must be
    // overflow-safe (a bare `+` panics under overflow-checks); a value that
    // overflows can only point past the file, which we reject anyway.
    let pack_stream_offset = streams_info.pack_sizes[..pack_idx]
        .iter()
        .fold(0u64, |sum, &size| sum.saturating_add(size));

    let pack_offset = SIGNATURE_HEADER_SIZE
        .checked_add(streams_info.pack_pos)
        .and_then(|v| v.checked_add(pack_stream_offset))
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| LimitHit::corrupt("7z: pack stream offset overflow".into()))?;
    let pack_end = usize::try_from(streams_info.pack_sizes[pack_idx])
        .ok()
        .and_then(|n| pack_offset.checked_add(n))
        .filter(|&e| e <= src.len())
        .ok_or_else(|| LimitHit::corrupt("7z: pack stream extends past end of file".into()))?;

    let pack_data = Box::new(crate::source::Reader::range(src, pack_offset, pack_end));
    // Sum of attacker-controlled coder output sizes: saturate instead of `.sum()`
    // (which panics on overflow). `cap_prealloc` bounds the resulting allocation.
    let total_unpack: u64 = block
        .unpack_sizes
        .iter()
        .copied()
        .fold(0u64, u64::saturating_add);

    // The encoded header is held whole for random-access parsing and bounded by
    // the *default* peak-buffer limit: a header is metadata, not the operator's
    // tuning surface. What it decodes to is charged to the scan as it goes.
    let max_buffer = crate::Limits::default().max_buffer_bytes;
    // Its decoder may hold what it is given, so what it is given is bounded
    // too, not by the archive's size.
    if (pack_end.saturating_sub(pack_offset)) as u64 > max_buffer {
        return Err(LimitHit::new("7z encoded header exceeds max-buffer".into()));
    }

    // Build the decoder chain as a block's is built: each coder decodes to its
    // own declared size (an AES coder's output is its padded input, an LZMA
    // coder behind it is the header's own length), not to their sum. `password`
    // is threaded so AES-encrypted headers (`-mhe=on`) can be decrypted when a
    // candidate password is supplied.
    let mut current =
        super::entry::decode_block_reader(block, pack_data, total_unpack, password, max_buffer)?;

    let mut charged = crate::stream::Charging::new(&mut current, budget);
    let read = crate::bounded_read(&mut charged, max_buffer);
    if let Some(hit) = charged.take_hit() {
        return Err(hit);
    }
    let (buf, truncated) =
        read.map_err(|e| LimitHit::corrupt(format!("7z: decompress header: {e}")))?;
    if truncated {
        return Err(LimitHit::new("7z encoded header exceeds max-buffer".into()));
    }

    Ok(buf)
}

// ─── Parse the full header ─────────────────────────────────────────────────

fn parse_header(data: &[u8], max_buffer: u64) -> Result<Archive, LimitHit> {
    let mut r = SevenZReader::new(data);

    let mut streams = None;
    let mut files = None;

    loop {
        let nid = r.read_nid()?;
        match nid {
            NID_END => break,
            NID_HEADER => {}
            NID_ARCHIVE_PROPERTIES => loop {
                let prop = r.read_nid()?;
                if prop == NID_END {
                    break;
                }
                let size = read_var_u64(&mut r)?;
                let _skip = r.read_bytes(size as usize)?;
            },
            NID_MAIN_STREAMS_INFO => {
                streams = Some(parse_streams_info(&mut r)?);
            }
            NID_FILES_INFO => {
                // An archive of empty files and directories has no streams.
                let s = streams.get_or_insert_with(|| StreamsInfo {
                    pack_pos: 0,
                    pack_sizes: Vec::new(),
                    blocks: Vec::new(),
                    sub_streams_info: None,
                });
                files = Some(parse_files_info(
                    &mut r,
                    &s.blocks,
                    &s.sub_streams_info,
                    max_buffer,
                )?);
            }
            _ => {
                return Err(LimitHit::corrupt(format!(
                    "7z: unexpected NID {nid:#04x} in header"
                )));
            }
        }
    }

    let streams =
        streams.ok_or_else(|| LimitHit::corrupt("7z: no streams info in header".into()))?;
    let files = files.ok_or_else(|| LimitHit::corrupt("7z: no files info in header".into()))?;

    let stream_map = calculate_stream_map(&streams.blocks, &files, &streams.pack_sizes);

    Ok(Archive {
        pack_pos: streams.pack_pos,
        pack_sizes: streams.pack_sizes,
        blocks: streams.blocks,
        files,
        stream_map,
    })
}

/// Walk the coder chain from the root input to the final output.
/// The folder's final decompressed size: the size of the one output stream not
/// consumed by a bind pair. For a single-coder folder this equals that coder's
/// output size; for a multi-coder chain (e.g. AES→Copy, or a BCJ filter over
/// LZMA) it is the *last* stage's output, NOT the sum of every coder's output,
/// which would double-count the intermediate streams.
pub(super) fn folder_out_size(block: &Block) -> u64 {
    let total_out: u64 = block.coders.iter().map(|c| c.num_out_streams).sum();
    for out in 0..total_out {
        if !block.bind_pairs.iter().any(|bp| bp.out_index == out) {
            return block.unpack_sizes.get(out as usize).copied().unwrap_or(0);
        }
    }
    // Malformed (every output bound): fall back to the last declared size.
    block.unpack_sizes.last().copied().unwrap_or(0)
}

pub(super) fn ordered_coder_iter(block: &Block) -> Vec<usize> {
    if block.coders.is_empty() {
        return Vec::new();
    }

    let start = if let Some(&ps) = block.packed_streams.first() {
        ps as usize
    } else {
        0
    };

    let mut chain = Vec::new();
    let mut current = start;
    let mut visited = std::collections::HashSet::new();

    loop {
        if visited.contains(&current) || current >= block.coders.len() {
            break;
        }
        visited.insert(current);

        chain.push(current);

        // 0-based global index of `current`'s first output stream = the number
        // of output streams declared by the coders before it. (Bind-pair
        // out_index values are 0-based, so this must be an exclusive prefix sum;
        // an inclusive `0..=current` would be off by one and never match the
        // bind pair for a multi-coder folder, stopping the chain early.)
        let mut output_stream = 0u64;
        for coder in block.coders.iter().take(current) {
            output_stream += coder.num_out_streams;
        }

        let next = block
            .bind_pairs
            .iter()
            .find(|bp| bp.out_index == output_stream);

        match next {
            Some(bp) => {
                let target_in = bp.in_index;
                let mut cumulative = 0u64;
                let mut next_coder = None;
                for (i, coder) in block.coders.iter().enumerate() {
                    if target_in >= cumulative && target_in < cumulative + coder.num_in_streams {
                        next_coder = Some(i);
                        break;
                    }
                    cumulative += coder.num_in_streams;
                }
                match next_coder {
                    Some(idx) => current = idx,
                    None => break,
                }
            }
            None => break,
        }
    }

    chain
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What an encoded header decodes to is charged to the scan as it is
    /// decoded: a header of some 13 KB packed that decodes to over a MB is that
    /// much of the scan, and ends it as the limit where the scan has less.
    #[test]
    fn an_encoded_header_is_charged_as_it_is_decoded() {
        let blob = super::super::archive_of_empty_files(30_000);
        assert!(blob.len() < 20_000, "{} bytes of archive", blob.len());
        let open = |max: u64| {
            let mut budget = crate::Budget::new(crate::Limits {
                max_scanned_bytes: max,
                scanned_bytes_flag: "--flag",
                ..crate::Limits::default()
            });
            let end = parse_archive_with(
                &blob.as_slice(),
                &[],
                &crate::kdf::Kdf::default(),
                &mut budget,
            );
            (end, budget.scanned.get())
        };
        let (end, charged) = open(u64::MAX);
        assert_eq!(end.expect("the archive opens").files.len(), 30_000);
        assert!(charged > 30_000 * 20, "{charged}");
        let (end, charged_under) = open(charged / 4);
        let hit = end.err().expect("the header is more than the scan has");
        assert_eq!(hit.kind, crate::LimitKind::MaxScanSize);
        assert!(hit.reason.contains("--flag"), "{}", hit.reason);
        // Stopped as it crossed the limit, not after the header was decoded.
        assert!(charged_under < charged / 2, "{charged_under} of {charged}");
    }

    /// The signature header and the header it points to.
    fn archive_of(header: &[u8]) -> Vec<u8> {
        let mut d = vec![b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C, 0, 4, 0, 0, 0, 0];
        d.extend_from_slice(&0u64.to_le_bytes());
        d.extend_from_slice(&(header.len() as u64).to_le_bytes());
        d.extend_from_slice(&[0; 4]);
        d.extend_from_slice(header);
        d
    }

    #[test]
    fn an_archive_of_nothing_and_one_of_empty_files_have_no_streams() {
        // The signature header alone.
        let a = parse_archive(&archive_of(&[]), &[]).unwrap();
        assert!(a.files.is_empty());
        // Files with no streams info before them: one empty file, "a".
        let header = [
            0x01, 0x05, 0x01, 0x0E, 0x01, 0x80, 0x0F, 0x01, 0x80, 0x11, 0x05, 0x00, b'a', 0, 0, 0,
            0x00, 0x00,
        ];
        let a = parse_archive(&archive_of(&header), &[]).unwrap();
        assert_eq!(a.files.len(), 1);
        assert_eq!(a.files[0].name, "a");
        assert!(!a.files[0].has_stream && !a.files[0].is_directory);
    }

    #[test]
    fn archive_properties_with_ids_of_more_than_a_byte_are_skipped_by_their_size() {
        // The empty-file header above, with three archive properties in front
        // of its files: ids of 9 bytes, 2 bytes and 1 byte, as 7-Zip reads them.
        let header = [
            0x01, // header
            0x02, // archive properties
            0xFF, 1, 0, 0x9A, 0x78, 0x56, 0x34, 0x12, 0x3F, 0x03, 0xAA, 0xBB,
            0xCC, // id, size 3
            0x80, 0x90, 0x01, 0xEE, // id 0x90, size 1
            0x07, 0x00, // id 7, size 0
            0x00, // end of properties
            0x05, 0x01, 0x0E, 0x01, 0x80, 0x0F, 0x01, 0x80, 0x11, 0x05, 0x00, b'a', 0, 0, 0, 0x00,
            0x00,
        ];
        let a = parse_archive(&archive_of(&header), &[]).unwrap();
        assert_eq!(a.files.len(), 1);
        assert_eq!(a.files[0].name, "a");
    }

    /// A header of one empty file, `name`.
    fn header_of_file(name: u8) -> Vec<u8> {
        vec![
            0x01, 0x05, 0x01, 0x0E, 0x01, 0x80, 0x0F, 0x01, 0x80, 0x11, 0x05, 0x00, name, 0, 0, 0,
            0x00, 0x00,
        ]
    }

    /// The folder of an encoded header that decodes to `header`.
    fn folder_of(header: &[u8]) -> Block {
        Block {
            coders: Vec::new(),
            bind_pairs: Vec::new(),
            packed_streams: Vec::new(),
            unpack_sizes: vec![header.len() as u64],
            num_unpack_sub_streams: 1,
            has_crc: true,
            crc: crc32fast::hash(header),
        }
    }

    /// Two passwords open headers that parse, the first the wrong one (here
    /// the file is named `a`, not `b`): the folder's CRC picks the second, the
    /// padding after the header (an AES coder alone leaves it) cut off, and the
    /// passwords after it are not tried.
    #[test]
    fn a_header_with_the_folders_crc_is_preferred_to_the_first_that_parses() {
        let right = header_of_file(b'b');
        let folder = folder_of(&right);
        let mut padded = right.clone();
        padded.extend([0u8; 6]);
        let words = ["one", "two", "three"].map(String::from);
        let mut tried = Vec::new();
        let opened = open_header(&words, Some(&folder), 1 << 20, |word| {
            tried.push(word.to_string());
            Ok(if word == "one" {
                header_of_file(b'a')
            } else {
                padded.clone()
            })
        })
        .expect("a password opens it");
        assert_eq!(opened, padded);
        assert_eq!(tried, ["one", "two"]);
    }

    /// With no header that has the CRC, the first that parses is kept, with
    /// nothing said, and every password was tried; so it is when the folder
    /// has no CRC, and then the others are not tried.
    #[test]
    fn with_no_crc_match_the_first_header_that_parses_is_kept() {
        let words = ["one", "two", "three"].map(String::from);
        let decode = |word: &str| match word {
            "one" => Ok(header_of_file(b'a')),
            "two" => Ok(vec![0xFF; 20]),
            _ => Ok(header_of_file(b'b')),
        };
        let folder = folder_of(&header_of_file(b'c'));
        let mut tried = 0;
        let opened = open_header(&words, Some(&folder), 1 << 20, |w| {
            tried += 1;
            decode(w)
        })
        .expect("one parses");
        assert_eq!(opened, header_of_file(b'a'));
        assert_eq!(tried, 3);

        let without = Block {
            has_crc: false,
            ..folder
        };
        let mut tried = 0;
        let opened = open_header(&words, Some(&without), 1 << 20, |w| {
            tried += 1;
            decode(w)
        })
        .expect("one parses");
        assert_eq!(opened, header_of_file(b'a'));
        assert_eq!(tried, 1);
    }

    /// The CRC of a real 7-Zip archive's encrypted header is the one compared:
    /// the header its password opens has it, and a changed byte does not.
    #[cfg(feature = "decrypt")]
    #[test]
    fn the_folder_of_a_real_encrypted_header_has_the_crc_of_what_it_decodes_to() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/7z/eicar_mhe.7z");
        let data = std::fs::read(&path).expect("the fixture");
        let offset = u64::from_le_bytes(data[12..20].try_into().unwrap()) as usize;
        let size = u64::from_le_bytes(data[20..28].try_into().unwrap()) as usize;
        let mut r = SevenZReader::new(&data[32 + offset..32 + offset + size]);
        assert_eq!(r.read_nid().unwrap(), NID_ENCODED_HEADER);
        let streams = parse_streams_info(&mut r).unwrap();
        let folder = &streams.blocks[0];
        assert!(folder.has_crc);
        let kdf = crate::kdf::Kdf::default();
        let mut budget = crate::Budget::new(crate::Limits::default());
        let pass = crate::kdf::Pass {
            word: "secret",
            kdf: &kdf,
        };
        let mut header =
            decompress_encoded_header(&data.as_slice(), &streams, Some(pass), &mut budget)
                .expect("the password opens it");
        assert!(!refuses_folder_crc(folder, &header));
        header[0] ^= 1;
        assert!(refuses_folder_crc(folder, &header));
    }

    #[test]
    fn varint_basic() {
        let data = [0x00];
        let mut r = SevenZReader::new(&data);
        assert_eq!(read_var_u64(&mut r).unwrap(), 0);

        let data = [0x7F];
        let mut r = SevenZReader::new(&data);
        assert_eq!(read_var_u64(&mut r).unwrap(), 127);

        let data = [0x80, 0x01];
        let mut r = SevenZReader::new(&data);
        assert_eq!(read_var_u64(&mut r).unwrap(), 1);
    }

    #[test]
    fn bitset_basic() {
        let mut bs = BitSet::new(10);
        assert!(!bs.get(0));
        bs.set(3, true);
        assert!(bs.get(3));
        assert!(!bs.get(4));
    }

    // ─── Fuzz-hardening regressions ─────────────────────────────────────────
    //
    // Each crafts the smallest byte sequence that reaches a specific vulnerable
    // parse site and asserts parsing returns (Ok or Err) without panicking.
    // Under `overflow-checks` an unfixed integer overflow panics and a huge
    // allocation aborts, so a clean return is the regression signal.
    //
    // These call `parse_archive` DIRECTLY rather than the public `extract`: the
    // latter wraps every decoder in a `catch_unwind` (lib.rs) that would swallow
    // a panic and mask the regression. (Same rationale as the arj/partition
    // tests, which bypass the containment boundary on purpose.)

    /// `read_var_u64` encoding of `u64::MAX` (0xFF marker + 8 value bytes).
    const VMAX: [u8; 9] = [0xFF; 9];

    /// Wrap a plaintext next-header body into a full 7z file: a 32-byte signature
    /// header (next-header offset 0, so the body follows immediately) + the body.
    fn wrap_archive(body: &[u8]) -> Vec<u8> {
        let mut data = vec![0u8; 32];
        data[0..6].copy_from_slice(&SIGNATURE);
        data[6] = 0; // major version
        data[7] = 4; // minor version
        data[20..28].copy_from_slice(&(body.len() as u64).to_le_bytes());
        data.extend_from_slice(body);
        data
    }

    fn extract_no_panic(data: &[u8]) {
        // The point is simply that parsing returns rather than panicking. Also
        // route through the public `extract` to exercise the full pipeline (its
        // catch_unwind makes this call infallible-by-panic; the direct call above
        // is what actually regresses the fix).
        let _ = parse_archive(data, &[]);
        let mut budget = crate::Budget::new(crate::Limits::default());
        let _ = crate::extract(crate::Format::SevenZip, &data, &mut budget);
    }

    /// A 7z number of up to 29 bits.
    fn num(v: u64) -> Vec<u8> {
        match v {
            0..=0x7F => vec![v as u8],
            0x80..=0x3FFF => vec![0x80 | (v >> 8) as u8, v as u8],
            0x4000..=0x1F_FFFF => vec![0xC0 | (v >> 16) as u8, v as u8, (v >> 8) as u8],
            _ => vec![
                0xE0 | (v >> 24) as u8,
                v as u8,
                (v >> 8) as u8,
                (v >> 16) as u8,
            ],
        }
    }

    /// Ninety-nine thousand four-byte members of one stored folder: each is read
    /// from where the one before it ended, not by decoding the folder again
    /// up to it (a pass over the folder per member, and a copy of its packed
    /// bytes per member).
    #[test]
    fn the_members_of_a_solid_folder_are_read_in_one_pass() {
        let n: u64 = 99_000;
        let packed: Vec<u8> = (0..n as u32).flat_map(|i| i.to_le_bytes()).collect();
        let mut body = vec![0x01, 0x04, 0x06, 0x00, 0x01, 0x09];
        body.extend(num(packed.len() as u64));
        body.extend_from_slice(&[0x00, 0x07, 0x0B, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0C]);
        body.extend(num(packed.len() as u64));
        body.extend_from_slice(&[0x00, 0x08, 0x0D]);
        body.extend(num(n));
        body.push(0x09);
        body.extend(std::iter::repeat_n(0x04u8, n as usize - 1));
        body.extend_from_slice(&[0x00, 0x00, 0x05]);
        body.extend(num(n));
        body.push(0x11);
        body.extend(num(1 + 4 * n));
        body.push(0x00);
        for _ in 0..n {
            body.extend_from_slice(&[b'a', 0x00, 0x00, 0x00]);
        }
        body.extend_from_slice(&[0x00, 0x00]);
        let mut data = vec![0u8; 32];
        data[0..6].copy_from_slice(&SIGNATURE);
        data[7] = 4;
        data[12..20].copy_from_slice(&(packed.len() as u64).to_le_bytes());
        data[20..28].copy_from_slice(&(body.len() as u64).to_le_bytes());
        data.extend_from_slice(&packed);
        data.extend_from_slice(&body);

        // What is decoded or skipped to reach a member counts against the scan
        // limit, set to four times the folder: a pass per member would be
        // 50,000 times it.
        let mut budget = crate::Budget::new(crate::Limits {
            max_scanned_bytes: 4 * packed.len() as u64,
            ..crate::Limits::default()
        });
        let got = crate::extract(crate::Format::SevenZip, &data.as_slice(), &mut budget).unwrap();
        assert_eq!(got.len(), n as usize);
        assert!(got.iter().all(|e| e.unsupported.is_none()));
        assert_eq!(got[12_345].data, 12_345u32.to_le_bytes());
        assert_eq!(got[98_999].data, 98_999u32.to_le_bytes());
    }

    /// A folder of a hundred thousand Copy coders chained end to end is refused
    /// by the header, not decoded by a recursion as deep.
    #[test]
    fn a_folder_of_a_hundred_thousand_chained_coders_is_refused() {
        let n: u32 = 100_000;
        // 7z number of three bytes: 110xxxxx, then the low 16 bits.
        let num = [0xC0 | (n >> 16) as u8, n as u8, (n >> 8) as u8];
        let mut body = vec![
            0x01, // NID_HEADER
            0x04, // NID_MAIN_STREAMS_INFO
            0x06, // NID_PACK_INFO
            0x00, // pack_pos
            0x01, // num_pack_streams
            0x09, // NID_SIZE
            0x00, // pack size[0]
            0x00, // NID_END (pack info)
            0x07, // NID_UNPACK_INFO
            0x0B, // NID_FOLDER
            0x01, // num_blocks
            0x00, // external
        ];
        body.extend_from_slice(&num); // num_coders
        for _ in 0..n {
            body.extend_from_slice(&[0x01, 0x00]); // Copy
        }
        // Coder i takes the output of coder i + 1; the last takes the pack stream.
        for i in 0..n - 1 {
            for v in [i, i + 1] {
                body.extend_from_slice(&[0xC0 | (v >> 16) as u8, v as u8, (v >> 8) as u8]);
            }
        }
        body.push(0x0C); // NID_CODERS_UNPACK_SIZE
        body.extend(std::iter::repeat_n(0u8, n as usize));
        body.extend_from_slice(&[
            0x00, // NID_END (unpack info)
            0x00, // NID_END (streams info)
            0x05, // NID_FILES_INFO
            0x01, // num_files
            0x11, // NID_NAMES
            0x05, // size
            0x00, // external
            b'a', 0x00, 0x00, 0x00, // "a", terminated
            0x00, // NID_END (files info)
            0x00, // NID_END (header)
        ]);
        let data = wrap_archive(&body);
        assert!(parse_archive(&data, &[]).is_err());
        extract_no_panic(&data);
    }

    /// SubStreamsInfo with an absurd `NID_NUM_UNPACK_STREAM` count: the running
    /// `total_sub_streams` accumulation must not overflow and the `resize` must
    /// not attempt an astronomical allocation.
    #[test]
    fn fuzz_sub_streams_huge_count_no_panic() {
        let mut body = vec![
            0x01, // NID_HEADER
            0x04, // NID_MAIN_STREAMS_INFO
            0x06, // NID_PACK_INFO
            0x00, // pack_pos
            0x01, // num_pack_streams
            0x09, // NID_SIZE
            0x00, // pack size[0]
            0x00, // NID_END (pack info)
            0x07, // NID_UNPACK_INFO
            0x0B, // NID_FOLDER
            0x01, // num_blocks
            0x00, // external
            0x01, // num_coders
            0x01, // coder bits: id_size=1, simple, no attrs
            0x00, // method_id = COPY
            0x0C, // NID_CODERS_UNPACK_SIZE
            0x00, // unpack size
            0x00, // NID_END (unpack info)
            0x08, // NID_SUB_STREAMS_INFO
            0x0D, // NID_NUM_UNPACK_STREAM
        ];
        body.extend_from_slice(&VMAX); // num_streams = u64::MAX for the one block
        extract_no_panic(&wrap_archive(&body));
    }

    /// Two pack sizes near `u64::MAX`: the `pack_stream_offsets` accumulation in
    /// `calculate_stream_map` must not overflow.
    #[test]
    fn fuzz_pack_size_offset_overflow_no_panic() {
        let mut body = vec![
            0x01, // NID_HEADER
            0x04, // NID_MAIN_STREAMS_INFO
            0x06, // NID_PACK_INFO
            0x00, // pack_pos
            0x02, // num_pack_streams = 2
            0x09, // NID_SIZE
        ];
        body.extend_from_slice(&VMAX); // size[0] = u64::MAX
        body.extend_from_slice(&VMAX); // size[1] = u64::MAX
        body.extend_from_slice(&[
            0x00, // NID_END (pack info)
            0x07, // NID_UNPACK_INFO
            0x0B, // NID_FOLDER
            0x01, // num_blocks
            0x00, // external
            0x01, // num_coders
            0x01, // coder bits
            0x00, // method COPY
            0x0C, // NID_CODERS_UNPACK_SIZE
            0x00, // unpack size
            0x00, // NID_END (unpack info)
            0x00, // NID_END (streams info)
            0x05, // NID_FILES_INFO
            0x00, // num_files = 0
            0x00, // NID_END (files info)
            0x00, // NID_END (header)
        ]);
        extract_no_panic(&wrap_archive(&body));
    }

    /// Encoded header declaring `pack_pos = u64::MAX`: the pack-offset math in
    /// `decompress_encoded_header` must reject the overflow rather than panic.
    #[test]
    fn fuzz_encoded_header_pack_pos_overflow_no_panic() {
        let mut body = vec![
            0x17, // NID_ENCODED_HEADER
            0x06, // NID_PACK_INFO
        ];
        body.extend_from_slice(&VMAX); // pack_pos = u64::MAX
        body.extend_from_slice(&[
            0x01, // num_pack_streams
            0x09, // NID_SIZE
            0x01, // pack size = 1
            0x00, // NID_END (pack info)
            0x07, // NID_UNPACK_INFO
            0x0B, // NID_FOLDER
            0x01, // num_blocks
            0x00, // external
            0x01, // num_coders
            0x01, // coder bits
            0x00, // method COPY
            0x0C, // NID_CODERS_UNPACK_SIZE
            0x00, // unpack size
            0x00, // NID_END (unpack info)
            0x00, // NID_END (streams info)
        ]);
        extract_no_panic(&wrap_archive(&body));
    }

    /// A 7z archive of `folders`, each stored (the Copy coder), and `files` that
    /// each have a stream, named. `substreams` is the sizes of the sub-streams of
    /// each folder, and whether the archive writes the sizes (7-Zip writes them
    /// only for a folder of more than one); `None` is an archive with no
    /// sub-streams info.
    fn stored(folders: &[&[u8]], substreams: Option<(&[&[u64]], bool)>, files: &[&str]) -> Vec<u8> {
        stored_with_digests(folders, substreams, files, &[])
    }

    /// [`stored`], the sub-streams info followed by these CRC-32s, one for each
    /// sub-stream, when there are any.
    fn stored_with_digests(
        folders: &[&[u8]],
        substreams: Option<(&[&[u64]], bool)>,
        files: &[&str],
        digests: &[u32],
    ) -> Vec<u8> {
        let packed: Vec<u8> = folders.concat();
        let sizes_of = |f: &[u8]| num(f.len() as u64);
        let mut body = vec![0x01, 0x04, 0x06, 0x00];
        body.extend(num(folders.len() as u64));
        body.push(0x09);
        body.extend(folders.iter().flat_map(|f| sizes_of(f)));
        body.extend_from_slice(&[0x00, 0x07, 0x0B]);
        body.extend(num(folders.len() as u64));
        body.push(0x00);
        for _ in folders {
            body.extend_from_slice(&[0x01, 0x01, 0x00]);
        }
        body.push(0x0C);
        body.extend(folders.iter().flat_map(|f| sizes_of(f)));
        body.push(0x00);
        if let Some((counts, sizes)) = substreams {
            body.extend_from_slice(&[0x08, 0x0D]);
            body.extend(counts.iter().flat_map(|c| num(c.len() as u64)));
            let all_but_last: Vec<u8> = counts
                .iter()
                .flat_map(|c| c.iter().take(c.len().saturating_sub(1)))
                .flat_map(|&n| num(n))
                .collect();
            if sizes && !all_but_last.is_empty() {
                body.push(0x09);
                body.extend(all_but_last);
            }
            if !digests.is_empty() {
                // NID_CRC, every digest defined.
                body.extend_from_slice(&[0x0A, 0x01]);
                body.extend(digests.iter().flat_map(|d| d.to_le_bytes()));
            }
            body.push(0x00);
        }
        body.extend_from_slice(&[0x00, 0x05]);
        body.extend(num(files.len() as u64));
        let names: Vec<u8> = files
            .iter()
            .flat_map(|n| n.encode_utf16().chain([0]).flat_map(u16::to_le_bytes))
            .collect();
        body.push(0x11);
        body.extend(num(1 + names.len() as u64));
        body.push(0x00);
        body.extend(names);
        body.extend_from_slice(&[0x00, 0x00]);
        let mut data = wrap_archive(&body);
        data[12..20].copy_from_slice(&(packed.len() as u64).to_le_bytes());
        data.splice(32..32, packed);
        data
    }

    /// The CRC of a folder of one sub-stream is the folder's wherever it is
    /// written: it is what tells a right password for an encoded header.
    #[test]
    fn a_folder_takes_the_crc_its_one_sub_stream_records() {
        let data = stored_with_digests(&[b"abc"], Some((&[&[3]], false)), &["a"], &[7]);
        let size = u64::from_le_bytes(data[20..28].try_into().unwrap()) as usize;
        let mut r = SevenZReader::new(&data[35..35 + size]);
        r.read_nid().unwrap();
        r.read_nid().unwrap();
        let folder = &parse_streams_info(&mut r).unwrap().blocks[0];
        assert!(folder.has_crc && folder.crc == 7);
    }

    #[test]
    fn more_declared_files_than_can_be_held_are_a_limit() {
        // A header of one `kFilesInfo` with 100 files and nothing about them.
        let mut header = vec![NID_HEADER, NID_FILES_INFO, 100, NID_END, NID_END];
        header.extend([0; 100]);
        let refused = parse_header(&header, 1000).err().expect("over the room");
        assert!(refused.reason.contains("100 files"), "{}", refused.reason);
    }

    /// The files of `data`: name, bytes and what is said of them.
    fn files_of(data: &[u8]) -> Vec<(String, Vec<u8>, Option<&'static str>)> {
        let mut budget = crate::Budget::new(crate::Limits::default());
        crate::extract(crate::Format::SevenZip, &data, &mut budget)
            .unwrap()
            .into_iter()
            .map(|e| (e.name, e.data, e.unsupported))
            .collect()
    }

    const A: &[u8] = b"AAAA-file-a";
    const B: &[u8] = b"BBBB-file-b";
    const C: &[u8] = b"CCCC-file-c";
    const HIDDEN: &[u8] = b"HIDDEN-FOLDER";

    /// With no sub-streams info each folder is one file, of its size: 7-Zip
    /// lists and extracts them so.
    #[test]
    fn an_archive_with_no_sub_streams_info_has_a_file_for_each_folder() {
        let data = stored(&[A, B], None, &["a.txt", "b.txt"]);
        let got = files_of(&data);
        let got: Vec<_> = got
            .iter()
            .map(|g| (g.0.as_str(), g.1.as_slice(), g.2))
            .collect();
        assert_eq!(got, [("a.txt", A, None), ("b.txt", B, None)]);
    }

    /// A folder with no sub-stream holds no file: the file after it is the
    /// next folder's, with or without sizes in the archive.
    #[test]
    fn a_folder_with_no_sub_stream_holds_no_file() {
        let data = stored(
            &[A, HIDDEN, C],
            Some((&[&[11], &[], &[11]], false)),
            &["a.txt", "c.txt"],
        );
        let got = files_of(&data);
        let got: Vec<_> = got
            .iter()
            .map(|g| (g.0.as_str(), g.1.as_slice(), g.2))
            .collect();
        assert_eq!(got, [("a.txt", A, None), ("c.txt", C, None)]);
        let ab = [A, B].concat();
        let data = stored(
            &[&ab, HIDDEN, C],
            Some((&[&[11, 11], &[], &[11]], true)),
            &["a.txt", "b.txt", "c.txt"],
        );
        let got = files_of(&data);
        let got: Vec<_> = got
            .iter()
            .map(|g| (g.0.as_str(), g.1.as_slice(), g.2))
            .collect();
        assert_eq!(
            got,
            [("a.txt", A, None), ("b.txt", B, None), ("c.txt", C, None)]
        );
    }

    /// A file that has a stream and no folder has no bytes to scan: 7-Zip opens
    /// no such archive at all, and writes nothing of it. The file is left out,
    /// the one before it read, and nothing is reported.
    #[test]
    fn a_file_with_a_stream_and_no_folder_has_nothing_to_scan() {
        let data = stored(&[A], Some((&[&[11]], false)), &["a.txt", "b.txt"]);
        let got = files_of(&data);
        assert_eq!(got, [("a.txt".to_string(), A.to_vec(), None)]);
    }

    /// Several sub-streams in a folder and no sizes to tell where they end:
    /// 7-Zip refuses the archive, and exav scans what the folder decodes to.
    /// The first of its files has all of it, the others nothing, and the
    /// folder after it keeps its own file.
    #[test]
    fn a_folder_of_several_sub_streams_with_no_sizes_is_read_whole_as_its_first_file() {
        let ab = [A, B].concat();
        let data = stored(
            &[&ab, C],
            Some((&[&[11, 11], &[11]], false)),
            &["a.txt", "b.txt", "c.txt"],
        );
        assert!(parse_archive(&data, &[]).is_ok());
        let got = files_of(&data);
        assert_eq!(
            got,
            [
                ("a.txt".to_string(), ab, None),
                ("c.txt".to_string(), C.to_vec(), None)
            ]
        );
    }

    /// The CRC-32s of a folder of several sub-streams with no sizes are of the
    /// sub-streams, which the first file does not hold: it has none, where the
    /// file of the folder after it has its own.
    #[test]
    fn the_first_file_of_a_folder_read_whole_has_no_crc() {
        let ab = [A, B].concat();
        let data = stored_with_digests(
            &[&ab, C],
            Some((&[&[11, 11], &[11]], false)),
            &["a.txt", "b.txt", "c.txt"],
            &[0x1111_1111, 0x2222_2222, 0x3333_3333],
        );
        let archive = parse_archive(&data, &[]).unwrap();
        assert!(!archive.files[0].has_crc);
        assert!(archive.files[2].has_crc);
        assert_eq!(archive.files[2].crc, 0x3333_3333);
    }

    /// A folder of one LZMA coder with a dictionary of 128 MiB for 200 MiB of
    /// output is a limit reached under an object limit of 64 KiB: it is over
    /// that and over 64 MiB. Nothing is allocated for it.
    #[test]
    fn a_dictionary_over_64_mib_and_the_object_limit_is_a_limit() {
        let packed = [0u8; 16];
        let mut body = vec![0x01, 0x04, 0x06, 0x00, 0x01, 0x09];
        body.extend(num(packed.len() as u64));
        body.extend_from_slice(&[0x00, 0x07, 0x0B, 0x01, 0x00, 0x01]);
        // One coder: LZMA (030101), with its 5 bytes of properties.
        body.extend_from_slice(&[0x23, 0x03, 0x01, 0x01, 0x05, 0x5D]);
        body.extend_from_slice(&(128u32 << 20).to_le_bytes());
        body.push(0x0C);
        body.extend(num(200 << 20));
        body.extend_from_slice(&[0x00, 0x00, 0x05, 0x01, 0x11]);
        body.extend(num(1 + 2 * 2));
        body.extend_from_slice(&[0x00, b'a', 0x00, 0x00, 0x00, 0x00, 0x00]);
        let mut data = wrap_archive(&body);
        data[12..20].copy_from_slice(&(packed.len() as u64).to_le_bytes());
        data.splice(32..32, packed);

        let limits = crate::Limits {
            max_buffer_bytes: 64 * 1024,
            ..crate::Limits::default()
        };
        let hit = crate::walk(
            crate::Format::SevenZip,
            &data.as_slice(),
            &mut crate::Budget::new(limits),
            &mut |_, _, _| None::<()>,
        )
        .expect_err("a limit");
        assert!(!hit.is_corrupt(), "{}", hit.reason);
        assert!(hit.reason.contains("64 MiB"), "{}", hit.reason);
    }

    /// Encoded header with an LZMA coder whose (short) properties byte is >= 32:
    /// the dict-size fallback `1u32 << props` must not shift-overflow.
    #[test]
    fn fuzz_lzma_short_props_shift_no_panic() {
        let body = vec![
            0x17, // NID_ENCODED_HEADER
            0x06, // NID_PACK_INFO
            0x00, // pack_pos = 0
            0x01, // num_pack_streams
            0x09, // NID_SIZE
            0x01, // pack size = 1
            0x00, // NID_END (pack info)
            0x07, // NID_UNPACK_INFO
            0x0B, // NID_FOLDER
            0x01, // num_blocks
            0x00, // external
            0x01, // num_coders
            0x23, // coder bits: id_size=3, has_attributes(0x20), simple
            0x03, 0x01, 0x01, // method_id = LZMA
            0x01, // prop_size = 1
            0x64, // properties = [100]  (>= 32 → would shift-overflow `1u32 << props`)
            0x0C, // NID_CODERS_UNPACK_SIZE
            0x00, // unpack size = 0
            0x00, // NID_END (unpack info)
            0x00, // NID_END (streams info)
        ];
        extract_no_panic(&wrap_archive(&body));
    }
}

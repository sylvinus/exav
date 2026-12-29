#![allow(unused_imports)]
use crate::*;
use std::io::{BufReader, Cursor, Read, Seek, Write};

/// Walk a cabinet off its source.
pub(crate) fn walk(
    src: &dyn crate::source::ByteSource,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    stream_cab(&mut crate::source::Reader::new(src), budget, visit)
}

/// Where the cabinet that `src` starts with ends, counted from its start: the
/// size its header gives, when `src` holds that much.
pub(crate) fn archive_len(src: &dyn crate::source::ByteSource) -> Option<u64> {
    let head = src.window(0, 12);
    let size = u64::from(u32::from_le_bytes(head.get(8..12)?.try_into().ok()?));
    (head.starts_with(b"MSCF") && (36..=src.len() as u64).contains(&size)).then_some(size)
}

/// Streaming cab extraction (pattern A): each CFFOLDER is decoded as a
/// forward-only [`FolderReader`] and each file is handed the visitor as a
/// `take(uncompressed_size)` window; the decompressed folder is never buffered.
/// Files are emitted folder-by-folder in offset order, and a file that starts
/// before the reader restarts the folder.
pub(crate) fn stream_cab<R: Read + Seek>(
    source: &mut R,
    budget: &mut Budget,
    visit: crate::stream::Visit<()>,
) -> Result<Option<()>, LimitHit> {
    use crate::formats::cab_parse::cabinet::Cabinet;
    use crate::formats::cab_parse::folder::FolderReader;
    use crate::stream::{MemberMeta, emit_stream};
    let (folder_metas, files) =
        Cabinet::layout(source).map_err(|e| LimitHit::corrupt(format!("cab: {e}")))?;
    let size = source
        .seek(std::io::SeekFrom::End(0))
        .map_err(|e| LimitHit::corrupt(format!("cab: {e}")))?;
    let mut taken = crate::stream::Taken::of(size);
    let mut sorted: Vec<_> = files.iter().collect();
    sorted.sort_by_key(|f| (f.folder_index, f.data_offset));
    let mut sorted = &sorted[..];
    for (folder_idx, meta) in folder_metas.iter().enumerate() {
        let n = sorted.partition_point(|f| f.folder_index as usize <= folder_idx);
        let (folder_files, others) = sorted.split_at(n);
        sorted = others;
        if folder_files.is_empty() {
            continue;
        }
        let start = u64::from(meta.first_data_offset);
        let mut reader = FolderReader::new(&mut *source, meta)
            .map_err(|e| LimitHit::corrupt(format!("cab folder: {e}")))?;
        let mut pos = 0u64;
        // Set once the folder stream fails: past that, offsets no longer
        // match what the reader would return.
        let mut stalled = false;
        for f in folder_files {
            let want = f.data_offset as u64;
            if stalled {
                budget.count_entry()?;
                let m = MemberMeta {
                    name: f.name().to_string(),
                    comp_size: f.uncompressed_size as u64,
                    size: Some(f.uncompressed_size as u64),
                    unsupported: Some("CAB folder could not be read up to this member"),
                    ..MemberMeta::default()
                };
                if let Some(t) = visit(&m, None, budget) {
                    return Ok(Some(t));
                }
                continue;
            }
            // A member starting before the reader shares bytes with the one
            // before it: MSI cabinets list a file installed under two names
            // twice at one offset. Decode the folder again from its start. The
            // bytes decoded twice are charged to the scan budget, here and as
            // the skip below decodes them, which bounds a cabinet built to
            // force a restart per member.
            if want < pos {
                let (packed, unread) = reader.work();
                taken.take(start, packed, budget)?;
                budget.charge_scan(unread)?;
                drop(reader);
                reader = FolderReader::new(&mut *source, meta)
                    .map_err(|e| LimitHit::corrupt(format!("cab folder: {e}")))?;
                pos = 0;
            }
            // A member the cabinet's own directory names exists; when this
            // reader cannot reach it, reporting is the whole difference between
            // "no malware here" and "did not look". What it decodes to reach
            // it (a gap, what the member before left unread) is charged to the
            // scan as it goes: an offset the directory makes up does not send
            // the reader through a folder for nothing.
            let skip = crate::stream::skip_decoded(&mut reader, want - pos, budget)?;
            pos += skip.n;
            let failed = skip.failed.is_some();
            stalled = failed;
            if pos < want {
                budget.count_entry()?;
                let m = MemberMeta {
                    name: f.name().to_string(),
                    comp_size: f.uncompressed_size as u64,
                    size: Some(f.uncompressed_size as u64),
                    unsupported: Some(if failed {
                        "CAB folder could not be read up to this member"
                    } else {
                        "CAB folder ended before this member's offset"
                    }),
                    ..MemberMeta::default()
                };
                if let Some(t) = visit(&m, None, budget) {
                    return Ok(Some(t));
                }
                continue;
            }
            budget.count_entry()?;
            let meta_m = MemberMeta {
                name: f.name().to_string(),
                comp_size: f.uncompressed_size as u64,
                size: Some(f.uncompressed_size as u64),
                ..MemberMeta::default()
            };
            let r = {
                let mut window = (&mut reader).take(f.uncompressed_size as u64);
                let out = emit_stream(&meta_m, &mut window, budget, visit)?;
                // The reader is where the visitor left it. What it left unread
                // is decoded by the skip to the next file, which charges it,
                // and not at all after the last.
                pos = want + f.uncompressed_size as u64 - window.limit();
                out
            };
            if let Some(t) = r {
                return Ok(Some(t));
            }
        }
        taken.take(start, reader.work().0, budget)?;
    }
    // A file in no folder of this cabinet runs from or into another one of its
    // set (`iFolder` 0xFFFD to 0xFFFF), or names a folder that is not there.
    // Its bytes are not here, and it is not for a scan to pass over it.
    for f in files
        .iter()
        .filter(|f| f.folder_index as usize >= folder_metas.len())
    {
        budget.count_entry()?;
        let m = MemberMeta {
            name: f.name().to_string(),
            comp_size: f.uncompressed_size as u64,
            size: Some(f.uncompressed_size as u64),
            unsupported: Some(if f.folder_index >= 0xFFFD {
                "CAB member continues in another cabinet of its set"
            } else {
                "CAB member names a folder the cabinet does not have"
            }),
            ..MemberMeta::default()
        };
        if let Some(t) = visit(&m, None, budget) {
            return Ok(Some(t));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, SeekFrom, Write};

    /// A source that cannot seek to one place: the start of the folder's data.
    struct NoSeekTo {
        inner: Cursor<Vec<u8>>,
        at: u64,
    }

    impl Read for NoSeekTo {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.inner.read(buf)
        }
    }

    impl Seek for NoSeekTo {
        fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
            if to == SeekFrom::Start(self.at) {
                return Err(std::io::Error::other("cannot seek there"));
            }
            self.inner.seek(to)
        }
    }

    /// A cabinet of one MSZIP folder holding `files`, each name and its size,
    /// the bytes of each zeros but for its first.
    fn zeros_in_a_folder(files: &[(&str, usize)]) -> Vec<u8> {
        let mut builder = ::cab::CabinetBuilder::new();
        let folder = builder.add_folder(::cab::CompressionType::MsZip);
        for (name, _) in files {
            folder.add_file(*name);
        }
        let mut w = builder.build(Cursor::new(Vec::new())).unwrap();
        for (_, size) in files {
            let mut f = w.next_file().unwrap().expect("a file");
            let mut data = vec![0u8; *size];
            data[0] = 1;
            f.write_all(&data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    /// Where the entry of the file `k` is in the directory of a cabinet whose
    /// names are one letter each: its size, then its offset in the folder.
    fn entry_of(cab: &[u8], k: usize) -> usize {
        u32::from_le_bytes(cab[16..20].try_into().unwrap()) as usize + k * 18
    }

    /// The scan of `cab` by a visitor that reads nothing of any member, under
    /// `max` bytes of scan: how it ended and what it was charged.
    fn declined(cab: &[u8], max: u64) -> (Result<Option<()>, LimitHit>, u64) {
        let mut budget = Budget::new(crate::Limits {
            max_scanned_bytes: max,
            scanned_bytes_flag: "--flag",
            ..crate::Limits::default()
        });
        let mut source = Cursor::new(cab.to_vec());
        let end = stream_cab(&mut source, &mut budget, &mut |_, _, _| None::<()>);
        (end, budget.scanned.get())
    }

    /// An offset in the directory that sends the reader past bytes of the
    /// folder is charged as they are decoded: a cabinet of a few KB cannot
    /// make a scan decode megabytes for nothing.
    #[test]
    fn a_gap_before_a_file_is_charged_as_it_is_decoded() {
        let mut cab = zeros_in_a_folder(&[("a", 100), ("z", 4 << 20), ("b", 16)]);
        assert!(cab.len() < 20_000, "{} bytes of cabinet", cab.len());
        // The big file is listed as an empty one: the 4 MiB it holds are a gap
        // between the end of the first file and the start of the last.
        let z = entry_of(&cab, 1);
        cab[z..z + 4].copy_from_slice(&0u32.to_le_bytes());
        let (end, charged) = declined(&cab, u64::MAX);
        assert!(matches!(end, Ok(None)), "{end:?}");
        assert_eq!(charged, 100 + (4 << 20));
        let (end, charged) = declined(&cab, 1 << 20);
        let hit = end.expect_err("the gap goes past the scan limit");
        assert_eq!(hit.kind, crate::LimitKind::MaxScanSize);
        assert!(hit.reason.contains("--flag"), "{}", hit.reason);
        // Stopped as the limit was crossed, a chunk past it at most.
        assert!(charged < (1 << 20) + 32 * 1024, "{charged}");
    }

    /// What a visitor leaves unread of a file is decoded by the reader to reach
    /// the next, and charged; after the last file it is not decoded at all.
    #[test]
    fn what_a_visitor_leaves_unread_is_charged_when_the_reader_goes_on() {
        let cab = zeros_in_a_folder(&[("a", 4 << 20), ("b", 16)]);
        let (end, charged) = declined(&cab, u64::MAX);
        assert!(matches!(end, Ok(None)), "{end:?}");
        assert_eq!(charged, 4 << 20);
        let (end, _) = declined(&cab, 1 << 20);
        let hit = end.expect_err("the rest of the first file goes past the scan limit");
        assert!(hit.reason.contains("--flag"), "{}", hit.reason);
        let cab = zeros_in_a_folder(&[("a", 16), ("b", 4 << 20)]);
        let (end, charged) = declined(&cab, u64::MAX);
        assert!(matches!(end, Ok(None)), "{end:?}");
        assert_eq!(charged, 16);
    }

    /// A visitor that reads every file is charged what it reads and no more:
    /// nothing is left to decode between the files.
    #[test]
    fn a_visitor_that_reads_every_file_is_charged_their_sizes_and_no_more() {
        let cab = zeros_in_a_folder(&[("a", 1000), ("b", 70_000), ("c", 5)]);
        let mut budget = Budget::new(crate::Limits::default());
        let mut source = Cursor::new(cab);
        let mut seen = Vec::new();
        stream_cab(&mut source, &mut budget, &mut |meta, content, _| {
            if let Some(crate::Member::Stream(r)) = content {
                let mut all = Vec::new();
                r.read_to_end(&mut all).unwrap();
                seen.push((meta.name.clone(), all.len()));
            }
            None::<()>
        })
        .unwrap();
        assert_eq!(
            seen,
            [("a".into(), 1000), ("b".into(), 70_000), ("c".into(), 5)]
        );
        assert_eq!(budget.scanned.get(), 71_005);
    }

    /// A cabinet whose `folders` folders of stored data are all the same
    /// blocks, with `reserve` bytes before the data of each block. Each of
    /// `files` is its folder and its size.
    fn shared(folders: u16, files: &[(u16, u32)], blocks: &[&[u8]], reserve: u8) -> Vec<u8> {
        let mut entries = Vec::new();
        for (folder, size) in files {
            entries.extend(size.to_le_bytes());
            entries.extend([0; 4]);
            entries.extend(folder.to_le_bytes());
            entries.extend([0; 6]);
            entries.extend(b"a\0");
        }
        let first_file = 40 + 8 * u32::from(folders);
        let first_block = first_file + entries.len() as u32;
        let mut cab = b"MSCF".to_vec();
        for field in [0, 0, 0, first_file, 0] {
            cab.extend(field.to_le_bytes());
        }
        cab.extend([3, 1]);
        for field in [folders, files.len() as u16, 4, 0, 0, 0] {
            cab.extend(field.to_le_bytes());
        }
        cab.extend([0, reserve]);
        for _ in 0..folders {
            cab.extend(first_block.to_le_bytes());
            cab.extend((blocks.len() as u16).to_le_bytes());
            cab.extend([0; 2]);
        }
        cab.extend(entries);
        for block in blocks {
            cab.extend([0; 4]);
            cab.extend((block.len() as u16).to_le_bytes().repeat(2));
            cab.extend(vec![b'R'; usize::from(reserve)]);
            cab.extend(*block);
        }
        cab
    }

    /// The bytes a cabinet reserves in each block for an application are not
    /// data of the folder.
    #[test]
    fn the_bytes_reserved_in_a_block_are_not_content() {
        for reserve in [0, 8, 255] {
            let cab = shared(1, &[(0, 11)], &[b"MALW", b"ARETEST"], reserve);
            let mut budget = Budget::new(crate::Limits::default());
            let got = crate::extract(Format::Cab, &cab, &mut budget).unwrap();
            assert_eq!(got.len(), 1);
            assert_eq!(got[0].data, b"MALWARETEST", "{reserve}");
        }
    }

    /// A stored block that holds less than its header says gives what it holds,
    /// and what the folder has after it is not read at the wrong offsets. A
    /// file that needs none of what is missing is whole.
    /// Of one that holds more, what is past its size is of no file.
    #[test]
    fn a_stored_block_that_is_not_the_size_it_says_shifts_no_file() {
        let read = |says: u16, size: u32| {
            let mut cab = shared(1, &[(0, size)], &[b"MALW", b"ARETEST"], 0);
            let first = u32::from_le_bytes(cab[40..44].try_into().unwrap()) as usize;
            cab[first + 6..first + 8].copy_from_slice(&says.to_le_bytes());
            let mut budget = Budget::new(crate::Limits::default());
            let got = crate::extract(Format::Cab, &cab, &mut budget).unwrap();
            (got[0].data.clone(), got[0].unsupported.is_some())
        };
        assert_eq!(read(9, 11), (b"MALW".to_vec(), true));
        assert_eq!(read(9, 4), (b"MALW".to_vec(), false));
        assert_eq!(read(3, 10), (b"MALARETEST".to_vec(), false));
        assert_eq!(read(0, 11), (b"MALWARETEST".to_vec(), false));
    }

    /// Folders that are the same blocks, which hold nothing, are charged for
    /// each reading of them, and so is a block decoded again for a byte of it.
    #[test]
    fn blocks_read_again_are_charged() {
        let one_each: Vec<_> = (0..40).map(|folder| (folder, 1)).collect();
        let nothing = shared(40, &one_each, &[&[][..]; 8000], 0);
        let block = [b'x'; 32 * 1024];
        let first_byte = shared(1, &[(0, 1); 40], &[&block], 0);
        for cab in [nothing, first_byte] {
            let run = |max_scanned_bytes| {
                let limits = crate::Limits {
                    max_scanned_bytes,
                    ..crate::Limits::default()
                };
                crate::extract(Format::Cab, &cab, &mut Budget::new(limits))
            };
            assert_eq!(run(4 << 20).unwrap().len(), 40);
            // What is read of the block, or what it decodes to, is less alone.
            assert!(!run(2 << 20).expect_err("read 40 times").is_corrupt());
        }
    }

    /// A folder that cannot be opened is an unreadable cabinet: damage, like
    /// the directory, not a limit.
    #[test]
    fn a_folder_that_cannot_be_opened_is_damage_not_a_limit() {
        let mut builder = ::cab::CabinetBuilder::new();
        builder
            .add_folder(::cab::CompressionType::None)
            .add_file("a.txt");
        let mut w = builder.build(Cursor::new(Vec::new())).unwrap();
        while let Some(mut f) = w.next_file().unwrap() {
            f.write_all(b"MALWARETEST").unwrap();
        }
        let cab = w.finish().unwrap().into_inner();
        // The first CFDATA record of the one folder, from its CFFOLDER entry.
        let at = u64::from(u32::from_le_bytes(cab[36..40].try_into().unwrap()));
        let mut source = NoSeekTo {
            inner: Cursor::new(cab),
            at,
        };
        let mut budget = Budget::new(crate::Limits::default());
        let e = stream_cab(&mut source, &mut budget, &mut |_, _, _| None::<()>)
            .expect_err("the folder cannot be opened");
        assert!(e.is_corrupt(), "{}", e.reason);
        assert!(e.reason.starts_with("cab folder"), "{}", e.reason);
    }
}

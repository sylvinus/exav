//! LZMA-alone (`.lzma`, the format of LZMA Utils before xz): a 13-byte header
//! (the properties byte, the dictionary size, the uncompressed size or all ones
//! when unknown) and one LZMA stream, which ends at the size or at an end
//! marker. There is no checksum. The header is read here, for the window the
//! dictionary gets ([`crate::lzma_window`]), and `lzma_rust2` decodes; the sniff
//! is in [`super::sniff`].
use std::io::{self, Cursor, Read};

use lzma_rust2::{Action, LzmaStream, Status};

use super::lzma::{
    ALONE_DICT_OVER_LIMIT as DICT_OVER_LIMIT, ALONE_HEADER as HEADER, SansIo, Windowed,
};
use crate::source::{ByteSource, Reader};
use crate::stream::{Visit, stream_single};
use crate::{Budget, LimitHit};

/// Memory [`starts_decodable`]'s decoder may take, in KiB: its dictionary is
/// 1 MiB, so this bounds the probability tables.
const MEM_LIMIT_KIB: u32 = 128 * 1024;

/// Bytes after the header that [`starts_decodable`] decodes.
const TRIAL_INPUT: usize = 64;

/// Bytes of output after which [`starts_decodable`] stops.
const TRIAL_OUTPUT: usize = 64 * 1024;

/// Whether the start of `d`, which has the header of an LZMA-alone stream,
/// decodes. The header is a few conditions that data made of small numbers
/// meets (the tables and the string pool of an installer database do), and
/// such data soon makes the decoder ask for a match before any output exists,
/// which no stream does. A start that is cut short is taken for a stream.
///
/// The dictionary is taken as 1 MiB, more than the output the trial makes, so
/// the header cannot make it allocate more.
pub(crate) fn starts_decodable(d: &[u8]) -> bool {
    let mut input = d[..d.len().min(13 + TRIAL_INPUT)].to_vec();
    if input.len() >= 5 {
        input[1..5].copy_from_slice(&(1u32 << 20).to_le_bytes());
    }
    let mut stream = LzmaStream::new_mem_limit(MEM_LIMIT_KIB, None);
    let mut out = [0u8; 4096];
    let (mut at, mut made) = (0, 0);
    loop {
        match stream.process(&input[at..], &mut out, Action::Run) {
            Err(_) => return false,
            Ok(r) => {
                at += r.bytes_consumed;
                made += r.bytes_produced;
                if r.status == Status::StreamEnd
                    || made >= TRIAL_OUTPUT
                    || (r.bytes_consumed == 0 && r.bytes_produced == 0)
                {
                    return true;
                }
            }
        }
    }
}

pub(crate) fn walk(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let mut source = Reader::new(src);
    let max_buffer = budget.limits().max_buffer_bytes;
    stream_single(&mut source, budget, visit, "lzma-content", &mut |r| {
        Ok(content_reader(r, max_buffer))
    })
}

/// The LZMA-alone stream read from `r`, decoded as it is read. A stream cut
/// short is damage here: the decoder keeps back the symbols of the last bytes
/// it has, which `xz -dc` writes.
///
/// The dictionary is the window [`crate::lzma_window`] gives for what the
/// header declares: a stream that declares more than that, and makes more than
/// the window, is a limit.
pub(crate) fn content_reader<'a, R: Read + 'a>(mut r: R, max_buffer: u64) -> Box<dyn Read + 'a> {
    let mut head = Vec::with_capacity(HEADER);
    if let Err(e) = (&mut r).take(HEADER as u64).read_to_end(&mut head) {
        return Box::new(Failed(Some(e)));
    }
    let Ok(h) = <[u8; HEADER]>::try_from(head.as_slice()) else {
        // Cut inside the header: the decoder says so.
        let stream = LzmaStream::new_mem_limit(u32::MAX, None);
        return Box::new(SansIo::new(Cursor::new(head), stream).cut_is_damage());
    };
    let declared = u32::from_le_bytes([h[1], h[2], h[3], h[4]]);
    let size = u64::from_le_bytes([h[5], h[6], h[7], h[8], h[9], h[10], h[11], h[12]]);
    let (dict, fits) = crate::lzma_window(declared, size, max_buffer);
    let stream = match LzmaStream::new_with_props(size, h[0], dict, None) {
        Ok(stream) => stream,
        Err(e) => return Box::new(Failed(Some(e))),
    };
    let decoded: Box<dyn Read + 'a> = Box::new(SansIo::new(r, stream).cut_is_damage());
    match fits {
        true => decoded,
        false => Box::new(Windowed::new(decoded, dict, DICT_OVER_LIMIT)),
    }
}

/// A reader whose first read fails with `e`.
struct Failed(Option<io::Error>);

impl Read for Failed {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        self.0.take().map_or(Ok(0), Err)
    }
}

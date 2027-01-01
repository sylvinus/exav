//! The JBIG2 streams of a PDF (T.88 Annex D.3) into rows of bits, through
//! hayro-jbig2, for the PDF reader and the image reader of exav-render, and what
//! the segments of a stream or a file declare, read before they are decoded.

pub use hayro_jbig2::{CancelHandle, DecodeError, DecodeSettings, File};

use hayro_jbig2::{FormatError, Globals, Page};

/// A stream, as a PDF holds it.
#[derive(Clone, Copy, Debug)]
pub struct Embedded<'a> {
    /// The segments of the page.
    pub data: &'a [u8],
    /// The stream `/JBIG2Globals` names.
    pub globals: Option<&'a [u8]>,
    /// The dictionary names globals that could not be read.
    pub globals_unread: bool,
}

/// How a stream is read, and what bounds it.
#[derive(Clone)]
pub struct How {
    /// What can be read of a stream that breaks the specification is given, and
    /// said to be damaged. Otherwise the stream is refused, but the last segment
    /// can be cut short.
    pub tolerant: bool,
    /// The size of the rows: a page of another size is cut or padded with white,
    /// and a stream cut before its page information is a white page. `None` for
    /// the size of the page.
    pub size: Option<(u32, u32)>,
    /// The bytes the decoder may hold.
    pub max_bytes: Option<u64>,
    /// The pixels the regions may declare together: decoding one costs time per
    /// pixel, wherever it lies on the page. With this bound, the bitmaps of the
    /// page and of its regions and the rows given also count together against
    /// `max_bytes`, before anything is decoded. A large page can have several
    /// regions of its size, so drawing one asks for none of this.
    pub max_region_pixels: Option<u64>,
    /// Asked now and then while the stream is decoded.
    pub stop: Option<CancelHandle>,
}

/// A page, 1 bit a pixel, 0 for black. Each row is a whole number of bytes, the
/// bits past its last pixel 0.
#[derive(Clone, Debug)]
pub struct Rows {
    /// Pixels in a row.
    pub width: u32,
    /// Rows.
    pub height: u32,
    /// The rows, one after the other.
    pub data: Vec<u8>,
    /// Part of the stream was not read. Only of a tolerant reading.
    pub damaged: bool,
}

/// Why a stream was not read.
#[derive(Clone, Copy, Debug)]
pub enum Error {
    /// The decoder's reason, its own memory count and a stop among them.
    Decode(DecodeError),
    /// What the stream declares is over [`How::max_bytes`] or
    /// [`How::max_region_pixels`]: it was not decoded.
    TooLarge,
}

impl From<DecodeError> for Error {
    fn from(e: DecodeError) -> Self {
        Self::Decode(e)
    }
}

const NO_PAGE: DecodeError = DecodeError::Format(FormatError::MissingPageInfo);

/// The page of a PDF's stream.
pub fn embedded(stream: Embedded<'_>, how: &How) -> Result<Rows, Error> {
    let Embedded {
        data,
        globals,
        globals_unread: unread,
    } = stream;
    if data.is_empty() || (unread && !how.tolerant) {
        return Err(NO_PAGE.into());
    }
    if let Some(size) = how.size {
        within(rows_len(size), how.max_bytes)?;
    }
    let clipped = (!how.tolerant).then(|| clip_last_segment(data)).flatten();
    let data = clipped.as_deref().unwrap_or(data);
    // Checked before the globals, whose symbol dictionaries are decoded as they
    // are read.
    let regions = how.max_region_pixels.map(|_| declared(data, globals));
    if let Some((pixels, _)) = regions {
        within(pixels, how.max_region_pixels)?;
    }
    let region_bytes = regions.map(|(_, bytes)| bytes);

    let mut settings = DecodeSettings {
        strict: true,
        // Also covers what the checks before decoding do not see.
        memory_limit: how
            .max_bytes
            .map(|max| usize::try_from(max).unwrap_or(usize::MAX)),
        cancel: how.stop.clone(),
    };
    // The decoder passes over what it cannot read without a word, so it is first
    // asked to refuse that.
    if !unread {
        match strict(data, globals, how, &settings, region_bytes) {
            Err(Error::Decode(e))
                if how.tolerant
                    && !matches!(e, DecodeError::Cancelled | DecodeError::MemoryLimitExceeded) => {}
            done => return done,
        }
    }
    settings.strict = false;
    let shared = globals.and_then(|globals| Globals::new(globals, &settings).ok());
    let page = Page::new_embedded(data, shared.as_ref(), &settings)?;
    rows(&page, how, region_bytes, true)
}

fn strict(
    data: &[u8],
    globals: Option<&[u8]>,
    how: &How,
    settings: &DecodeSettings,
    region_bytes: Option<u64>,
) -> Result<Rows, Error> {
    // The end of a line before `endstream` can be in the data.
    let ends = if how.tolerant { 2 } else { 0 };
    let shared = globals
        .map(|globals| without_newline(globals, ends, |g| Globals::new(g, settings)))
        .transpose()?;
    let page = without_newline(data, ends, |d| {
        Page::new_embedded(d, shared.as_ref(), settings)
    });
    match (page, how.size) {
        (Err(NO_PAGE), Some((width, height))) => Ok(Rows {
            width,
            height,
            data: end_rows(vec![0xFF; rows_len((width, height)) as usize], width),
            damaged: false,
        }),
        (page, _) => rows(&page?, how, region_bytes, false),
    }
}

/// `read` of `data`, or else of `data` without the end of line it ends with, up
/// to `ends` bytes of it, a byte at a time.
fn without_newline<'a, T>(
    mut data: &'a [u8],
    ends: usize,
    read: impl Fn(&'a [u8]) -> Result<T, DecodeError>,
) -> Result<T, DecodeError> {
    let mut found = read(data);
    for _ in 0..ends {
        let (Err(_), [rest @ .., b'\r' | b'\n']) = (&found, data) else {
            break;
        };
        data = rest;
        found = read(data);
    }
    found
}

/// `page` decoded. With `region_bytes`, they, the page's bitmap (rows of 32-bit
/// words) and the rows given must be within the bytes allowed.
fn rows(
    page: &Page<'_>,
    how: &How,
    region_bytes: Option<u64>,
    damaged: bool,
) -> Result<Rows, Error> {
    let (width, height) = how.size.unwrap_or((page.width(), page.height()));
    let out_len = rows_len((width, height));
    if let Some(region_bytes) = region_bytes {
        let bitmap = u64::from(page.width()).div_ceil(32) * 4 * u64::from(page.height());
        within(
            bitmap.saturating_add(region_bytes).saturating_add(out_len),
            how.max_bytes,
        )?;
    }
    let bitmap = page.decode()?;
    let stride = width.div_ceil(8) as usize;
    let mut out = vec![0xFF; out_len as usize];
    // The columns both the page and the rows have.
    let columns = width.min(bitmap.width()) as usize;
    for (to, row) in out.chunks_exact_mut(stride.max(1)).zip(bitmap.rows()) {
        // A word holds 32 pixels, the first in the high bit, black as 1.
        let black = row.iter().flat_map(|word| word.to_be_bytes());
        for (at, (to, black)) in to.iter_mut().zip(black).enumerate() {
            *to = white_after(black, columns.saturating_sub(at * 8));
        }
    }
    Ok(Rows {
        width,
        height,
        data: end_rows(out, width),
        damaged,
    })
}

/// Eight pixels of the decoder, black as 1, in the bits of [`Rows`], and white
/// after the first `left`: hayro-jbig2 does not say what is past the page.
fn white_after(black: u8, left: usize) -> u8 {
    let used = if left >= 8 { 0xFF } else { !(0xFF >> left) };
    !(black & used)
}

/// `rows` with the bits past the `width` pixels of each at 0.
fn end_rows(mut rows: Vec<u8>, width: u32) -> Vec<u8> {
    if !width.is_multiple_of(8) {
        let stride = width.div_ceil(8) as usize;
        let used = !(0xFF_u8 >> (width % 8));
        for last in rows.iter_mut().skip(stride - 1).step_by(stride) {
            *last &= used;
        }
    }
    rows
}

/// The size of the page, read from the segment headers alone.
pub fn frame(data: &[u8]) -> Option<(u32, u32)> {
    let page = Page::new_embedded(data, None, &DecodeSettings::default()).ok()?;
    Some((page.width(), page.height()))
}

/// The bytes of rows of 1 bit a pixel.
fn rows_len((width, height): (u32, u32)) -> u64 {
    u64::from(width.div_ceil(8)) * u64::from(height)
}

fn within(needed: u64, max: Option<u64>) -> Result<(), Error> {
    if max.is_some_and(|max| needed > max) {
        return Err(Error::TooLarge);
    }
    Ok(())
}

fn add(a: (u64, u64), b: (u64, u64)) -> (u64, u64) {
    (a.0.saturating_add(b.0), a.1.saturating_add(b.1))
}

/// A copy of `data` whose last segment, cut short, declares only the bytes
/// it has (or is left out, when its header is cut), or `None` when no
/// segment runs past the end. hayro-jbig2 refuses a segment shorter than its
/// declared length, and what follows the last one, such as an end of line.
fn clip_last_segment(data: &[u8]) -> Option<Vec<u8>> {
    let mut at = 0usize;
    loop {
        if at >= data.len() {
            return None;
        }
        let Some((length_at, h, length)) = segment_header(data, at) else {
            return Some(data[..at].to_vec());
        };
        if length == u32::MAX {
            return None;
        }
        let end = h.checked_add(length as usize)?;
        if end > data.len() {
            let mut out = data.to_vec();
            let have = (data.len() - h) as u32;
            out[length_at..length_at + 4].copy_from_slice(&have.to_be_bytes());
            return Some(out);
        }
        at = end;
    }
}

/// The pixels the regions of an embedded stream `data` and of its `globals`
/// declare ([`region_pixels`]).
pub fn declared_pixels(data: &[u8], globals: Option<&[u8]>) -> u64 {
    declared(data, globals).0
}

/// The pixels and the bitmap bytes of the regions of `data` and `globals`.
fn declared(data: &[u8], globals: Option<&[u8]>) -> (u64, u64) {
    let shared = globals.map_or((0, 0), |g| region_pixels(g, false, None));
    add(region_pixels(data, false, None), shared)
}

/// The pixels of the page bitmap that the page information segments of an
/// embedded stream `data` and of its `globals` declare (T.88 7.4.8), the
/// largest of them: hayro-jbig2 allocates the bitmap of one of them, the
/// size the stream gives, not the image dictionary's. A height of
/// `0xFFFFFFFF` is the last row of the end of stripe segments plus one, as
/// hayro-jbig2 reads it (0 pixels when there is none).
pub fn declared_page_pixels(data: &[u8], globals: Option<&[u8]>) -> u64 {
    let mut pages = Vec::new();
    let mut stripes = 0u64;
    for part in globals.into_iter().chain([data]) {
        let be32 = |at: usize| be32(part, at).map(u64::from);
        let mut at = 0;
        while let Some((_, h, length)) = segment_header(part, at) {
            match part[at + 4] & 0x3F {
                48 => pages.extend(be32(h).zip(be32(h + 4))),
                50 => stripes = stripes.max(be32(h).map_or(0, |last| last + 1)),
                _ => {}
            }
            match segment_end(part, h, length) {
                Some(end) => at = end,
                None => break,
            }
        }
    }
    pages
        .into_iter()
        .map(|(width, height)| {
            let height = if height == u64::from(u32::MAX) {
                stripes
            } else {
                height
            };
            width * height
        })
        .max()
        .unwrap_or(0)
}

/// The pixels of the bitmaps the region segments of `segments` declare
/// (T.88 7.4.1: text, halftone, generic and refinement regions), which
/// hayro-jbig2 decodes at their declared size, up to 65,535 by 65,535,
/// wherever they lie on the page, and the bytes of those bitmaps (rows of
/// 32-bit words). A symbol dictionary that declares more
/// new symbols than its length can hold counts as `u64::MAX` for both: the
/// decoder goes on decoding symbols from what is left of the stream, and 243
/// bytes took it two minutes and 7 GB. `random_access`: every header comes
/// first, up to an end of file segment, then every data part (Annex D.2);
/// otherwise each header is followed by its data. With `page`, only the
/// segments of that page and those of no page (0) count, which are the ones
/// decoded for it.
pub fn region_pixels(segments: &[u8], random_access: bool, page: Option<u32>) -> (u64, u64) {
    // T.88 7.4.2.1: flags, the adaptive template pixels (none for Huffman
    // coding), the refinement ones, then the numbers of exported and new
    // symbols. A real symbol takes more than a byte of the stream.
    let too_many_symbols = |data_at: usize, length: u32| {
        let Some(flags) = segments.get(data_at..).and_then(|d| d.first_chunk()) else {
            return false;
        };
        let flags = u16::from_be_bytes(*flags);
        let (huffman, aggregate) = (flags & 1 != 0, flags & 2 != 0);
        let template = flags >> 10 & 3;
        let refinement_template = flags >> 12 & 1;
        let mut at = data_at + 2;
        if !huffman {
            at += if template == 0 { 8 } else { 2 };
        }
        if aggregate && refinement_template == 0 {
            at += 4;
        }
        be32(segments, at + 4)
            .is_some_and(|new| u64::from(new) > u64::from(length).saturating_mul(8) + 64)
    };
    let size = |data_at: usize| {
        let width = u64::from(be32(segments, data_at)?);
        let height = u64::from(be32(segments, data_at.checked_add(4)?)?);
        Some((width * height, width.div_ceil(32) * 4 * height))
    };
    let is_region = |flags: u8| {
        matches!(
            flags & 0x3F,
            4 | 6 | 7 | 20 | 22 | 23 | 36 | 38 | 39 | 40 | 42 | 43
        )
    };
    let mut total = (0u64, 0u64);
    let mut at = 0;
    // Random access: (flags, data length) of each header, then the data.
    let mut headers = Vec::new();
    // Counts the segment whose data is at `data_at`. Returns where it ends, and
    // `Err` for a dictionary that cannot hold its symbols.
    let mut count = |flags: u8, of: u32, data_at: usize, length: u32| {
        if page.is_none_or(|page| of == page || of == 0) {
            if is_region(flags) {
                total = add(total, size(data_at).unwrap_or((0, 0)));
            } else if flags & 0x3F == 0 && too_many_symbols(data_at, length) {
                return Err(());
            }
        }
        Ok(segment_end(segments, data_at, length))
    };
    while let Some((length_at, h, length)) = segment_header(segments, at) {
        let flags = segments[at + 4];
        let of = if flags & 0x40 != 0 {
            be32(segments, length_at - 4).unwrap_or(0)
        } else {
            u32::from(segments[length_at - 1])
        };
        if random_access {
            headers.push((flags, of, length));
            at = h;
            if flags & 0x3F == 51 {
                break;
            }
            continue;
        }
        match count(flags, of, h, length) {
            Ok(Some(end)) => at = end,
            Ok(None) => break,
            Err(()) => return (u64::MAX, u64::MAX),
        }
    }
    for (flags, of, length) in headers {
        match count(flags, of, at, length) {
            Ok(Some(end)) => at = end,
            Ok(None) => break,
            Err(()) => return (u64::MAX, u64::MAX),
        }
    }
    total
}

/// Where the segment whose data is at `at` ends. One of unknown length (T.88
/// 7.2.7) is a generic region that ends with a marker and its count of rows,
/// looked for as hayro-jbig2 does.
fn segment_end(data: &[u8], at: usize, length: u32) -> Option<usize> {
    if length != u32::MAX {
        return at.checked_add(length as usize);
    }
    // After the size and place of the region, its flags and its adaptive
    // template pixels, which can look like the marker.
    let flags = *data.get(at.checked_add(17)?)?;
    let (marker, pixels) = match (flags & 1 != 0, flags >> 1 & 3, flags & 0x10 != 0) {
        (true, _, _) => ([0, 0], 0),
        (false, 0, false) => ([0xFF, 0xAC], 8),
        (false, 0, true) => ([0xFF, 0xAC], 24),
        (false, _, _) => ([0xFF, 0xAC], 2),
    };
    let from = at + 18 + pixels;
    let coded = data.get(from..)?;
    let found = coded.windows(2).position(|w| w == marker)?;
    Some(from + found + 6)
}

/// The segment header at `at`: where its data length is, where its data
/// starts, and that length.
fn segment_header(data: &[u8], at: usize) -> Option<(usize, usize, u32)> {
    // T.88 7.2: number, flags, referred-to segments, page association,
    // data length.
    let number = be32(data, at)?;
    let flags = *data.get(at.checked_add(4)?)?;
    let mut h = at + 5;
    let first = *data.get(h)?;
    let referred = if first >> 5 == 7 {
        let count = be32(data, h)? & 0x1FFF_FFFF;
        h = h.checked_add(4 + (count as usize + 1).div_ceil(8))?;
        count as usize
    } else {
        h += 1;
        usize::from(first >> 5)
    };
    let size = match number {
        0..=256 => 1,
        257..=65536 => 2,
        _ => 4,
    };
    h = h
        .checked_add(referred.checked_mul(size)?)?
        .checked_add(if flags & 0x40 != 0 { 4 } else { 1 })?;
    let length = be32(data, h)?;
    Some((h, h + 4, length))
}

fn be32(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*data.get(at..)?.first_chunk()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One segment of page 1: its header and its data.
    fn segment(number: u32, kind: u8, data: &[u8]) -> Vec<u8> {
        let mut out = number.to_be_bytes().to_vec();
        out.extend([kind, 0, 1]);
        out.extend((data.len() as u32).to_be_bytes());
        out.extend(data);
        out
    }

    /// The information of a white page of 10 by 2.
    fn page() -> Vec<u8> {
        page_with(0)
    }

    /// That page with these flags; 4 is for a black one.
    fn page_with(flags: u8) -> Vec<u8> {
        let mut data = [10u32, 2, 0, 0].map(u32::to_be_bytes).concat();
        data.extend([flags, 0, 0]);
        segment(0, 48, &data)
    }

    /// A symbol dictionary with no symbols in it that says it has `new`.
    fn dictionary(new: u32) -> Vec<u8> {
        let mut data = vec![0; 14];
        data.extend(new.to_be_bytes());
        data.extend([0; 16]);
        segment(1, 0, &data)
    }

    fn how(tolerant: bool) -> How {
        How {
            tolerant,
            size: None,
            max_bytes: Some(1 << 20),
            max_region_pixels: Some(1 << 20),
            stop: None,
        }
    }

    fn read(data: &[u8], globals: Option<&[u8]>, how: &How) -> Result<Rows, Error> {
        let stream = Embedded {
            data,
            globals,
            globals_unread: false,
        };
        embedded(stream, how)
    }

    #[test]
    fn the_rows_have_the_size_of_the_page_or_the_one_asked() {
        let rows = read(&page(), None, &how(true)).unwrap();
        assert_eq!((rows.width, rows.height, rows.damaged), (10, 2, false));
        assert_eq!(rows.data, [0xFF, 0b1100_0000].repeat(2));
        let asked = How {
            size: Some((17, 3)),
            ..how(false)
        };
        let rows = read(&page_with(4), None, &asked).unwrap();
        let black = [0, 0b0011_1111, 0x80];
        assert_eq!(rows.data, [black, black, [0xFF, 0xFF, 0x80]].concat());
    }

    #[test]
    fn what_is_past_the_page_is_white() {
        assert_eq!(
            [0, 3, 8, 20].map(|left| white_after(0xFF, left)),
            [0xFF, 0b0001_1111, 0, 0]
        );
    }

    /// Both readings refuse a page whose regions, or whose globals, are over the
    /// bound, from the headers.
    #[test]
    fn regions_over_the_bound_are_refused() {
        let mut region = [2048u32, 2048, 0, 0].map(u32::to_be_bytes).concat();
        region.extend([0; 40]);
        let regions = [page(), segment(1, 38, &region)].concat();
        let globals = dictionary(u32::MAX);
        for tolerant in [false, true] {
            for (data, globals) in [(&regions, None), (&page(), Some(&globals[..]))] {
                let got = read(data, globals, &how(tolerant));
                assert!(matches!(got, Err(Error::TooLarge)), "{tolerant}: {got:?}");
            }
        }
    }

    /// The globals are damaged: the page is refused, or given without them.
    #[test]
    fn a_page_is_read_without_globals_that_do_not_decode() {
        let globals = segment(1, 0, &[0; 3]);
        assert!(matches!(
            read(&page(), Some(&globals), &how(false)),
            Err(Error::Decode(_))
        ));
        let rows = read(&page(), Some(&globals), &how(true)).unwrap();
        assert!(rows.damaged);
        assert_eq!(rows.data, [0xFF, 0b1100_0000].repeat(2));
    }

    /// A stream with no page information is a white page of the size asked.
    #[test]
    fn a_stream_with_no_page_is_white_at_the_size_asked() {
        let asked = How {
            size: Some((10, 2)),
            ..how(false)
        };
        let rows = read(&page()[..8], None, &asked).unwrap();
        assert_eq!(rows.data, [0xFF, 0b1100_0000].repeat(2));
        assert!(read(&page()[..8], None, &how(true)).is_err());
    }

    #[test]
    fn an_end_of_line_after_the_segments_is_no_damage() {
        let data = [&page()[..], b"\r\n"].concat();
        for tolerant in [false, true] {
            assert!(!read(&data, None, &how(tolerant)).unwrap().damaged);
        }
        let longer = [&page()[..], b"\r\n\r\n"].concat();
        assert!(read(&longer, None, &how(true)).unwrap().damaged);
    }
}

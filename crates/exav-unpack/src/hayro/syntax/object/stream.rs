//! Streams.

use crate::hayro::smallvec::SmallVec;
use crate::hayro::syntax::byte_reader::StreamEnding;
use crate::hayro::syntax::crypto::DecryptionTarget;
use crate::hayro::syntax::filter::Filter;
use crate::hayro::syntax::object::Dict;
use crate::hayro::syntax::object::Name;
use crate::hayro::syntax::object::dict::keys::{
    DECODE_PARMS, DP, EMBEDDED_FILE, F, FILTER, IDENTITY, LENGTH, NAME, SUBTYPE, TYPE, XREF,
};
use crate::hayro::syntax::object::{Array, ObjectIdentifier};
use crate::hayro::syntax::object::{Object, ObjectLike, ObjectRefLike};
use crate::hayro::syntax::reader::Reader;
use crate::hayro::syntax::reader::{Readable, ReaderContext, ReaderExt, Skippable};
use crate::hayro::syntax::sync::OnceLock;
use crate::hayro::syntax::trivia::is_white_space_character;
use crate::hayro::syntax::walk::{find_header, header_ahead};
use alloc::borrow::Cow;
use alloc::vec::Vec;
use core::fmt::{Debug, Display, Formatter};
use std::sync::Arc;

struct FiltersAndParams<'a> {
    filters: SmallVec<[Filter; 2]>,
    params: SmallVec<[Dict<'a>; 2]>,
}

/// Data with all but the last filter applied, and that filter.
#[cfg(feature = "pdf-pages")]
pub type BeforeLast<'a> = (Cow<'a, [u8]>, Option<(Filter, Dict<'a>)>);

/// A stream of arbitrary data.
#[derive(Clone)]
pub struct Stream<'a> {
    dict: Dict<'a>,
    data: &'a [u8],
}

impl PartialEq for Stream<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.dict == other.dict && self.data == other.data
    }
}

/// What decoding a stream within a bound produced.
#[derive(Default)]
pub struct Decoded {
    /// The data of the stream before its filters, decrypted: how many bytes.
    pub(crate) raw_len: u64,
    /// The data decoded, up to a failure or an unknown filter.
    pub data: Vec<u8>,
    /// The output was cut at the bound.
    pub truncated: bool,
    /// A filter was given data it could do nothing with: nothing came out of
    /// it. Distinct from a stream that decodes to nothing, which is legal.
    pub(crate) failed: bool,
    /// A filter decoded part of its input and met damage after that: `data`
    /// holds what came before it.
    pub(crate) part_way: bool,
    /// The chain names a filter that is neither decoded here nor an image
    /// codec, has a filter after an image codec, or has a predictor that
    /// cannot be read: what follows was not reached, and `data` is not the
    /// content.
    pub(crate) unknown_filter: bool,
}

/// Says whether a decoding must stop. Asked now and then while it runs.
pub type StopCheck = Arc<dyn Fn() -> bool + Send + Sync>;

/// Additional parameters for decoding images.
#[cfg(feature = "pdf-pages")]
#[derive(Clone, Default)]
pub struct ImageDecodeParams {
    /// Whether the color space of the image is an indexed color space.
    pub is_indexed: bool,
    /// The components per channel of the image, if that information is available.
    pub num_components: Option<u8>,
    /// A hint for the desired image dimensions.
    pub target_dimension: Option<(u32, u32)>,
    /// The width of the image as indicated by the image dictionary.
    pub width: u32,
    /// The height of the image as indicated by the image dictionary.
    pub height: u32,
    /// What a codec that bounds its own memory may hold; `None` is no bound.
    pub memory_limit: Option<usize>,
    /// Stops the decoders whose time the size of the picture does not bound:
    /// JPEG, JPEG 2000, JBIG2 and fax.
    pub stop: Option<StopCheck>,
}

impl<'a> Stream<'a> {
    /// A stream of `data`, as `dict` says it is encoded.
    pub fn new(data: &'a [u8], dict: Dict<'a>) -> Self {
        Self { dict, data }
    }

    /// The filters of the stream in order, with the parameters of each; a name
    /// that is no filter this reader knows is `None`.
    pub fn chain(&self) -> SmallVec<[(Option<Filter>, Dict<'a>); 2]> {
        let mut chain = SmallVec::new();

        // A name that is no filter at all (a number, a string) is not one, but
        // a name that names an unknown filter is.
        if let Some(name) = self
            .dict
            .get::<Name<'_>>(F)
            .or_else(|| self.dict.get::<Name<'_>>(FILTER))
        {
            let params = self
                .dict
                .get::<Dict<'_>>(DP)
                .or_else(|| self.dict.get::<Dict<'_>>(DECODE_PARMS))
                .unwrap_or_default();

            chain.push((Filter::from_name(name), params));
        } else if let Some(filters) = self
            .dict
            .get::<Array<'_>>(F)
            .or_else(|| self.dict.get::<Array<'_>>(FILTER))
        {
            let mut params = self
                .dict
                .get::<Array<'_>>(DP)
                .or_else(|| self.dict.get::<Array<'_>>(DECODE_PARMS))
                .map(|a| a.iter::<Object<'_>>());

            for item in filters.raw_iter() {
                let params = params
                    .as_mut()
                    .and_then(|p| p.next())
                    .and_then(|p| p.into_dict())
                    .unwrap_or_default();

                // An entry that is no name is a filter this reader does not know.
                let name = item
                    .resolve(self.dict.ctx())
                    .and_then(|o: Object<'a>| o.into_name());
                chain.push((name.and_then(Filter::from_name), params));
            }
        } else if self.dict.contains_key(FILTER) {
            // A filter that names nothing (a missing object, a number).
            chain.push((None, Dict::default()));
        }

        chain
    }

    fn filters_and_params(&self) -> FiltersAndParams<'a> {
        let mut collected_filters = SmallVec::new();
        let mut collected_params = SmallVec::new();

        for (filter, params) in self.chain() {
            if let Some(filter) = filter {
                collected_filters.push(filter);
                collected_params.push(params);
            }
        }

        FiltersAndParams {
            filters: collected_filters,
            params: collected_params,
        }
    }

    /// The data of the stream decoded through its filters, none of it more than
    /// `cap` bytes, and what happened on the way. An image codec ends the
    /// chain with the bytes it was given, and the predictor of an image is not
    /// undone: both are for the decoder of the image. A filter this reader
    /// does not know ends the chain too, and is said.
    pub fn decode_bounded(&self, cap: u64, inline_image: bool) -> Decoded {
        let raw = self.raw_data();
        let chain = self.chain();
        let image = inline_image
            || self
                .dict
                .get::<Name<'_>>(SUBTYPE)
                .is_some_and(|n| n.as_str() == "Image");
        let raw_len = raw.len() as u64;
        let mut out = Decoded {
            raw_len,
            data: raw.into_owned(),
            ..Decoded::default()
        };
        for (i, (filter, params)) in chain.iter().enumerate() {
            let Some(filter) = filter else {
                out.unknown_filter = true;
                break;
            };
            match filter {
                // The identity crypt filter, which every reader passes over:
                // what a `Crypt` before `FlateDecode` leaves is still to be
                // inflated. A named one is applied when the stream is read,
                // unless its method is not known.
                Filter::Crypt => {
                    if i == 0
                        && let Some(name) = params.get::<Name<'_>>(NAME)
                        && self.dict.ctx().xref().leaves_closed(&name)
                    {
                        out.unknown_filter = true;
                        break;
                    }
                    continue;
                }
                Filter::DctDecode
                | Filter::JpxDecode
                | Filter::Jbig2Decode
                | Filter::CcittFaxDecode => {
                    // A filter after it works on the pixels, which are not
                    // made here.
                    out.unknown_filter = chain[i + 1..]
                        .iter()
                        .any(|(next, _)| *next != Some(Filter::Crypt));
                    break;
                }
                _ => {}
            }
            let Some(step) = filter.decode_step(&out.data, params, cap, !image) else {
                break;
            };
            out.failed |= step.failed;
            out.part_way |= step.part_way;
            out.data = step.data;
            if step.truncated {
                out.truncated = true;
                self.dict.ctx().xref().counters().set_cut();
                break;
            }
            if step.predictor_unreadable {
                out.unknown_filter = true;
                break;
            }
        }
        if out.data.len() as u64 > cap {
            out.data
                .truncate(usize::try_from(cap).unwrap_or(usize::MAX));
            out.truncated = true;
            self.dict.ctx().xref().counters().set_cut();
        }
        out
    }

    /// How many bytes of the file the stream's data is.
    pub(crate) fn data_len(&self) -> usize {
        self.data.len()
    }

    /// Return the decrypted but undecoded data of the stream.
    pub fn raw_data(&self) -> Cow<'a, [u8]> {
        let ctx = self.dict.ctx();

        // A cross-reference stream is not encrypted, nor is a metadata stream
        // of a document that says its metadata is not (`/EncryptMetadata
        // false`), whichever object the catalog names as its metadata.
        let kind = self.dict.get::<Name<'_>>(TYPE);
        if ctx.xref().needs_decryption(ctx)
            && kind.as_deref() != Some(XREF)
            && !(ctx.xref().leaves_metadata_clear()
                && kind.as_ref().is_some_and(|k| k.as_str() == "Metadata"))
        {
            let crypt_filter = self.crypt_filter();
            let target = match &crypt_filter {
                Some(name) => DecryptionTarget::Named(name),
                None if kind.as_deref() == Some(EMBEDDED_FILE) => DecryptionTarget::File,
                None => DecryptionTarget::Stream,
            };

            match self.dict.obj_id() {
                Some(obj_id) => Cow::Owned(
                    ctx.xref()
                        .decrypt(obj_id, self.data, target)
                        // TODO: MAybe an error would be better?
                        .unwrap_or_default(),
                ),
                None => Cow::Borrowed(self.data),
            }
        } else {
            Cow::Borrowed(self.data)
        }
    }

    /// Return the raw, underlying dictionary of the stream.
    pub fn dict(&self) -> &Dict<'a> {
        &self.dict
    }

    /// Return the object identifier of the stream.
    pub fn obj_id(&self) -> ObjectIdentifier {
        self.dict
            .obj_id()
            .unwrap_or_else(|| ObjectIdentifier::new(0, 0))
    }

    /// Return the filters that are applied to the stream.
    pub fn filters(&self) -> SmallVec<[Filter; 2]> {
        self.filters_and_params().filters
    }

    /// Return the decoded data of a stream that doesn't use an image filter.
    pub fn decoded_data(&self) -> Result<Cow<'a, [u8]>, DecodeFailure> {
        if self.filters().iter().any(Filter::is_image_codec) {
            return Err(DecodeFailure::ImageDecode);
        }

        self.apply_filters(&self.filters_and_params(), usize::MAX)
    }

    /// The data of the stream with every filter but the last applied, and the
    /// last one with its parameters.
    #[cfg(feature = "pdf-pages")]
    pub fn before_last_filter(&self) -> Result<BeforeLast<'a>, DecodeFailure> {
        // Past a filter that is not known, the data is not what it should be.
        if self.chain().iter().any(|(filter, _)| filter.is_none()) {
            return Err(DecodeFailure::StreamDecode);
        }
        let chain = self.filters_and_params();
        // A `Crypt` filter was applied when the data was read.
        let last = chain
            .filters
            .last()
            .copied()
            .zip(chain.params.last().cloned())
            .filter(|(filter, _)| *filter != Filter::Crypt);
        let count = chain.filters.len().saturating_sub(1);
        // Pixels are no input for another filter, and the caller checks the
        // size of a picture for the last filter only.
        if chain.filters[..count].iter().any(Filter::is_image_codec) {
            return Err(DecodeFailure::ImageDecode);
        }
        let data = self.apply_filters(&chain, count)?;
        Ok((data, last))
    }

    fn apply_filters(
        &self,
        filters_and_params: &FiltersAndParams<'a>,
        count: usize,
    ) -> Result<Cow<'a, [u8]>, DecodeFailure> {
        if matches!(
            self.dict.get::<Object<'_>>(F),
            Some(Object::String(_) | Object::Dict(_))
        ) {
            return Err(DecodeFailure::StreamDecode);
        }

        let mut data = self.raw_data();

        for (i, (filter, params)) in filters_and_params
            .filters
            .iter()
            .zip(filters_and_params.params.iter())
            .enumerate()
            .take(count)
        {
            if i == 0 && *filter == Filter::Crypt {
                continue;
            }

            let cap = self.dict.ctx().xref().counters().max_decoded();
            let new = filter.apply(&data, params, cap).inspect_err(|e| {
                if matches!(e, DecodeFailure::TooLarge) {
                    let counters = self.dict.ctx().xref().counters();
                    counters.set_cut();
                    counters.add_work(cap);
                }
            })?;
            self.dict.ctx().xref().counters().add_work(new.len() as u64);
            data = Cow::Owned(new);
        }

        Ok(data)
    }

    fn crypt_filter(&self) -> Option<Name<'a>> {
        let FiltersAndParams { filters, params } = self.filters_and_params();

        (filters.first() == Some(&Filter::Crypt)).then(|| {
            params
                .first()
                .and_then(|params| params.get::<Name<'a>>(NAME))
                .unwrap_or(Name::new_unescaped(IDENTITY))
        })
    }
}

impl Debug for Stream<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "Stream (len: {:?})", self.data.len())
    }
}

impl Display for Stream<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "Stream (len: {})", self.data.len())
    }
}

impl Skippable for Stream<'_> {
    fn skip(_: &mut Reader<'_>, _: bool) -> Option<()> {
        // A stream can never appear in a dict/array, so it should never be skipped.

        None
    }
}

impl<'a> Readable<'a> for Stream<'a> {
    /// A stream written directly as a value in a dictionary, which the format
    /// does not allow; pdf.js reads it. It has no object number: it is not
    /// decrypted, nor told from another by the number of the object around it.
    fn read(r: &mut Reader<'a>, ctx: &ReaderContext<'a>) -> Option<Self> {
        let mut ctx = ctx.clone();
        ctx.clear_obj_number();
        Self::read_indirect(r, &ctx)
    }

    fn read_indirect(r: &mut Reader<'a>, ctx: &ReaderContext<'a>) -> Option<Self> {
        let dict = r.read_with_context::<Dict<'_>>(ctx)?;
        read_data(r, ctx, dict)
    }
}

#[derive(Debug, Copy, Clone)]
/// A failure that can occur during decoding a data stream.
pub enum DecodeFailure {
    /// An image stream failed to decode.
    ImageDecode,
    /// A data stream failed to decode.
    StreamDecode,
    /// A failure occurred while decrypting a file.
    Decryption,
    /// A stream decoded to more than the bound of the document and was cut.
    TooLarge,
    /// An unknown failure occurred.
    Unknown,
}

/// An image color space.
#[cfg(feature = "pdf-pages")]
#[derive(Debug, Copy, Clone)]
pub enum ImageColorSpace {
    /// Grayscale color space.
    Gray,
    /// RGB color space.
    Rgb,
    /// CMYK color space.
    Cmyk,
    /// An unknown color space.
    Unknown(u8),
}

/// What an image codec gave.
#[cfg(feature = "pdf-pages")]
pub struct ImageData {
    /// The rows of samples, each a whole number of bytes.
    pub data: Vec<u8>,
    /// An optional alpha channel of the image.
    pub alpha: Option<Vec<u8>>,
    /// The color space of the image.
    pub color_space: Option<ImageColorSpace>,
    /// The bits per component of the image.
    pub bits_per_component: u8,
    /// The width of the image.
    pub width: u32,
    /// The height of the image.
    pub height: u32,
    /// The stream is cut or damaged, and part of the picture is missing.
    pub damaged: bool,
}

const END: &[u8] = b"endstream";

/// Bytes looked through for the end of the `stream` keyword's line, when no
/// end of line follows the keyword. Past them the data starts after the blanks
/// that follow the keyword.
///
/// This and [`MAX_BLANK_AFTER_LENGTH`] say how a damaged stream is understood,
/// as a grammar does, so they are not settings: a stream past either is still
/// read.
const MAX_KEYWORD_LINE: usize = 1024;

/// Bytes of white space looked past after the `/Length` bytes of a stream with
/// no `endstream` there. Past them `/Length` is not taken on what follows it:
/// the first `endstream` ends the stream, or else the next object.
const MAX_BLANK_AFTER_LENGTH: usize = 256;

/// Where each `endstream` of a file is, found once, when first asked for. A
/// search from each stream to the end of the file would take quadratic time.
#[derive(Debug, Default)]
pub(crate) struct EndMarks(OnceLock<Marks>);

#[derive(Debug)]
struct Marks {
    /// The address and length of the data the marks are of.
    of: (usize, usize),
    /// For each `endstream`: where the white space before it starts, and
    /// where it is.
    at: Vec<(usize, usize)>,
}

impl EndMarks {
    /// The first `endstream` of `data` at or after `from`: where the white
    /// space before it starts (`from` at least), and where it is.
    pub(crate) fn next(&self, data: &[u8], from: usize) -> Option<(usize, usize)> {
        let of = (data.as_ptr() as usize, data.len());
        let marks = self.0.get_or_init(|| Marks {
            of,
            at: memchr::memmem::find_iter(data, END)
                .map(|at| (trim_trailing_ascii_whitespace(&data[..at]), at))
                .collect(),
        });
        if marks.of != of {
            return search_end(data, from);
        }
        let next = marks.at.partition_point(|&(_, at)| at < from);
        marks.at.get(next).map(|&(blank, at)| (blank.max(from), at))
    }
}

/// What [`EndMarks::next`] gives, searched for.
pub(crate) fn search_end(data: &[u8], from: usize) -> Option<(usize, usize)> {
    let found = memchr::memmem::find(data.get(from..)?, END)?;
    let blank = trim_trailing_ascii_whitespace(&data[from..from + found]);
    Some((from + blank, from + found))
}

/// Reads the `stream` keyword, with one damaged byte in it or none
/// (`stre\0m`). No viewer is known to read a damaged one.
pub(crate) fn forward_keyword(r: &mut Reader<'_>) -> Option<()> {
    let found = r.peek_bytes(6)?;
    let damaged = found.iter().zip(b"stream").filter(|(a, b)| a != b).count();
    if damaged > 1 {
        return None;
    }
    r.read_bytes(6)?;
    Some(())
}

/// Where the data of a stream may start, after its `stream` keyword: after the
/// end of line, which some writers put after blanks. With no end of line there,
/// after the blanks; the second value is then where the next line starts, which
/// is where pdf.js starts the data.
fn data_starts(r: &mut Reader<'_>) -> (usize, Option<usize>) {
    while matches!(r.peek_byte(), Some(b' ' | b'\t')) {
        r.read_byte();
    }
    if r.read_eol().is_some() {
        return (r.offset(), None);
    }
    let start = r.offset();
    let rest = r.data.get(start..).unwrap_or_default();
    let line = &rest[..rest.len().min(MAX_KEYWORD_LINE)];
    let next = memchr::memchr2(b'\n', b'\r', line).map(|n| {
        let crlf = rest[n] == b'\r' && rest.get(n + 1) == Some(&b'\n');
        start + n + 1 + usize::from(crlf)
    });
    (start, next)
}

/// Reads the `stream` keyword and the data after it. A stream that does not end
/// where its `/Length` says is read all the same, and the reader notes how its
/// end was found ([`StreamEnding`]).
fn read_data<'a>(
    r: &mut Reader<'a>,
    ctx: &ReaderContext<'a>,
    dict: Dict<'a>,
) -> Option<Stream<'a>> {
    r.skip_white_spaces_and_comments();
    forward_keyword(r)?;
    let (start, next_line) = data_starts(r);
    let data = r.data;
    let length = dict
        .get::<u32>(LENGTH)
        .and_then(|n| usize::try_from(n).ok());
    // Where `length` bytes from `from` end, when the file holds them.
    let fits = |from: usize| from.checked_add(length?).filter(|&end| end <= data.len());

    let starts = || core::iter::once(start).chain(next_line);
    for from in starts() {
        if let Some(end) = fits(from)
            && let Some((blank, at)) = ctx.end_mark(data, end)
            && blank <= end
        {
            r.jump(at + END.len());
            return Some(Stream::new(&data[from..end], dict));
        }
    }

    let declared = starts().find_map(|from| {
        fits(from)
            .filter(|&end| ends_there(data, end))
            .map(|end| (from, end))
    });
    let (from, end, after) = match (declared, ctx.end_mark(data, start)) {
        // The `/Length` bytes, when they reach at least as far as the first
        // `endstream`, or there is none, and what follows them ends a stream.
        (Some((from, end)), mark) if mark.is_none_or(|(blank, _)| end >= blank) => (from, end, end),
        (_, Some((blank, at))) => {
            r.stream_ending = StreamEnding::Searched;
            (start, blank, at + END.len())
        }
        (_, None) => {
            let header = find_header(data, start);
            let stop = header.map_or(data.len(), |h| h.start);
            r.stream_ending = match header {
                Some(_) => StreamEnding::Cut,
                None => StreamEnding::Searched,
            };
            let end = start + without_end_words(&data[start..stop]).len();
            (start, end, end)
        }
    };
    r.jump(after);
    Some(Stream::new(&data[from..end], dict))
}

/// Whether `data` at `at`, past white space, is what comes after the data of a
/// stream that has no `endstream`: the end of the file, a misspelt
/// `endstream`, an `endobj`, the next object or the cross-reference data.
fn ends_there(data: &[u8], at: usize) -> bool {
    let rest = data.get(at..).unwrap_or_default();
    let blank = rest
        .iter()
        .take(MAX_BLANK_AFTER_LENGTH)
        .take_while(|&&b| is_white_space_character(b))
        .count();
    let rest = &rest[blank..];
    let Some(&first) = rest.first() else {
        return true;
    };
    [
        &b"ends"[..],
        b"enst",
        b"endobj",
        b"xref",
        b"trailer",
        b"startxref",
        b"%%EOF",
    ]
    .iter()
    .any(|word| rest.starts_with(word))
        // A header is short: no more of the file is looked through for one.
        || (!is_white_space_character(first) && header_ahead(&rest[..rest.len().min(64)], 0))
}

/// `data` without the white space, misspelt `endstream` and `endobj` it ends
/// with.
fn without_end_words(mut data: &[u8]) -> &[u8] {
    loop {
        data = &data[..trim_trailing_ascii_whitespace(data)];
        let letters = data
            .iter()
            .rev()
            .take_while(|b| b.is_ascii_alphabetic())
            .count();
        let (before, word) = data.split_at(data.len() - letters);
        if !(word == b"endobj" || word.starts_with(b"ends") || word.starts_with(b"enst")) {
            return data;
        }
        data = before;
    }
}

fn trim_trailing_ascii_whitespace(data: &[u8]) -> usize {
    let mut end = data.len();

    while data
        .get(end.wrapping_sub(1))
        .copied()
        .is_some_and(is_white_space_character)
    {
        end -= 1;
    }

    end
}

impl<'a> TryFrom<Object<'a>> for Stream<'a> {
    type Error = ();

    fn try_from(value: Object<'a>) -> Result<Self, Self::Error> {
        match value {
            Object::Stream(s) => Ok(s),
            _ => Err(()),
        }
    }
}

impl<'a> ObjectLike<'a> for Stream<'a> {}
impl<'a> ObjectRefLike<'a> for Stream<'a> {
    fn cast_ref<'b>(obj: &'b Object<'a>) -> Option<&'b Self> {
        match obj {
            Object::Stream(stream) => Some(stream),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::hayro::syntax::object::Stream;
    use crate::hayro::syntax::reader::Reader;
    use crate::hayro::syntax::reader::{ReaderContext, ReaderExt};

    #[test]
    fn display() {
        let mut reader = Reader::new(b"<< /Length 3 >> stream\nabc\nendstream");
        let stream = reader
            .read_indirect::<Stream<'_>>(&ReaderContext::dummy())
            .unwrap();

        assert_eq!(format!("{stream}"), "Stream (len: 3)");
    }

    #[test]
    fn stream() {
        let data = b"<< /Length 10 >> stream\nabcdefghij\nendstream";
        let mut r = Reader::new(data);
        let stream = r
            .read_indirect::<Stream<'_>>(&ReaderContext::dummy())
            .unwrap();

        assert_eq!(stream.data, b"abcdefghij");
    }

    #[test]
    fn stream_fallback() {
        let data = b"<< /Length 999 >> stream\nabcdefghij\nendstream";
        let mut r = Reader::new(data);
        let stream = r
            .read_indirect::<Stream<'_>>(&ReaderContext::dummy())
            .unwrap();

        assert_eq!(stream.data, b"abcdefghij");
    }

    #[test]
    fn stream_with_external_file() {
        let data = b"<< /Length 3 /F (data.bin) >> stream\nabc\nendstream";
        let mut r = Reader::new(data);
        let stream = r
            .read_indirect::<Stream<'_>>(&ReaderContext::dummy())
            .unwrap();

        assert_eq!(stream.data, b"abc");
        assert!(
            stream
                .dict()
                .contains_key(crate::hayro::syntax::object::dict::keys::F)
        );
        assert!(stream.decoded_data().is_err());
    }

    #[test]
    fn inline_filter_abbreviation_still_decodes() {
        let mut r = Reader::new(b"<< /F /AHx >>");
        let dict = r
            .read_with_context::<crate::hayro::syntax::object::Dict<'_>>(&ReaderContext::dummy())
            .unwrap();
        let stream = Stream::new(b"41>", dict);

        assert_eq!(stream.decoded_data().unwrap().as_ref(), b"A");
    }
}

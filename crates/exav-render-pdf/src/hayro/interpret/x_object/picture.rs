//! A picture kept as what it is decoded from, and read a row at a time.

use super::decode::image::{color_key, convert_image};
use super::decode::mask::convert_mask;
use super::decode::{DecodeContext, decode_array};
use super::image::{ImageKind, ImageXObject};
use crate::hayro::interpret::CacheKey;
use crate::hayro::interpret::color::ink::InkPass;
use crate::hayro::interpret::color::{ColorComponents, ColorSpace};
use crate::hayro::interpret::function::stop::StopScope;
use crate::hayro::smallvec::SmallVec;
use crate::hayro::syntax::filter::{Filter, ccitt, dct, jbig2, jpx, rows};
use crate::hayro::syntax::object::dict::InlineImageDict;
use crate::hayro::syntax::object::dict::keys::*;
use crate::hayro::syntax::object::stream::{
    DecodeFailure, ImageColorSpace, ImageData, ImageDecodeParams, StopCheck,
};
use crate::hayro::syntax::object::{Dict, Stream};
use crate::hayro::syntax::reader::{Reader, ReaderExt};
use crate::hayro::syntax::xref::XRef;
use exav_unpack::jp2;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

/// The samples converted at a time.
const BATCH_BYTES: usize = 64 << 10;

/// What bounds the decoding of a picture. `None` is no bound.
#[derive(Clone)]
pub struct PictureBounds {
    /// The pixels the data of the picture declares.
    pub max_pixels: Option<u64>,
    /// What is held decoded: a row, or the whole picture for a codec that
    /// gives no rows.
    pub max_bytes: Option<u64>,
    /// Once it says to stop, it must go on saying so.
    pub stop: Option<StopCheck>,
    /// Where what a codec gives is kept for the next reading.
    pub keep: Option<Keep>,
}

/// The pictures to keep into, and the page that reads.
#[derive(Clone)]
pub struct Keep {
    /// Those of the file.
    pub pictures: Rc<RefCell<KeptPictures>>,
    /// From 0.
    pub page: u32,
}

/// The object, the size decoded to, and what else the codec is told: the
/// components asked for and whether they are indices. An object may be a picture
/// and the mask of another.
type KeptKey = (u128, u32, u32, Option<u8>, bool);

struct Kept {
    key: KeptKey,
    data: Rc<ImageData>,
    /// The pages that read it and have not been forgotten.
    pages: Vec<u32>,
}

/// What the JPEG, JPEG 2000 and JBIG2 decoders made of the pictures of a file,
/// kept so that drawing one again does not decode it again. The least recently
/// used goes first.
#[derive(Default)]
pub struct KeptPictures {
    /// The most kept, in bytes. `None` is no bound, 0 keeps nothing.
    max: Option<u64>,
    bytes: u64,
    reused: u64,
    /// The most recently used last.
    held: Vec<Kept>,
}

fn weight(data: &ImageData) -> u64 {
    (data.data.len() + data.alpha.as_ref().map_or(0, Vec::len)) as u64
}

impl KeptPictures {
    /// Keeps up to `max` bytes: `None` is no bound, 0 keeps nothing.
    pub fn new(max: Option<u64>) -> Self {
        Self {
            max,
            ..Self::default()
        }
    }

    /// The bytes held now.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// The times a picture was read without being decoded.
    pub fn reused(&self) -> u64 {
        self.reused
    }

    /// Drops what no page but `page` has read.
    pub fn forget(&mut self, page: u32) {
        let bytes = &mut self.bytes;
        self.held.retain_mut(|kept| {
            kept.pages.retain(|p| *p != page);
            if kept.pages.is_empty() {
                *bytes -= weight(&kept.data);
            }
            !kept.pages.is_empty()
        });
    }

    fn get(&mut self, key: KeptKey, page: u32) -> Option<Rc<ImageData>> {
        let at = self.held.iter().position(|kept| kept.key == key)?;
        let mut kept = self.held.remove(at);
        if !kept.pages.contains(&page) {
            kept.pages.push(page);
        }
        let data = kept.data.clone();
        self.held.push(kept);
        self.reused += 1;
        Some(data)
    }

    fn put(&mut self, key: KeptKey, data: Rc<ImageData>, page: u32) {
        let size = weight(&data);
        if self.max.is_some_and(|max| size > max) {
            return;
        }
        self.bytes += size;
        self.held.push(Kept {
            key,
            data,
            pages: vec![page],
        });
        while self.max.is_some_and(|max| self.bytes > max) {
            self.bytes -= weight(&self.held.remove(0).data);
        }
    }
}

impl PictureBounds {
    fn check(&self, pixels: u64, bytes: u64) -> Result<(), PictureError> {
        if self.max_pixels.is_some_and(|max| pixels > max)
            || self.max_bytes.is_some_and(|max| bytes > max)
        {
            return Err(PictureError::Size);
        }
        Ok(())
    }
}

/// Why a picture was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PictureError {
    /// Over one of the [`PictureBounds`].
    Size,
    /// A stream under the last filter is over the object size limit.
    Truncated,
    /// [`PictureBounds::stop`] stopped it.
    Stopped,
    /// It does not decode.
    Decode,
}

/// Takes the rows of a picture.
pub trait RowSink {
    /// The size of the rows to come, their colour channels (1 or 3), and
    /// whether an alpha comes with them. `false` wants none.
    fn start(&mut self, width: u32, height: u32, channels: usize, alpha: bool) -> bool;
    /// `colour` is `width * channels` bytes, not premultiplied, and `alpha`
    /// `width` bytes.
    fn row(&mut self, colour: &[u8], alpha: Option<&[u8]>);
}

/// What reading came to.
#[derive(Debug, Clone, Copy)]
pub struct PlaneRead {
    /// Fewer rows than `start` said were in the data, or some of it is damaged.
    pub short: bool,
    /// Decoded smaller than asked for, to fit [`PictureBounds::max_bytes`].
    pub coarse: bool,
}

/// What an [`ImageXObject`] holds besides its stream.
struct Inline {
    dict: Vec<u8>,
    data: Vec<u8>,
    like: ImageXObject<'static>,
}

enum Source<'a> {
    Object(ImageXObject<'a>),
    /// An image in a content stream, which does not last as long as the file.
    Inline(Box<Inline>),
}

/// An image of a page, kept to be decoded when it is drawn.
pub struct Picture<'a>(Source<'a>);

impl<'a> Picture<'a> {
    pub(crate) fn new(image: &ImageXObject<'_>, xref: &'a XRef) -> Option<Self> {
        if let Some(id) = image.stream.dict().obj_id() {
            let stream = xref.get::<Stream<'a>>(id)?;
            return Some(Self(Source::Object(image.with_stream(stream))));
        }
        // The colour space is resolved, and nothing else refers outside.
        let empty = Stream::new(b"", Default::default());
        Some(Self(Source::Inline(Box::new(Inline {
            dict: image.stream.dict().data().to_vec(),
            data: image.stream.raw_data().into_owned(),
            like: image.with_stream(empty),
        }))))
    }

    fn with<R>(&self, f: impl FnOnce(&ImageXObject<'_>) -> R) -> Option<R> {
        match &self.0 {
            Source::Object(image) => Some(f(image)),
            Source::Inline(inline) => {
                let mut r = Reader::new(&inline.dict);
                // A stream written directly in a dictionary has a dictionary
                // of its own, not an inline image's: its references (a mask)
                // are not followed here.
                let dict = if inline.dict.starts_with(b"<<") {
                    r.read_without_context::<Dict<'_>>()?
                } else {
                    r.read_without_context::<InlineImageDict<'_>>()?
                        .get_dict()
                        .clone()
                };
                Some(f(&inline.like.with_stream(Stream::new(&inline.data, dict))))
            }
        }
    }

    /// The same picture converting to the three inks of `pass` in place of
    /// RGB.
    pub fn inked(&self, pass: &Arc<InkPass>) -> Self {
        Self(match &self.0 {
            Source::Object(image) => Source::Object(image.to_inks(pass)),
            Source::Inline(inline) => Source::Inline(Box::new(Inline {
                dict: inline.dict.clone(),
                data: inline.data.clone(),
                like: inline.like.to_inks(pass),
            })),
        })
    }

    fn image(&self) -> &ImageXObject<'_> {
        match &self.0 {
            Source::Object(image) => image,
            Source::Inline(inline) => &inline.like,
        }
    }

    /// What its pixels are known by on every page of the file, when they are
    /// the same on each: an object of the file whose colours no page names.
    pub fn file_key(&self) -> Option<u128> {
        match &self.0 {
            Source::Object(image) if !image.named_space => Some(image.cache_key()),
            _ => None,
        }
    }

    /// The width the dictionary declares.
    pub fn width(&self) -> u32 {
        self.image().width()
    }

    /// The height the dictionary declares.
    pub fn height(&self) -> u32 {
        self.image().height()
    }

    /// Whether it is painted where it has coverage, and has no colour.
    pub fn is_stencil(&self) -> bool {
        self.image().kind == ImageKind::StencilMask
    }

    /// The bytes held for it, the file aside.
    pub fn held_bytes(&self) -> usize {
        match &self.0 {
            Source::Object(_) => size_of::<Self>(),
            Source::Inline(inline) => size_of::<Inline>() + inline.dict.len() + inline.data.len(),
        }
    }

    /// The declared size of its soft or explicit mask.
    pub fn mask_size(&self) -> Option<(u32, u32)> {
        self.with(|image| mask_of(image).map(|m| (m.width(), m.height())))?
    }

    /// The colour a soft mask says the samples were composited over.
    pub fn matte(&self) -> Option<[u8; 3]> {
        self.with(|image| {
            let mask = image.stream.dict().get::<Stream<'_>>(SMASK)?;
            let matte = mask.dict().get::<ColorComponents>(MATTE)?;
            let color_space = image.color_space.as_ref()?;
            let size = mask_of(image).map(|m| (m.width(), m.height()));
            if matte.len() != color_space.num_components() as usize
                || size != Some((image.width(), image.height()))
            {
                return None;
            }
            let mut rgb = [0; 3];
            color_space.convert_values(&matte, &mut rgb)?;
            Some(rgb)
        })?
    }

    /// Reads the colour of the picture, or the coverage of a stencil. `want` is
    /// the size it is drawn at, which a codec that can reduce decodes to.
    pub fn read(
        &self,
        want: (u32, u32),
        bounds: PictureBounds,
        sink: &mut dyn RowSink,
    ) -> Result<PlaneRead, PictureError> {
        let bounds = self.keeping(bounds);
        self.with(|image| read_plane(image, want, bounds, sink))
            .ok_or(PictureError::Decode)?
    }

    /// Only a picture whose decoding is the same on every page is kept.
    fn keeping(&self, mut bounds: PictureBounds) -> PictureBounds {
        if self.file_key().is_none() {
            bounds.keep = None;
        }
        bounds
    }

    /// Reads the soft or explicit mask, if there is one.
    pub fn read_mask(
        &self,
        want: (u32, u32),
        bounds: PictureBounds,
        sink: &mut dyn RowSink,
    ) -> Option<Result<PlaneRead, PictureError>> {
        let bounds = self.keeping(bounds);
        self.with(|image| {
            let dict = image.stream.dict();
            if alpha_in_data(dict).is_some() {
                return None;
            }
            let stream = dict
                .get::<Stream<'_>>(SMASK)
                .or_else(|| dict.get::<Stream<'_>>(MASK))?;
            // A mask that does not load leaves the picture as it is.
            Some(
                ImageXObject::new_mask(&stream, image)
                    .ok_or(PictureError::Decode)
                    .and_then(|mask| read_plane(&mask, want, bounds, sink)),
            )
        })?
    }
}

/// The alpha that a JPEG 2000 picture has in its data.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AlphaInData {
    Plain,
    /// The colours are multiplied by it.
    Multiplied,
}

fn alpha_in_data(dict: &Dict<'_>) -> Option<AlphaInData> {
    match dict.get::<u8>(SMASK_IN_DATA)? {
        1 => Some(AlphaInData::Plain),
        2 => Some(AlphaInData::Multiplied),
        _ => None,
    }
}

/// The soft or explicit mask of an image that is a stream of its own.
fn mask_of<'a>(image: &ImageXObject<'a>) -> Option<ImageXObject<'a>> {
    let dict = image.stream.dict();
    if alpha_in_data(dict).is_some() {
        return None;
    }
    let stream = dict
        .get::<Stream<'a>>(SMASK)
        .or_else(|| dict.get::<Stream<'a>>(MASK))?;
    ImageXObject::new_mask(&stream, image)
}

/// Turns batches of rows of samples into the rows of a sink.
struct Converter<'o, 'x, 's> {
    image: &'o ImageXObject<'x>,
    color_space: ColorSpace,
    bits_per_component: u8,
    decode: SmallVec<[(f32, f32); 4]>,
    width: u32,
    height: u32,
    key: Option<SmallVec<[u16; 4]>>,
    /// An alpha that came with the samples, a byte a pixel.
    alpha: Option<Vec<u8>>,
    /// The samples are multiplied by it.
    multiplied: bool,
    sink: &'s mut dyn RowSink,
    started: bool,
    stopped: bool,
    failed: bool,
    stop: Option<StopCheck>,
    /// `stop` said so.
    late: bool,
    done: u32,
    coarse: bool,
}

impl Converter<'_, '_, '_> {
    /// The bytes of a row of samples.
    fn row_len(&self) -> u64 {
        (u64::from(self.width) * u64::from(self.color_space.num_components()))
            .saturating_mul(u64::from(self.bits_per_component))
            .div_ceil(8)
    }

    /// The rows converted at a time.
    fn batch_rows(&self, row_len: usize) -> usize {
        (BATCH_BYTES / row_len).max(1)
    }

    /// Converts `data`, whole rows of which the last may be short.
    fn batch(&mut self, data: &[u8], row_len: usize) {
        self.late = self.late || self.stop.as_ref().is_some_and(|stop| stop());
        if self.failed || self.stopped || self.late {
            return;
        }
        let rows = data.len().div_ceil(row_len) as u32;
        let ctx = DecodeContext {
            data,
            width: self.width,
            height: rows,
            color_space: self.color_space.clone(),
            bits_per_component: self.bits_per_component,
            decode_arr: self.decode.clone(),
        };
        let (mut colour, channels, key) = if self.image.kind == ImageKind::Image {
            let key = self.key.as_deref();
            match convert_image(self.image, ctx, key) {
                Some(c) => (c.colour, c.channels, c.key),
                None => {
                    self.failed = true;
                    return;
                }
            }
        } else {
            let invert = self.image.kind == ImageKind::StencilMask;
            match convert_mask(ctx, invert) {
                Some(cover) => (cover, 1, None),
                None => {
                    self.failed = true;
                    return;
                }
            }
        };
        if !self.started {
            self.started = true;
            let alpha = self.alpha.is_some() || key.is_some();
            self.stopped = !self.sink.start(self.width, self.height, channels, alpha);
            if self.stopped {
                return;
            }
        }
        let wide = self.width as usize;
        for (y, row) in colour
            .chunks_exact_mut(wide * channels)
            .take(rows as usize)
            .enumerate()
        {
            if self.done == self.height {
                break;
            }
            let alpha = match (&self.alpha, &key) {
                (Some(plane), _) => plane.get(self.done as usize * wide..).map(|a| &a[..wide]),
                (None, Some(key)) => key.get(y * wide..).map(|a| &a[..wide]),
                (None, None) => None,
            };
            if self.multiplied {
                for (pixel, &a) in row
                    .chunks_exact_mut(channels)
                    .zip(alpha.unwrap_or_default())
                {
                    for c in pixel.iter_mut().filter(|_| a > 0) {
                        *c = (u32::from(*c) * 255 / u32::from(a)).min(255) as u8;
                    }
                }
            }
            self.sink.row(row, alpha);
            self.done += 1;
        }
    }

    fn finish(self, damaged: bool) -> Result<PlaneRead, PictureError> {
        // The colours of the last batch may be wrong when time ran out in it.
        if self.late || self.stop.as_ref().is_some_and(|stop| stop()) {
            return Err(PictureError::Stopped);
        }
        if self.failed || (self.done == 0 && !self.stopped) {
            return Err(PictureError::Decode);
        }
        Ok(PlaneRead {
            short: !self.stopped && (damaged || self.done < self.height),
            coarse: self.coarse,
        })
    }
}

fn read_plane(
    image: &ImageXObject<'_>,
    want: (u32, u32),
    bounds: PictureBounds,
    sink: &mut dyn RowSink,
) -> Result<PlaneRead, PictureError> {
    let _scope = StopScope::new(bounds.stop.clone());
    let dict = image.stream.dict();
    let dict_bpc = dict
        .get::<u8>(BPC)
        .or_else(|| dict.get::<u8>(BITS_PER_COMPONENT));
    // A stencil has one bit a sample, whatever its dictionary says.
    let sample_bits = if image.kind == ImageKind::StencilMask {
        1
    } else {
        dict_bpc.unwrap_or(8)
    };
    let is_indexed = image.color_space.as_ref().is_some_and(|cs| cs.is_indexed());
    let key = (image.kind == ImageKind::Image)
        .then(|| color_key(image))
        .flatten();
    let mut params = ImageDecodeParams {
        is_indexed,
        num_components: image.color_space.as_ref().map(|c| c.num_components()),
        target_dimension: None,
        width: image.width(),
        height: image.height(),
        memory_limit: bounds
            .max_bytes
            .map(|max| usize::try_from(max).unwrap_or(usize::MAX)),
        stop: bounds.stop.clone(),
    };
    let failure = |e| {
        if matches!(e, DecodeFailure::TooLarge) {
            PictureError::Truncated
        } else if bounds.stop.as_ref().is_some_and(|stop| stop()) {
            PictureError::Stopped
        } else {
            PictureError::Decode
        }
    };
    let (data, last) = image.stream.before_last_filter().map_err(failure)?;

    let mut converter = Converter {
        image,
        color_space: image
            .color_space
            .clone()
            .unwrap_or_else(|| image.inked(ColorSpace::device_gray())),
        bits_per_component: sample_bits,
        decode: SmallVec::new(),
        width: image.width(),
        height: image.height(),
        key,
        alpha: None,
        multiplied: false,
        sink,
        started: false,
        stopped: false,
        failed: false,
        stop: bounds.stop.clone(),
        late: false,
        done: 0,
        coarse: false,
    };

    match &last {
        Some((codec @ (Filter::DctDecode | Filter::JpxDecode | Filter::Jbig2Decode), parms)) => {
            let mut headers = None;
            // A reduced decode averages samples, which an index or a sample
            // under a colour key cannot bear.
            let reducible = !is_indexed && converter.key.is_none();
            // The size the codec will give, which what is kept is known by.
            let frame = match codec {
                Filter::DctDecode => {
                    let frame = dct::frame(&data, &params);
                    if reducible {
                        params.target_dimension = Some(want);
                    }
                    match frame {
                        Some(frame) => {
                            let size = (frame.width, frame.height);
                            let pixels = u64::from(size.0) * u64::from(size.1);
                            let (scale, reduced) = dct::reduced(size, params.target_dimension);
                            // What is held is the output, two-byte planes of
                            // its size when reducing, and all the coefficients
                            // of a progressive file, however small the output.
                            let samples = if scale.is_none() {
                                pixels
                            } else {
                                u64::from(reduced.0) * u64::from(reduced.1) * 3
                            };
                            let held =
                                samples * u64::from(frame.components) + frame.coefficient_bytes;
                            bounds.check(pixels, held)?;
                            Some(reduced)
                        }
                        None => None,
                    }
                }
                Filter::JpxDecode => {
                    let headers = headers.insert(jp2::headers(&data));
                    if headers.too_many_tiles {
                        return Err(PictureError::Decode);
                    }
                    if let Some((w, h, _)) = jpx::frame(&data, headers, &params) {
                        bounds.check(u64::from(w) * u64::from(h), 0)?;
                    }
                    if reducible {
                        params.target_dimension = Some(want);
                    }
                    let held = |(w, h, c): (u32, u32, u16)| {
                        headers.decoder_bytes(u64::from(w) * u64::from(h), c.into())
                    };
                    let mut frame = jpx::frame(&data, headers, &params);
                    // Smaller still rather than over the bound, as far as the
                    // file has levels.
                    while reducible
                        && let Some(size @ (w, h, _)) = frame
                        && bounds.max_bytes.is_some_and(|max| held(size) > max)
                    {
                        params.target_dimension = Some(((w / 2).max(1), (h / 2).max(1)));
                        let next = jpx::frame(&data, headers, &params);
                        if next.map(|(w, h, _)| (w, h)) == Some((w, h)) {
                            break;
                        }
                        frame = next;
                        converter.coarse = true;
                    }
                    if let Some(size) = frame {
                        bounds.check(0, held(size))?;
                    }
                    frame.map(|(w, h, _)| (w, h))
                }
                _ => {
                    // One bit a pixel, as for a fax.
                    if converter.color_space.num_components() != 1 {
                        return Err(PictureError::Decode);
                    }
                    let frame = jbig2::frame(&data);
                    if let Some((w, h)) = frame {
                        let pixels = u64::from(w) * u64::from(h);
                        bounds.check(pixels, pixels.div_ceil(8))?;
                    }
                    frame
                }
            };
            let keep = bounds.keep.as_ref().zip(frame).map(|(keep, (w, h))| {
                let asked = (params.num_components, params.is_indexed);
                (keep, (image.cache_key(), w, h, asked.0, asked.1))
            });
            let kept = keep.and_then(|(keep, key)| keep.pictures.borrow_mut().get(key, keep.page));
            let found = match kept {
                Some(found) => found,
                None => {
                    let made = match (codec, &headers) {
                        (Filter::DctDecode, _) => dct::decode(&data, parms, &params),
                        (Filter::JpxDecode, Some(headers)) => jpx::decode(&data, headers, &params),
                        _ => jbig2::decode(&data, parms, &params),
                    };
                    let made = Rc::new(made.ok_or_else(|| failure(DecodeFailure::ImageDecode))?);
                    // One the time cut is decoded again.
                    let late = bounds.stop.as_ref().is_some_and(|stop| stop());
                    if let Some((keep, key)) = keep
                        && !made.damaged
                        && !late
                    {
                        keep.pictures.borrow_mut().put(key, made.clone(), keep.page);
                    }
                    made
                }
            };
            converter.width = found.width;
            // The rows of a JBIG2 page over the height the dictionary says are
            // left out, and those under it are missing.
            if *codec != Filter::Jbig2Decode {
                converter.height = found.height;
            }
            converter.bits_per_component = found.bits_per_component;
            let mut first_channel = None;
            if let Some(own) = found.color_space {
                let stored = own.num_components();
                if image.kind != ImageKind::Image && stored > 1 {
                    // A mask is grey: its first channel.
                    let step = usize::from(stored);
                    first_channel = Some(
                        found
                            .data
                            .iter()
                            .step_by(step)
                            .copied()
                            .collect::<Vec<u8>>(),
                    );
                } else if image.color_space.is_none()
                    || stored != converter.color_space.num_components()
                {
                    converter.color_space = image.inked(match own {
                        ImageColorSpace::Rgb => ColorSpace::device_rgb(),
                        ImageColorSpace::Cmyk => ColorSpace::device_cmyk(),
                        _ => ColorSpace::device_gray(),
                    });
                    // Its ranges are of the channels the dictionary meant.
                    converter.key = None;
                }
            }
            if let (Some(in_data), Some(alpha)) = (alpha_in_data(dict), &found.alpha)
                && image.kind == ImageKind::Image
            {
                let mut alpha = alpha.clone();
                let pixels = converter.width as usize * converter.height as usize;
                alpha.resize(pixels, 0);
                converter.alpha = Some(alpha);
                converter.multiplied = in_data == AlphaInData::Multiplied;
            }
            let row_len = prepare(&mut converter, image, &bounds)?;
            for batch in first_channel
                .as_deref()
                .unwrap_or(&found.data)
                .chunks(converter.batch_rows(row_len).saturating_mul(row_len))
            {
                converter.batch(batch, row_len);
            }
            converter.finish(found.damaged)
        }
        last => {
            if let Some((Filter::CcittFaxDecode, parms)) = last {
                if converter.color_space.num_components() != 1 {
                    return Err(PictureError::Decode);
                }
                converter.width = ccitt::columns(parms);
                converter.bits_per_component = 1;
            }
            let row_len = prepare(&mut converter, image, &bounds)?;
            let size = converter.batch_rows(row_len).saturating_mul(row_len);
            let height = converter.height;
            let mut held = Vec::new();
            let mut take = |row: &[u8]| {
                held.extend_from_slice(row);
                if held.len() >= size {
                    converter.batch(&held, row_len);
                    held.clear();
                }
            };
            let damaged = match last {
                Some((Filter::CcittFaxDecode, parms)) => {
                    let stop = bounds.stop.clone();
                    let (rows, damaged) = ccitt::packed_rows(&data, parms, height, stop, &mut take);
                    damaged && rows < height
                }
                _ => {
                    let last = last.as_ref().map(|(filter, parms)| (*filter, parms));
                    let max_held = bounds.max_bytes.unwrap_or(u64::MAX);
                    rows::rows(&data, last, row_len, height, max_held, &mut take)
                        .ok_or(PictureError::Decode)?
                }
            };
            if !held.is_empty() {
                converter.batch(&held, row_len);
            }
            converter.finish(damaged)
        }
    }
}

/// Checks the size of the samples and reads their `/Decode` array.
fn prepare(
    converter: &mut Converter<'_, '_, '_>,
    image: &ImageXObject<'_>,
    bounds: &PictureBounds,
) -> Result<usize, PictureError> {
    if !(1..=16).contains(&converter.bits_per_component)
        || converter.width == 0
        || converter.height == 0
    {
        return Err(PictureError::Decode);
    }
    let row_len = converter.row_len();
    let pixels = u64::from(converter.width) * u64::from(converter.height);
    bounds.check(pixels, row_len)?;
    converter.decode = decode_array(image, &converter.color_space, converter.bits_per_component);
    usize::try_from(row_len)
        .ok()
        .filter(|&len| len > 0)
        .ok_or(PictureError::Decode)
}

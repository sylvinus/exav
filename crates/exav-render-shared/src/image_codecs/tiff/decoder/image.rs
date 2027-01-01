use super::ifd::Value;
use super::stream::PackBitsReader;
use super::tag_reader::TagReader;
use super::ChunkType;
use super::{predict_f16, predict_f32, predict_f64, ValueReader};
use crate::image_codecs::tiff::tags::{
    CompressionMethod, PhotometricInterpretation, PlanarConfiguration, Predictor, SampleFormat, Tag,
};
use crate::image_codecs::tiff::{
    ColorType, Directory, TiffError, TiffFormatError, TiffResult, TiffUnsupportedError, UsageError,
};

use std::cell::Cell;
use std::io::{self, Cursor, Read, Seek};
use std::num::NonZeroUsize;
use std::sync::Arc;

/// exav: what decoding the chunks of a file took: the bytes read for them, the
/// padding passed over and the samples of JPEG data. Chunks can name the same
/// bytes, and the JPEG data of one can be larger than the chunk, so neither the
/// file nor the image bounds it.
#[derive(Clone, Copy)]
struct Work<'a> {
    done: &'a Cell<u64>,
    max: u64,
}

impl Work<'_> {
    fn charge(&self, n: u64) -> io::Result<()> {
        self.done.set(self.done.get().saturating_add(n));
        if self.done.get() > self.max {
            return Err(io::Error::other("the chunks take too much work"));
        }
        Ok(())
    }
}

/// exav: a reader whose bytes are counted.
struct Counted<'a, R> {
    inner: R,
    work: Work<'a>,
}

impl<R: Read> Read for Counted<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.work.charge(n as u64)?;
        Ok(n)
    }
}

#[derive(Debug)]
pub(crate) struct StripDecodeState {
    pub rows_per_strip: u32,
}

#[derive(Debug)]
/// Computed values useful for tile decoding
pub(crate) struct TileAttributes {
    pub image_width: usize,
    pub image_height: usize,

    pub tile_width: usize,
    pub tile_length: usize,
}

impl TileAttributes {
    pub fn tiles_across(&self) -> usize {
        self.image_width.div_ceil(self.tile_width)
    }
    pub fn tiles_down(&self) -> usize {
        self.image_height.div_ceil(self.tile_length)
    }
    fn padding_right(&self) -> usize {
        (self.tile_width - self.image_width % self.tile_width) % self.tile_width
    }
    fn padding_down(&self) -> usize {
        (self.tile_length - self.image_height % self.tile_length) % self.tile_length
    }
    pub fn get_padding(&self, tile: usize) -> (usize, usize) {
        let row = tile / self.tiles_across();
        let column = tile % self.tiles_across();

        let padding_right = if column == self.tiles_across() - 1 {
            self.padding_right()
        } else {
            0
        };

        let padding_down = if row == self.tiles_down() - 1 {
            self.padding_down()
        } else {
            0
        };

        (padding_right, padding_down)
    }
}

#[derive(Debug)]
pub(crate) struct Image {
    pub ifd: Option<Directory>,
    pub width: u32,
    pub height: u32,
    pub bits_per_sample: u8,
    pub samples: u16,
    pub sample_format: SampleFormat,
    pub photometric_interpretation: PhotometricInterpretation,
    pub compression_method: CompressionMethod,
    pub predictor: Predictor,
    pub jpeg_tables: Option<Arc<Vec<u8>>>,
    pub chunk_type: ChunkType,
    pub planar_config: PlanarConfiguration,
    pub strip_decoder: Option<StripDecodeState>,
    pub tile_attributes: Option<TileAttributes>,
    pub chunk_offsets: Vec<u64>,
    pub chunk_bytes: Vec<u64>,
    /// exav: YCbCrSubSampling (horizontal, vertical) of a YCbCr image.
    pub ycbcr_subsampling: (u16, u16),
    /// exav: where the header of the JPEG stream of an old-style JPEG file
    /// ends in the file, 0 for none (see `ojpeg`).
    pub ojpeg_header_end: u64,
    /// And where that stream ends.
    pub ojpeg_stream_end: u64,
}

impl Image {
    pub fn from_reader<R: Read + Seek>(
        decoder: &mut ValueReader<R>,
        ifd: Directory,
    ) -> TiffResult<Image> {
        let mut tag_reader = TagReader { decoder, ifd: &ifd };

        let width = tag_reader.require_tag(Tag::ImageWidth)?.into_u32()?;
        let height = tag_reader.require_tag(Tag::ImageLength)?.into_u32()?;
        if width == 0 || height == 0 {
            return Err(TiffError::FormatError(TiffFormatError::InvalidDimensions(
                width, height,
            )));
        }

        let photometric_tag = tag_reader
            .find_tag(Tag::PhotometricInterpretation)?
            .map(Value::into_u16)
            .transpose()?;

        // Try to parse both the compression method and the number, format, and bits of the included samples.
        // If they are not explicitly specified, those tags are reset to their default values and not carried from previous images.
        let compression_method = match tag_reader.find_tag(Tag::Compression)? {
            Some(val) => CompressionMethod::from_u16_exhaustive(val.into_u16()?),
            None => CompressionMethod::None,
        };

        let jpeg_tables = if compression_method == CompressionMethod::ModernJPEG
            && ifd.contains(Tag::JPEGTables)
        {
            let vec = tag_reader
                .find_tag(Tag::JPEGTables)?
                .unwrap()
                .into_u8_vec()?;
            if vec.len() < 2 {
                return Err(TiffError::FormatError(
                    TiffFormatError::InvalidTagValueType(Tag::JPEGTables),
                ));
            }

            Some(Arc::new(vec))
        } else {
            None
        };

        let samples: u16 = tag_reader
            .find_tag(Tag::SamplesPerPixel)?
            .map(Value::into_u16)
            .transpose()?
            // exav: libtiff finds three in an old-style JPEG file that does not
            // say (for the viewer's reader only).
            .unwrap_or(if super::viewer_codecs() && compression_method == CompressionMethod::JPEG {
                3
            } else {
                1
            });
        if samples == 0 {
            return Err(TiffFormatError::SamplesPerPixelIsZero.into());
        }

        let photometric_interpretation = match photometric_tag {
            Some(p) => PhotometricInterpretation::from_u16(p)
                .ok_or(TiffUnsupportedError::UnknownInterpretation)?,
            // exav: a file with no photometric interpretation (a raster some
            // GIS program wrote) is grey, or RGB with three samples, for the
            // viewer's reader only (see `with_viewer_codecs`).
            None if super::viewer_codecs() => {
                if samples == 3 {
                    PhotometricInterpretation::RGB
                } else {
                    PhotometricInterpretation::BlackIsZero
                }
            }
            None => return Err(TiffUnsupportedError::UnknownInterpretation.into()),
        };
        // exav: libtiff reads old-style JPEG of three samples as YCbCr whatever
        // the photometric interpretation says; so does the viewer's reader.
        let photometric_interpretation = if super::viewer_codecs()
            && compression_method == CompressionMethod::JPEG
            && photometric_interpretation == PhotometricInterpretation::RGB
        {
            PhotometricInterpretation::YCbCr
        } else {
            photometric_interpretation
        };

        let sample_format = match tag_reader.find_tag_uint_vec(Tag::SampleFormat)? {
            Some(vals) => {
                let sample_format: Vec<_> = vals
                    .into_iter()
                    .map(SampleFormat::from_u16_exhaustive)
                    .collect();

                // TODO: for now, only homogenous formats across samples are supported.
                if !sample_format.array_windows().all(|[a, b]| a == b) {
                    return Err(TiffUnsupportedError::UnsupportedSampleFormat(sample_format).into());
                }

                // A tag with no values has no format to read.
                sample_format
                    .first()
                    .copied()
                    .ok_or(TiffFormatError::InconsistentSizesEncountered)?
            }
            None => SampleFormat::Uint,
        };

        let mut bits_per_sample: Vec<u8> = tag_reader
            .find_tag_uint_vec(Tag::BitsPerSample)?
            .unwrap_or_else(|| vec![1]);
        // exav: libtiff ignores the entries past the samples a pixel has; so
        // does the viewer's reader (see `with_viewer_codecs`).
        if super::viewer_codecs() && bits_per_sample.len() > usize::from(samples) {
            bits_per_sample.truncate(usize::from(samples));
        }

        // Technically bits_per_sample.len() should be *equal* to samples, but libtiff also allows
        // it to be a single value that applies to all samples.
        if bits_per_sample.len() != usize::from(samples) && bits_per_sample.len() != 1 {
            return Err(TiffError::FormatError(
                TiffFormatError::InconsistentSizesEncountered,
            ));
        }

        // This library (and libtiff) do not support mixed sample formats and zero bits per sample
        // doesn't make sense.
        if bits_per_sample.iter().any(|&b| b != bits_per_sample[0]) || bits_per_sample[0] == 0 {
            return Err(TiffUnsupportedError::InconsistentBitsPerSample(bits_per_sample).into());
        }

        let predictor = tag_reader
            .find_tag(Tag::Predictor)?
            .map(Value::into_u16)
            .transpose()?
            .map(|p| {
                Predictor::from_u16(p)
                    .ok_or(TiffError::FormatError(TiffFormatError::UnknownPredictor(p)))
            })
            .transpose()?
            .unwrap_or(Predictor::None);

        let planar_config = tag_reader
            .find_tag(Tag::PlanarConfiguration)?
            .map(Value::into_u16)
            .transpose()?
            .map(|p| {
                PlanarConfiguration::from_u16(p).ok_or(TiffError::FormatError(
                    TiffFormatError::UnknownPlanarConfiguration(p),
                ))
            })
            .transpose()?
            .unwrap_or(PlanarConfiguration::Chunky);

        let planes = match planar_config {
            PlanarConfiguration::Chunky => 1,
            PlanarConfiguration::Planar => samples,
        };

        let chunk_type;
        let chunk_offsets;
        let chunk_bytes;
        let strip_decoder;
        let tile_attributes;
        // exav: libtiff keeps the offsets of tiles and of strips in one field, so
        // a tiled file may name them with the strip tags. For the viewer's
        // reader only (see `with_viewer_codecs`).
        let tiles_by_strip_tags = super::viewer_codecs()
            && !ifd.contains(Tag::TileOffsets)
            && ifd.contains(Tag::TileWidth)
            && ifd.contains(Tag::TileLength);
        match (
            ifd.contains(Tag::StripByteCounts),
            ifd.contains(Tag::StripOffsets),
            ifd.contains(Tag::TileByteCounts),
            ifd.contains(Tag::TileOffsets),
        ) {
            // exav: for the viewer's reader, strips with no byte counts
            // (libtiff reads them) run to the end of the file.
            (counts, true, false, false)
                if !tiles_by_strip_tags && (counts || super::viewer_codecs()) =>
            {
                chunk_type = ChunkType::Strip;

                chunk_offsets = tag_reader
                    .find_tag(Tag::StripOffsets)?
                    .unwrap()
                    .into_u64_vec()?;
                chunk_bytes = if counts {
                    tag_reader
                        .find_tag(Tag::StripByteCounts)?
                        .unwrap()
                        .into_u64_vec()?
                } else {
                    let end = tag_reader
                        .decoder
                        .reader
                        .inner()
                        .seek(io::SeekFrom::End(0))?;
                    chunk_offsets
                        .iter()
                        .map(|&o| end.saturating_sub(o))
                        .collect()
                };
                let rows_per_strip = tag_reader
                    .find_tag(Tag::RowsPerStrip)?
                    .map(Value::into_u32)
                    .transpose()?
                    .unwrap_or(height);
                strip_decoder = Some(StripDecodeState { rows_per_strip });
                tile_attributes = None;

                if chunk_offsets.len() != chunk_bytes.len()
                    || rows_per_strip == 0
                    || chunk_offsets.len() as u64
                        != u64::from(height.saturating_sub(1) / rows_per_strip + 1)
                            * planes as u64
                {
                    return Err(TiffError::FormatError(
                        TiffFormatError::InconsistentSizesEncountered,
                    ));
                }
            }
            (false, false, true, true) | (true, true, false, false) => {
                chunk_type = ChunkType::Tile;
                let (offsets_tag, bytes_tag) = if tiles_by_strip_tags {
                    (Tag::StripOffsets, Tag::StripByteCounts)
                } else {
                    (Tag::TileOffsets, Tag::TileByteCounts)
                };

                let tile_width =
                    usize::try_from(tag_reader.require_tag(Tag::TileWidth)?.into_u32()?)?;
                let tile_length =
                    usize::try_from(tag_reader.require_tag(Tag::TileLength)?.into_u32()?)?;

                if tile_width == 0 {
                    return Err(TiffFormatError::InvalidTagValueType(Tag::TileWidth).into());
                } else if tile_length == 0 {
                    return Err(TiffFormatError::InvalidTagValueType(Tag::TileLength).into());
                }

                strip_decoder = None;
                tile_attributes = Some(TileAttributes {
                    image_width: usize::try_from(width)?,
                    image_height: usize::try_from(height)?,
                    tile_width,
                    tile_length,
                });
                chunk_offsets = tag_reader
                    .find_tag(offsets_tag)?
                    .unwrap()
                    .into_u64_vec()?;
                chunk_bytes = tag_reader
                    .find_tag(bytes_tag)?
                    .unwrap()
                    .into_u64_vec()?;

                let tile = tile_attributes.as_ref().unwrap();
                if chunk_offsets.len() != chunk_bytes.len()
                    || tile
                        .tiles_down()
                        .checked_mul(tile.tiles_across())
                        .and_then(|t| t.checked_mul(planes as usize))
                        != Some(chunk_offsets.len())
                {
                    return Err(TiffError::FormatError(
                        TiffFormatError::InconsistentSizesEncountered,
                    ));
                }
            }
            (_, _, _, _) => {
                return Err(TiffError::FormatError(
                    TiffFormatError::StripTileTagConflict,
                ))
            }
        };

        // exav: the sampling of the chroma, 2 by 2 when the file does not say.
        let ycbcr_subsampling = if photometric_interpretation == PhotometricInterpretation::YCbCr {
            match tag_reader
                .find_tag(Tag::from_u16_exhaustive(530))
                .ok()
                .flatten()
                .and_then(|v| v.into_u16_vec().ok())
            {
                Some(v) if v.len() == 2 => (v[0], v[1]),
                _ => (2, 2),
            }
        } else {
            (1, 1)
        };

        // exav: the header of an old-style JPEG, made from its tags, in place of
        // the tables a modern one has (see `ojpeg`).
        let (mut ojpeg_header_end, mut ojpeg_stream_end) = (0, 0);
        let jpeg_tables = if super::viewer_codecs() && compression_method == CompressionMethod::JPEG
        {
            let mut tag = |n: u16| tag_reader.find_tag(Tag::from_u16_exhaustive(n)).ok().flatten();
            let tags = super::ojpeg::Tags {
                interchange: tag(513)
                    .and_then(|v| v.into_u64().ok())
                    .zip(tag(514).and_then(|v| v.into_u64().ok())),
                q: tag(519).and_then(|v| v.into_u64_vec().ok()).unwrap_or_default(),
                dc: tag(520).and_then(|v| v.into_u64_vec().ok()).unwrap_or_default(),
                ac: tag(521).and_then(|v| v.into_u64_vec().ok()).unwrap_or_default(),
                restart: tag(515).and_then(|v| v.into_u16().ok()).unwrap_or(0),
                subsampling: ycbcr_subsampling,
            };
            // The frame is a strip or a tile, whole, whatever the image's own size.
            let (frame_width, frame_rows) = match &tile_attributes {
                Some(t) => (t.tile_width as u32, t.tile_length as u32),
                None => (
                    width,
                    match tag_reader.find_tag(Tag::RowsPerStrip)?.map(Value::into_u32) {
                        Some(Ok(rows)) if rows > 0 => rows.min(height),
                        _ => height,
                    },
                ),
            };
            // No tables to make a header of: each strip is a JPEG of its own.
            Some(Arc::new(
                super::ojpeg::header(
                    tag_reader.decoder.reader.inner(),
                    &tags,
                    frame_width,
                    frame_rows,
                    samples,
                )
                .map(|(header, header_end, stream_end)| {
                    ojpeg_header_end = header_end;
                    ojpeg_stream_end = stream_end;
                    header
                })
                .unwrap_or_default(),
            ))
        } else {
            jpeg_tables
        };

        Ok(Image {
            ifd: Some(ifd),
            width,
            height,
            bits_per_sample: bits_per_sample[0],
            samples,
            sample_format,
            photometric_interpretation,
            compression_method,
            jpeg_tables,
            predictor,
            chunk_type,
            planar_config,
            strip_decoder,
            tile_attributes,
            chunk_offsets,
            chunk_bytes,
            ycbcr_subsampling,
            ojpeg_header_end,
            ojpeg_stream_end,
        })
    }

    pub(crate) fn colortype(&self) -> TiffResult<ColorType> {
        match self.photometric_interpretation {
            PhotometricInterpretation::RGB => match self.samples {
                3 => Ok(ColorType::RGB(self.bits_per_sample)),
                4 => Ok(ColorType::RGBA(self.bits_per_sample)),
                // FIXME: We should _ignore_ other components. In particular:
                // > Beware of extra components. Some TIFF files may have more components per pixel
                // than you think. A Baseline TIFF reader must skip over them gracefully,using the
                // values of the SamplesPerPixel and BitsPerSample fields.
                // > -- TIFF 6.0 Specification, Section 7, Additional Baseline requirements.
                _ => Err(TiffError::UnsupportedError(
                    TiffUnsupportedError::InterpretationWithBits(
                        self.photometric_interpretation,
                        vec![self.bits_per_sample; self.samples as usize],
                    ),
                )),
            },
            PhotometricInterpretation::CMYK => match self.samples {
                4 => Ok(ColorType::CMYK(self.bits_per_sample)),
                5 => Ok(ColorType::CMYKA(self.bits_per_sample)),
                // exav: Photoshop's spot or alpha channels after the four inks,
                // for the viewer's reader only (see `with_viewer_codecs`).
                6..=8 if super::viewer_codecs() => Ok(ColorType::Multiband {
                    bit_depth: self.bits_per_sample,
                    num_samples: self.samples,
                }),
                _ => Err(TiffError::UnsupportedError(
                    TiffUnsupportedError::InterpretationWithBits(
                        self.photometric_interpretation,
                        vec![self.bits_per_sample; self.samples as usize],
                    ),
                )),
            },
            PhotometricInterpretation::YCbCr => match self.samples {
                3 => Ok(ColorType::YCbCr(self.bits_per_sample)),
                _ => Err(TiffError::UnsupportedError(
                    TiffUnsupportedError::InterpretationWithBits(
                        self.photometric_interpretation,
                        vec![self.bits_per_sample; self.samples as usize],
                    ),
                )),
            },
            // TODO: treatment of WhiteIsZero is not quite consistent with `invert_colors` that is
            // later called when that interpretation is read. That function does not support
            // Multiband as a color type and will error. It's unclear how to resolve that exactly.
            PhotometricInterpretation::BlackIsZero | PhotometricInterpretation::WhiteIsZero => {
                match self.samples {
                    1 => Ok(ColorType::Gray(self.bits_per_sample)),
                    _ => Ok(ColorType::Multiband {
                        bit_depth: self.bits_per_sample,
                        num_samples: self.samples,
                    }),
                }
            }
            // exav: a palette is a colour type, as in later versions of `tiff`.
            // `tiff_image` refuses it all the same, so what `image` decodes is as before.
            PhotometricInterpretation::RGBPalette if self.samples == 1 => {
                Ok(ColorType::Palette(self.bits_per_sample))
            }
            // exav: indices and an alpha, for the viewer's reader only (see
            // `with_viewer_codecs`); the hashing decoder refuses them, as ClamAV's.
            PhotometricInterpretation::RGBPalette
                if self.samples == 2 && super::viewer_codecs() =>
            {
                Ok(ColorType::Multiband {
                    bit_depth: self.bits_per_sample,
                    num_samples: 2,
                })
            }
            // exav: three bytes of L*a*b*, for the viewer's reader only.
            PhotometricInterpretation::CIELab
                if self.samples == 3 && self.bits_per_sample == 8 && super::viewer_codecs() =>
            {
                Ok(ColorType::Multiband {
                    bit_depth: 8,
                    num_samples: 3,
                })
            }
            // TODO: this is bad we should not fail at this point
            PhotometricInterpretation::RGBPalette
            | PhotometricInterpretation::TransparencyMask
            | PhotometricInterpretation::CIELab => Err(TiffError::UnsupportedError(
                TiffUnsupportedError::InterpretationWithBits(
                    self.photometric_interpretation,
                    vec![self.bits_per_sample; self.samples as usize],
                ),
            )),
        }
    }

    pub(crate) fn minimum_row_stride(&self, dims: (u32, u32)) -> Option<NonZeroUsize> {
        let (width, height) = dims;

        let row_stride = u64::from(width)
            .saturating_mul(self.samples_per_pixel() as u64)
            .saturating_mul(self.bits_per_sample as u64)
            .div_ceil(8);

        // Note: row stride should be smaller than the len if we have an actual buffer. If there
        // are no pixels in the buffer (height _or_ width is 0) then the stride is not well defined
        // and we return `None`.
        (height > 0)
            .then_some(row_stride as usize)
            .and_then(NonZeroUsize::new)
    }

    /// JPEG data decoded to the samples it holds, in the colour space it holds
    /// them.
    fn decode_jpeg(
        jpeg_data: Vec<u8>,
        samples: usize,
        work: Work<'_>,
    ) -> TiffResult<Box<dyn Read>> {
        use zune_jpeg_04::zune_core;

        let mut decoder = zune_jpeg_04::JpegDecoder::new(jpeg_data);
        let mut options: zune_core::options::DecoderOptions = Default::default();

        // Disable color conversion by setting the output colorspace to the input
        // colorspace.
        decoder.decode_headers()?;
        if let Some(colorspace) = decoder.get_input_colorspace() {
            // exav, for the viewer's reader only (see `with_viewer_codecs`):
            // zune-jpeg 0.4 takes three components with an Adobe marker
            // for CMYK and then fails to read them, so the file's own
            // count wins.
            let colorspace =
                if super::viewer_codecs() && samples == 3 && colorspace.num_components() == 4 {
                    zune_core::colorspace::ColorSpace::RGB
                } else {
                    colorspace
                };
            options = options.jpeg_set_out_colorspace(colorspace);
            let (width, height) = decoder.dimensions().unwrap_or_default();
            work.charge((width * height) as u64 * colorspace.num_components() as u64)?;
        }

        decoder.set_options(options);

        let data = decoder.decode()?;

        Ok(Box::new(Cursor::new(data)))
    }

    fn create_reader<'r, R: 'r + Read>(
        reader: Counted<'r, R>,
        compression_method: CompressionMethod,
        compressed_length: u64,
        // FIXME: these should be `expect` attributes or we choose another way of passing them.
        #[cfg_attr(not(true), allow(unused_variables))] jpeg_tables: Option<&[u8]>,
        #[cfg_attr(not(true), allow(unused_variables))] dimensions: (u32, u32),
        // exav: the samples to a pixel of the chunk.
        samples: usize,
        // exav: the bytes of an old-style JPEG strip that are its stream's header.
        ojpeg_skip: u64,
    ) -> TiffResult<Box<dyn Read + 'r>> {
        let work = reader.work;
        if matches!(compression_method, CompressionMethod::ModernJPEG | CompressionMethod::JPEG) {
            // Copied for each chunk.
            work.charge(jpeg_tables.map_or(0, |t| t.len() as u64))?;
        }
        Ok(match compression_method {
            CompressionMethod::None => Box::new(reader),
            #[cfg(true)]
            CompressionMethod::LZW => Box::new(super::stream::LZWReader::new(
                reader,
                usize::try_from(compressed_length)?,
            )),
            // exav: through ruzstd, and only for the viewer's reader.
            CompressionMethod::ZSTD if super::viewer_codecs() => Box::new(
                ruzstd::decoding::StreamingDecoder::new(reader.take(compressed_length))
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?,
            ),
            // exav: the viewer's reader only.
            CompressionMethod::LZMA if super::viewer_codecs() => {
                let window = u64::from(dimensions.0) * u64::from(dimensions.1) * samples as u64 * 2;
                super::stream::xz_lzma2(
                    reader.take(compressed_length),
                    window.clamp(4096, 64 << 20) as u32,
                )?
            }
            CompressionMethod::ThunderScan if super::viewer_codecs() => {
                let data = read_chunk(Vec::new(), reader, compressed_length)?;
                Box::new(Cursor::new(super::stream::thunder_scan(
                    &data,
                    dimensions.0 as usize,
                    dimensions.1 as usize,
                )))
            }
            CompressionMethod::PackBits => Box::new(PackBitsReader::new(reader, compressed_length)),
            #[cfg(true)]
            CompressionMethod::Deflate | CompressionMethod::OldDeflate => {
                if super::viewer_codecs() {
                    super::stream::lenient_zlib(reader)?
                } else {
                    Box::new(super::stream::DeflateReader::new(reader))
                }
            }
            #[cfg(true)]
            CompressionMethod::ModernJPEG => {
                use zune_jpeg_04::zune_core;

                if jpeg_tables.is_some() && compressed_length < 2 {
                    return Err(TiffError::FormatError(
                        TiffFormatError::InvalidTagValueType(Tag::JPEGTables),
                    ));
                }

                // Construct new jpeg_reader wrapping a SmartReader.
                //
                // JPEG compression in TIFF allows saving quantization and/or huffman tables in one
                // central location. These `jpeg_tables` are simply prepended to the remaining jpeg image data.
                // Because these `jpeg_tables` start with a `SOI` (HEX: `0xFFD8`) or __start of image__ marker
                // which is also at the beginning of the remaining JPEG image data and would
                // confuse the JPEG renderer, one of these has to be taken off. In this case the first two
                // bytes of the remaining JPEG data is removed because it follows `jpeg_tables`.
                // Similary, `jpeg_tables` ends with a `EOI` (HEX: `0xFFD9`) or __end of image__ marker,
                // this has to be removed as well (last two bytes of `jpeg_tables`).
                let jpeg_data = match jpeg_tables {
                    Some(jpeg_tables) => {
                        let mut reader = reader.take(compressed_length);
                        reader.read_exact(&mut [0; 2])?;

                        read_chunk(
                            jpeg_tables[..jpeg_tables.len() - 2].to_vec(),
                            reader,
                            compressed_length - 2,
                        )?
                    }
                    None => read_chunk(Vec::new(), reader, compressed_length)?,
                };

                Self::decode_jpeg(jpeg_data, samples, work)?
            }
            // exav: old-style JPEG, for the viewer's reader only: the header was
            // made from the tags (`ojpeg`), and each strip is a JPEG with it.
            CompressionMethod::JPEG if super::viewer_codecs() && let Some(tables) = jpeg_tables => {
                let strip = read_chunk(Vec::new(), reader, compressed_length)?;
                let jpeg = super::ojpeg::strip_jpeg(
                    tables,
                    strip,
                    dimensions.1,
                    ojpeg_skip,
                );
                Self::decode_jpeg(jpeg, samples, work)?
            }
            #[cfg(true)]
            CompressionMethod::Fax4 => Box::new(super::stream::Group4Reader::new(
                dimensions,
                reader,
                compressed_length,
            )?),
            method => {
                return Err(TiffError::UnsupportedError(
                    TiffUnsupportedError::UnsupportedCompressionMethod(method),
                ))
            }
        })
    }

    /// Samples per pixel within chunk.
    ///
    /// In planar config, samples are stored in separate strips/chunks, also called bands.
    ///
    /// Example with `bits_per_sample = [8, 8, 8]` and `PhotometricInterpretation::RGB`:
    /// * `PlanarConfiguration::Chunky` -> 3 (RGBRGBRGB...)
    /// * `PlanarConfiguration::Planar` -> 1 (RRR...) (GGG...) (BBB...)
    pub(crate) fn samples_per_pixel(&self) -> usize {
        match self.planar_config {
            PlanarConfiguration::Chunky => self.samples.into(),
            PlanarConfiguration::Planar => 1,
        }
    }

    /// Number of strips per pixel.
    pub(crate) fn strips_per_pixel(&self) -> usize {
        match self.planar_config {
            PlanarConfiguration::Chunky => 1,
            PlanarConfiguration::Planar => self.samples.into(),
        }
    }

    pub(crate) fn chunk_file_range(&self, chunk: u32) -> TiffResult<(u64, u64)> {
        let file_offset = self
            .chunk_offsets
            .get(chunk as usize)
            .ok_or(TiffError::FormatError(
                TiffFormatError::InconsistentSizesEncountered,
            ))?;

        let compressed_bytes =
            self.chunk_bytes
                .get(chunk as usize)
                .ok_or(TiffError::FormatError(
                    TiffFormatError::InconsistentSizesEncountered,
                ))?;

        Ok((*file_offset, *compressed_bytes))
    }

    pub(crate) fn chunk_dimensions(&self) -> TiffResult<(u32, u32)> {
        match self.chunk_type {
            ChunkType::Strip => {
                let strip_attrs = self.strip_decoder.as_ref().unwrap();
                Ok((self.width, strip_attrs.rows_per_strip))
            }
            ChunkType::Tile => {
                let tile_attrs = self.tile_attributes.as_ref().unwrap();
                Ok((
                    u32::try_from(tile_attrs.tile_width)?,
                    u32::try_from(tile_attrs.tile_length)?,
                ))
            }
        }
    }

    pub(crate) fn chunk_data_dimensions(&self, chunk_index: u32) -> TiffResult<(u32, u32)> {
        let dims = self.chunk_dimensions()?;

        match self.chunk_type {
            ChunkType::Strip => {
                let strip_attrs = self.strip_decoder.as_ref().unwrap();
                let strips_per_band =
                    self.height.saturating_sub(1) / strip_attrs.rows_per_strip + 1;
                let strip_height_without_padding = (chunk_index % strips_per_band)
                    .checked_mul(dims.1)
                    .and_then(|x| self.height.checked_sub(x))
                    .ok_or(TiffError::UsageError(UsageError::InvalidChunkIndex(
                        chunk_index,
                    )))?;

                // Ignore potential vertical padding on the bottommost strip
                let strip_height = dims.1.min(strip_height_without_padding);

                Ok((dims.0, strip_height))
            }
            ChunkType::Tile => {
                let tile_attrs = self.tile_attributes.as_ref().unwrap();
                let (padding_right, padding_down) = tile_attrs.get_padding(chunk_index as usize);

                let tile_width = tile_attrs.tile_width - padding_right;
                let tile_length = tile_attrs.tile_length - padding_down;

                Ok((u32::try_from(tile_width)?, u32::try_from(tile_length)?))
            }
        }
    }

    pub(crate) fn expand_chunk(
        &self,
        reader: &mut ValueReader<impl Read>,
        buf: &mut [u8],
        output_row_stride: usize,
        chunk_index: u32,
    ) -> TiffResult<()> {
        let expanded = self.expand_counted(reader, buf, output_row_stride, chunk_index);
        // exav: whatever error the codec made of it.
        if reader.work.get() > reader.limits.max_work() {
            return Err(TiffError::LimitsExceeded);
        }
        expanded
    }

    fn expand_counted(
        &self,
        reader: &mut ValueReader<impl Read>,
        buf: &mut [u8],
        output_row_stride: usize,
        chunk_index: u32,
    ) -> TiffResult<()> {
        let ValueReader {
            reader,
            bigtiff: _,
            limits,
            work,
        } = reader;

        let byte_order = reader.byte_order;
        let work = Work { done: work, max: limits.max_work() };
        let reader = Counted { inner: reader.inner(), work };

        // Validate that the color type is supported.
        let color_type = self.colortype()?;
        match color_type {
            ColorType::RGB(n)
            | ColorType::RGBA(n)
            | ColorType::CMYK(n)
            | ColorType::CMYKA(n)
            | ColorType::YCbCr(n)
            | ColorType::Gray(n)
            | ColorType::Palette(n)
            | ColorType::Multiband {
                bit_depth: n,
                num_samples: _,
            } if n == 8 || n == 16 || n == 32 || n == 64 => {}
            ColorType::Gray(n)
            | ColorType::Palette(n)
            | ColorType::Multiband {
                bit_depth: n,
                num_samples: _,
            } if n < 8 => match self.predictor {
                Predictor::None => {}
                Predictor::Horizontal => {
                    return Err(TiffError::UnsupportedError(
                        TiffUnsupportedError::HorizontalPredictor(color_type),
                    ));
                }
                Predictor::FloatingPoint => {
                    return Err(TiffError::UnsupportedError(
                        TiffUnsupportedError::FloatingPointPredictor(color_type),
                    ));
                }
            },
            // exav: grey of 9 to 15 bits, the bits packed one after another (12 is
            // the usual), read as they lie for the viewer's reader only (see
            // `with_viewer_codecs`); `tiff_view` unpacks them.
            ColorType::Gray(n)
                if super::viewer_codecs()
                    && (9..=15).contains(&n)
                    && self.predictor == Predictor::None
                    && self.sample_format == SampleFormat::Uint => {}
            // exav: likewise RGB of 1 to 7, 9 to 15 and 24 bits, and grey of
            // 24.
            ColorType::RGB(n) | ColorType::RGBA(n)
                if super::viewer_codecs()
                    && matches!(n, 1..=7 | 9..=15 | 24)
                    && self.predictor == Predictor::None
                    && self.sample_format == SampleFormat::Uint => {}
            ColorType::Gray(24)
                if super::viewer_codecs()
                    && self.predictor == Predictor::None
                    && self.sample_format == SampleFormat::Uint => {}
            type_ => {
                return Err(TiffError::UnsupportedError(
                    TiffUnsupportedError::UnsupportedColorType(type_),
                ));
            }
        }
        let packed = super::viewer_codecs()
            && matches!(
                color_type,
                ColorType::Gray(9..=15 | 24)
                    | ColorType::RGB(9..=15 | 24)
                    | ColorType::RGBA(9..=15 | 24)
            );

        // Validate that the predictor is supported for the sample type.
        match (self.predictor, self.sample_format) {
            (
                Predictor::Horizontal,
                SampleFormat::Int | SampleFormat::Uint | SampleFormat::IEEEFP,
            ) => {}
            (Predictor::Horizontal, _) => {
                return Err(TiffError::UnsupportedError(
                    TiffUnsupportedError::HorizontalPredictor(color_type),
                ));
            }
            (Predictor::FloatingPoint, SampleFormat::IEEEFP) => {}
            (Predictor::FloatingPoint, _) => {
                return Err(TiffError::UnsupportedError(
                    TiffUnsupportedError::FloatingPointPredictor(color_type),
                ));
            }
            _ => {}
        }

        let compressed_bytes =
            self.chunk_bytes
                .get(chunk_index as usize)
                .ok_or(TiffError::FormatError(
                    TiffFormatError::InconsistentSizesEncountered,
                ))?;
        if *compressed_bytes > limits.intermediate_buffer_size as u64 {
            return Err(TiffError::LimitsExceeded);
        }

        let compression_method = self.compression_method;
        let photometric_interpretation = self.photometric_interpretation;
        let predictor = self.predictor;
        let samples = self.samples_per_pixel();

        let chunk_dims = self.chunk_dimensions()?;
        let data_dims = self.chunk_data_dimensions(chunk_index)?;

        let chunk_row_bits = (u64::from(chunk_dims.0) * u64::from(self.bits_per_sample))
            .checked_mul(samples as u64)
            .ok_or(TiffError::LimitsExceeded)?;
        let chunk_row_bytes: usize = chunk_row_bits.div_ceil(8).try_into()?;

        let data_row_bits = (u64::from(data_dims.0) * u64::from(self.bits_per_sample))
            .checked_mul(samples as u64)
            .ok_or(TiffError::LimitsExceeded)?;
        let data_row_bytes: usize = data_row_bits.div_ceil(8).try_into()?;

        // TODO: Should these return errors instead?
        assert!(output_row_stride >= data_row_bytes);
        assert!(buf.len() >= output_row_stride * (data_dims.1 as usize - 1) + data_row_bytes);

        let offset = self.chunk_offsets[chunk_index as usize];
        // exav: a strip of old-style JPEG that lies in the JPEG stream the file
        // points to runs to the end of that stream, as libtiff reads it,
        // whatever its byte count says.
        let compressed_bytes = if self.ojpeg_header_end > 0 && offset < self.ojpeg_stream_end {
            (*compressed_bytes).max(self.ojpeg_stream_end - offset)
        } else {
            *compressed_bytes
        };
        let mut reader = Self::create_reader(
            reader,
            compression_method,
            compressed_bytes,
            self.jpeg_tables.as_deref().map(|a| &**a),
            chunk_dims,
            samples,
            self.ojpeg_header_end.saturating_sub(offset),
        )?;
        // exav: for the viewer's reader, chroma sampled less than luma is
        // stored in units (see `YcbcrUnits`) and drawn here as one value for
        // each pixel. JPEG data is decoded to pixels by its own decoder.
        let (h, v) = self.ycbcr_subsampling;
        if super::viewer_codecs()
            && photometric_interpretation == PhotometricInterpretation::YCbCr
            && (h, v) != (1, 1)
            && matches!((h, v), (1 | 2 | 4, 1 | 2 | 4))
            && samples == 3
            && self.bits_per_sample == 8
            && !matches!(
                compression_method,
                CompressionMethod::ModernJPEG | CompressionMethod::JPEG
            )
        {
            if chunk_row_bytes > limits.decoding_buffer_size {
                return Err(TiffError::LimitsExceeded);
            }
            reader = Box::new(super::stream::YcbcrUnits::new(
                reader,
                chunk_dims.0 as usize,
                data_dims.1 as usize,
                usize::from(h),
                usize::from(v),
            ));
        }

        if output_row_stride == chunk_row_bytes {
            let tile = &mut buf[..chunk_row_bytes * data_dims.1 as usize];
            reader.read_exact(tile)?;

            for row in tile.chunks_mut(chunk_row_bytes) {
                super::fix_endianness_and_predict(
                    row,
                    // exav: packed samples have no byte order.
                    if packed { 8 } else { color_type.bit_depth() },
                    samples,
                    byte_order,
                    predictor,
                );
            }
            if photometric_interpretation == PhotometricInterpretation::WhiteIsZero && !packed {
                super::invert_colors(tile, color_type, self.sample_format)?;
            }
        } else if chunk_row_bytes > data_row_bytes && self.predictor == Predictor::FloatingPoint {
            // The floating point predictor shuffles the padding bytes into the encoded output, so
            // this case is handled specially when needed.
            // The tile's width is the file's own: one row of it is a buffer
            // the size of that, and a failed allocation aborts.
            if chunk_row_bytes > limits.decoding_buffer_size {
                return Err(TiffError::LimitsExceeded);
            }
            let mut encoded = vec![0u8; chunk_row_bytes];
            for row in buf.chunks_mut(output_row_stride).take(data_dims.1 as usize) {
                work.charge(chunk_row_bytes as u64)?;
                reader.read_exact(&mut encoded)?;

                let row = &mut row[..data_row_bytes];
                match color_type.bit_depth() {
                    16 => predict_f16(&mut encoded, row, samples),
                    32 => predict_f32(&mut encoded, row, samples),
                    64 => predict_f64(&mut encoded, row, samples),
                    _ => unreachable!(),
                }
                if photometric_interpretation == PhotometricInterpretation::WhiteIsZero {
                    super::invert_colors(row, color_type, self.sample_format)?;
                }
            }
        } else {
            for row in buf.chunks_mut(output_row_stride).take(data_dims.1 as usize) {
                let row = &mut row[..data_row_bytes];
                reader.read_exact(row)?;

                // Skip horizontal padding
                if chunk_row_bytes > data_row_bytes {
                    let len = u64::try_from(chunk_row_bytes - data_row_bytes)?;
                    work.charge(len)?;
                    io::copy(&mut reader.by_ref().take(len), &mut io::sink())?;
                }

                super::fix_endianness_and_predict(
                    row,
                    if packed { 8 } else { color_type.bit_depth() },
                    samples,
                    byte_order,
                    predictor,
                );
                if photometric_interpretation == PhotometricInterpretation::WhiteIsZero && !packed {
                    super::invert_colors(row, color_type, self.sample_format)?;
                }
            }
        }

        Ok(())
    }
}

/// `data` followed by the `len` bytes `reader` has, in a buffer made once at
/// that size (`read_to_end` on a growing buffer ends with up to twice the
/// bytes).
fn read_chunk<R: Read>(mut data: Vec<u8>, reader: R, len: u64) -> io::Result<Vec<u8>> {
    let too_large = || io::Error::new(io::ErrorKind::OutOfMemory, "a chunk too large to read");
    data.try_reserve_exact(usize::try_from(len).map_err(|_| too_large())?)
        .map_err(|_| too_large())?;
    reader.take(len).read_to_end(&mut data)?;
    Ok(data)
}

#[cfg(test)]
mod test {
    use super::read_chunk;

    #[test]
    fn a_chunk_is_read_into_one_buffer_of_its_size() {
        let bytes: Vec<u8> = (0..100_003u32).map(|i| i as u8).collect();
        let at = |n: u64| read_chunk(Vec::new(), &bytes[..], n).unwrap();
        for n in [0, 1, 4096, 4097, 65_536, 100_003] {
            let chunk = at(n);
            assert_eq!(chunk, bytes[..n as usize]);
            assert_eq!(chunk.capacity(), n as usize);
        }
        // Declared past what the reader has: the bytes it has.
        assert_eq!(at(200_000), bytes);
        // After a prefix, which stays.
        let chunk = read_chunk(vec![7; 5], &bytes[..], 70_000).unwrap();
        assert_eq!((chunk[..5].to_vec(), chunk.len()), (vec![7; 5], 70_005));
        assert_eq!(chunk.capacity(), 70_005);
    }
}

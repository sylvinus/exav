//! `jpeg_decoder::Decoder` as `ooxml_raster::downscale` calls it (a decode
//! reduced to the size a page needs), over exav-unpack's JPEG decoder.
//! Unlike the crate it replaces, damaged data is decoded as far as it goes.

#![allow(dead_code)]

use exav_unpack::jpeg::{ColorSpace, Decoder as Jpeg, Rounding, Scale};

pub use exav_unpack::jpeg::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    L8,
    RGB24,
    CMYK32,
}

#[derive(Debug, Clone, Copy)]
pub struct ImageInfo {
    pub width: u16,
    pub height: u16,
    pub pixel_format: PixelFormat,
}

pub struct Decoder<'a> {
    data: &'a [u8],
    info: Option<ImageInfo>,
    scale: Option<Scale>,
}

/// What a side of `len` pixels is at `eighths` / 8 of the size.
fn scaled(len: u16, eighths: u32) -> u16 {
    (u32::from(len) * eighths).div_ceil(8) as u16
}

impl<'a> Decoder<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            info: None,
            scale: None,
        }
    }

    fn open(&self) -> Result<Jpeg<'a>, Error> {
        let max = usize::from(u16::MAX);
        Jpeg::open(self.data, Rounding::Libjpeg, max, max)
    }

    pub fn read_info(&mut self) -> Result<(), Error> {
        let jpeg = self.open()?;
        let (width, height) = jpeg.dimensions();
        let pixel_format = match jpeg.components() {
            1 => PixelFormat::L8,
            4 => PixelFormat::CMYK32,
            _ => PixelFormat::RGB24,
        };
        self.info = Some(ImageInfo {
            width,
            height,
            pixel_format,
        });
        Ok(())
    }

    /// The size the next decode gives, once [`Self::scale`] has asked for one.
    pub fn info(&self) -> Option<ImageInfo> {
        self.info
    }

    /// Reduces to the smallest of 1/8, 1/4, 1/2 and the whole whose width or
    /// height reaches the one asked for, and returns the size it gives. Each
    /// call starts from the size the file stores.
    pub fn scale(&mut self, width: u16, height: u16) -> Result<(u16, u16), Error> {
        self.read_info()?;
        let Some(info) = self.info.as_mut() else {
            return Ok((0, 0));
        };
        let (eighths, scale) = [(1, Scale::Eighth), (2, Scale::Quarter), (4, Scale::Half)]
            .into_iter()
            .find(|&(n, _)| scaled(info.width, n) >= width || scaled(info.height, n) >= height)
            .map_or((8, None), |(n, scale)| (n, Some(scale)));
        self.scale = scale;
        info.width = scaled(info.width, eighths);
        info.height = scaled(info.height, eighths);
        Ok((info.width, info.height))
    }

    /// Grey samples for a one-component file, RGB for the others.
    pub fn decode(&mut self) -> Result<Vec<u8>, Error> {
        let mut jpeg = self.open()?;
        jpeg.set_output(match jpeg.components() {
            1 => ColorSpace::Luma,
            _ => ColorSpace::RGB,
        });
        jpeg.set_scale(self.scale);
        jpeg.decode()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grey() -> Vec<u8> {
        let image = ::image::GrayImage::from_pixel(80, 48, ::image::Luma([90]));
        let mut out = std::io::Cursor::new(Vec::new());
        image
            .write_to(&mut out, ::image::ImageFormat::Jpeg)
            .unwrap();
        out.into_inner()
    }

    #[test]
    fn decodes_at_the_reduced_size_asked_for() {
        for (asked, size) in [
            ((10, 6), (10, 6)),
            ((11, 7), (20, 12)),
            ((40, 1), (10, 6)),
            ((40, 48), (40, 24)),
            ((80, 48), (80, 48)),
        ] {
            let data = grey();
            let mut jpeg = Decoder::new(&data);
            jpeg.read_info().unwrap();
            assert_eq!(jpeg.info().unwrap().pixel_format, PixelFormat::L8);
            assert_eq!(jpeg.scale(asked.0, asked.1).unwrap(), size);
            let pixels = jpeg.decode().unwrap();
            assert_eq!(pixels.len(), usize::from(size.0) * usize::from(size.1));
            assert!(pixels.iter().all(|&p| p.abs_diff(90) <= 1));
        }
    }
}

/*
 * Copyright (c) 2023.
 *
 * This software is free software;
 *
 * You can redistribute it or modify it under terms of the MIT, Apache License or Zlib license
 */

//! The scans of a baseline picture as zune-jpeg 0.5.8, the version libclamav links,
//! goes through them.
//!
//! [`Rounding::Fingerprint`] reads a whole picture as [`Rounding::Libjpeg`]
//! does. In a damaged one it stops where 0.5.8 does: a bad code or a segment inside
//! the only scan greys the rest, and a damaged segment is an error. The blocks are
//! decoded by the same functions.
//!
//! [`Rounding::Fingerprint`]: crate::zune_jpeg::Rounding::Fingerprint
//! [`Rounding::Libjpeg`]: crate::zune_jpeg::Rounding::Libjpeg

use super::*;

/// 0.5.15 gave up after this many segments between two scans.
const MAX_INTER_SCAN_MARKERS: usize = 64;

impl<T: ZByteReaderTrait> JpegDecoder<T> {
    /// Decode all scans into `output`. `separate` when the first scan does not have
    /// every component: `planes` then holds the samples of the whole picture.
    pub(super) fn decode_fingerprint_scans(
        &mut self, separate: bool, output: &mut McuDecodeOutput<'_, '_>,
        (mcu_width, mcu_height): (usize, usize), stream: &mut BitStream,
        planes: &mut [Vec<i16>; MAX_COMPONENTS], upsampler_scratch: &mut [i16]
    ) -> Result<(), DecodeErrors> {
        let McuDecodeOutput::Pixels(pixels) = &mut *output else {
            return Err(DecodeErrors::FormatStatic("a fingerprint is made of whole pixels"));
        };
        let width = usize::from(self.info.width);
        let padded_width = calculate_padded_width(width, self.info.sample_ratio);
        let stride = width * self.options.jpeg_get_out_colorspace().num_components();
        let mut tmp = [0; DCT_BLOCK];
        let mut pixels_written = 0;
        // 0.5.15 did not count baseline scans. A damaged picture can have many that
        // end at once, so the limit is on the rows that many whole scans have.
        let mut rows_left = mcu_height.saturating_mul(self.options.jpeg_get_max_scans());

        'scan: loop {
            let rows = self.fingerprint_scan_rows(mcu_height);
            let mut cancel = self.cancel_debounced(mcu_width);
            for row in 0..rows {
                if cancel.is_cancelled() {
                    return Err(DecodeErrors::Cancelled);
                }
                rows_left = rows_left.checked_sub(1).ok_or(DecodeErrors::FormatStatic(
                    "Too many scans for the limit"
                ))?;
                if stream.overread_by() > 0 {
                    pixels[pixels_written..].fill(128);
                    break 'scan;
                }
                let end = self.decode_mcu_width(&mut McuWidthContext {
                    mcu_width,
                    separate,
                    mcu_row: row,
                    start_col: 0,
                    pixels_written,
                    tmp: &mut tmp,
                    stream: &mut *stream,
                    progressive: &mut *planes,
                    is_last_row: row + 1 >= rows,
                    scaled: None
                })?;
                if !separate {
                    self.post_process(
                        pixels,
                        stride,
                        row,
                        mcu_height,
                        width,
                        padded_width,
                        &mut pixels_written,
                        upsampler_scratch
                    )?;
                }
                match end {
                    McuContinuation::Ok => {}
                    McuContinuation::AnotherSos if !separate => return Ok(()),
                    McuContinuation::AnotherSos => continue 'scan,
                    McuContinuation::InterScanMarker(marker) if !separate => {
                        self.parse_marker_inner(marker)?;
                        pixels[pixels_written..].fill(128);
                        return Ok(());
                    }
                    McuContinuation::InterScanMarker(marker) => {
                        if self.next_fingerprint_scan(marker, stream)? {
                            continue 'scan;
                        }
                        break 'scan;
                    }
                    McuContinuation::Terminate(_) | McuContinuation::DnlFound(_) => {
                        // Separate scans are only drawn at the end: all is grey.
                        pixels[pixels_written..].fill(128);
                        return Ok(());
                    }
                }
            }
            break;
        }
        if separate {
            self.finish_baseline_decoding(planes, mcu_width, output)?;
        }
        Ok(())
    }

    /// The rows of the scan: those of its component when it has only one, whose
    /// sampling can make them more than the picture has rows of MCUs.
    fn fingerprint_scan_rows(&self, mcu_height: usize) -> usize {
        match (self.num_scans, self.components.get(self.z_order[0])) {
            (1, Some(component)) => (usize::from(self.info.height) * component.vertical_sample)
                .div_ceil(self.v_max * 8),
            _ => mcu_height
        }
    }

    /// What the marker met in a row means for the next one.
    pub(super) fn fingerprint_row_end(
        &mut self, stream: &mut BitStream
    ) -> Result<McuContinuation, DecodeErrors> {
        let Some(marker) = *stream.marker() else {
            return Ok(McuContinuation::Ok);
        };
        match marker {
            Marker::EOI => {
                stream.marker().take();
                *stream.seen_eoi() = true;
                Ok(McuContinuation::Ok)
            }
            Marker::RST(_) => {
                if self.todo == 0 {
                    self.handle_rst(stream)?;
                }
                Ok(McuContinuation::Ok)
            }
            Marker::DHT | Marker::DQT | Marker::DRI | Marker::COM | Marker::APP(_) => {
                stream.marker().take();
                Ok(McuContinuation::InterScanMarker(marker))
            }
            _ => {
                self.parse_marker_inner(marker)?;
                stream.reset();
                Ok(if marker == Marker::SOS {
                    McuContinuation::AnotherSos
                } else {
                    McuContinuation::Terminate(TerminationReason::UnexpectedMarker)
                })
            }
        }
    }

    /// Read the segments from `first` to the next scan. False at the end of the picture.
    fn next_fingerprint_scan(
        &mut self, first: Marker, stream: &mut BitStream
    ) -> Result<bool, DecodeErrors> {
        self.parse_marker_inner(first)?;
        stream.reset();
        for _ in 0..MAX_INTER_SCAN_MARKERS {
            let marker = get_marker(&mut self.stream, stream)?;
            match marker {
                Marker::EOI => {
                    *stream.seen_eoi() = true;
                    return Ok(false);
                }
                Marker::SOS => {
                    self.parse_marker_inner(marker)?;
                    stream.reset();
                    return Ok(true);
                }
                Marker::DHT | Marker::DQT | Marker::DRI | Marker::COM | Marker::APP(_) => {
                    self.parse_marker_inner(marker)?;
                }
                _ => {
                    let length = self.stream.get_u16_be_err()?;
                    self.stream.skip(usize::from(length).saturating_sub(2))?;
                }
            }
        }
        Err(DecodeErrors::FormatStatic("Too many markers between scans"))
    }
}

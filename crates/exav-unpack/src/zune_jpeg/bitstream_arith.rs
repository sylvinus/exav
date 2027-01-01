/*
 * Copyright (c) 2026.
 *
 * This software is free software;
 *
 * You can redistribute it or modify it under terms of the MIT, Apache License or Zlib license
 */

//! The arithmetic entropy decoder (ITU T.81 annex D, F.2.4 and G.2.3). As in libjpeg,
//! zeros follow the end of the data, and a bad code ends the scan or restart interval.
//! Unlike there, an interval that starts at the end of the file gives no blocks.

use alloc::format;

use zune_core::bytestream::{ZByteReaderTrait, ZReader};

use crate::zune_jpeg::decoder::EntropyTables;
use crate::zune_jpeg::errors::DecodeErrors;
use crate::zune_jpeg::marker::Marker;
use crate::zune_jpeg::mcu::DCT_BLOCK;
use crate::zune_jpeg::misc::UN_ZIGZAG;

/// Zero bytes made up after the data of a scan or restart interval before it is given
/// up. An encoder leaves the zero bytes at the end out, but these are few: a flat
/// block takes about 1/10,000 of a bit, a coefficient about one.
const MAX_ZEROS: u16 = 1024;

/// Table D.3 state machine, (qe, lps, mps, switch)
static STATE_MACHINE: [(u16, u8, u8, u8); 113] = [
    (0x5A1D, 1, 1, 1),
    (0x2586, 14, 2, 0),
    (0x1114, 16, 3, 0),
    (0x080B, 18, 4, 0),
    (0x03D8, 20, 5, 0),
    (0x01DA, 23, 6, 0),
    (0x00E5, 25, 7, 0),
    (0x006F, 28, 8, 0),
    (0x0036, 30, 9, 0),
    (0x001A, 33, 10, 0),
    (0x000D, 35, 11, 0),
    (0x0006, 9, 12, 0),
    (0x0003, 10, 13, 0),
    (0x0001, 12, 13, 0),
    (0x5A7F, 15, 15, 1),
    (0x3F25, 36, 16, 0),
    (0x2CF2, 38, 17, 0),
    (0x207C, 39, 18, 0),
    (0x17B9, 40, 19, 0),
    (0x1182, 42, 20, 0),
    (0x0CEF, 43, 21, 0),
    (0x09A1, 45, 22, 0),
    (0x072F, 46, 23, 0),
    (0x055C, 48, 24, 0),
    (0x0406, 49, 25, 0),
    (0x0303, 51, 26, 0),
    (0x0240, 52, 27, 0),
    (0x01B1, 54, 28, 0),
    (0x0144, 56, 29, 0),
    (0x00F5, 57, 30, 0),
    (0x00B7, 59, 31, 0),
    (0x008A, 60, 32, 0),
    (0x0068, 62, 33, 0),
    (0x004E, 63, 34, 0),
    (0x003B, 32, 35, 0),
    (0x002C, 33, 9, 0),
    (0x5AE1, 37, 37, 1),
    (0x484C, 64, 38, 0),
    (0x3A0D, 65, 39, 0),
    (0x2EF1, 67, 40, 0),
    (0x261F, 68, 41, 0),
    (0x1F33, 69, 42, 0),
    (0x19A8, 70, 43, 0),
    (0x1518, 72, 44, 0),
    (0x1177, 73, 45, 0),
    (0x0E74, 74, 46, 0),
    (0x0BFB, 75, 47, 0),
    (0x09F8, 77, 48, 0),
    (0x0861, 78, 49, 0),
    (0x0706, 79, 50, 0),
    (0x05CD, 48, 51, 0),
    (0x04DE, 50, 52, 0),
    (0x040F, 50, 53, 0),
    (0x0363, 51, 54, 0),
    (0x02D4, 52, 55, 0),
    (0x025C, 53, 56, 0),
    (0x01F8, 54, 57, 0),
    (0x01A4, 55, 58, 0),
    (0x0160, 56, 59, 0),
    (0x0125, 57, 60, 0),
    (0x00F6, 58, 61, 0),
    (0x00CB, 59, 62, 0),
    (0x00AB, 61, 63, 0),
    (0x008F, 61, 32, 0),
    (0x5B12, 65, 65, 1),
    (0x4D04, 80, 66, 0),
    (0x412C, 81, 67, 0),
    (0x37D8, 82, 68, 0),
    (0x2FE8, 83, 69, 0),
    (0x293C, 84, 70, 0),
    (0x2379, 86, 71, 0),
    (0x1EDF, 87, 72, 0),
    (0x1AA9, 87, 73, 0),
    (0x174E, 72, 74, 0),
    (0x1424, 72, 75, 0),
    (0x119C, 74, 76, 0),
    (0x0F6B, 74, 77, 0),
    (0x0D51, 75, 78, 0),
    (0x0BB6, 77, 79, 0),
    (0x0A40, 77, 48, 0),
    (0x5832, 80, 81, 1),
    (0x4D1C, 88, 82, 0),
    (0x438E, 89, 83, 0),
    (0x3BDD, 90, 84, 0),
    (0x34EE, 91, 85, 0),
    (0x2EAE, 92, 86, 0),
    (0x299A, 93, 87, 0),
    (0x2516, 86, 71, 0),
    (0x5570, 88, 89, 1),
    (0x4CA9, 95, 90, 0),
    (0x44D9, 96, 91, 0),
    (0x3E22, 97, 92, 0),
    (0x3824, 99, 93, 0),
    (0x32B4, 99, 94, 0),
    (0x2E17, 93, 86, 0),
    (0x56A8, 95, 96, 1),
    (0x4F46, 101, 97, 0),
    (0x47E5, 102, 98, 0),
    (0x41CF, 103, 99, 0),
    (0x3C3D, 104, 100, 0),
    (0x375E, 99, 93, 0),
    (0x5231, 105, 102, 0),
    (0x4C0F, 106, 103, 0),
    (0x4639, 107, 104, 0),
    (0x415E, 103, 99, 0),
    (0x5627, 105, 106, 1),
    (0x50E7, 108, 107, 0),
    (0x4B85, 109, 103, 0),
    (0x5597, 110, 109, 0),
    (0x504F, 111, 107, 0),
    (0x5A10, 110, 111, 1),
    (0x5522, 112, 109, 0),
    (0x59EB, 112, 111, 1),
];

/// The estimated probability of one decision.
#[derive(Clone, Copy, Default)]
struct Context {
    /// Position in [`STATE_MACHINE`].
    state: u8,
    /// The more probable symbol.
    mps:   bool
}

/// The magnitude categories above 2 (X2 to X15) and their lower bits (M2 to M15).
#[derive(Clone, Copy, Default)]
struct LargeContexts {
    x: [Context; 14],
    m: [Context; 14]
}

#[derive(Clone, Copy, Default)]
struct DcContexts {
    /// By the size of the difference before: large, small and none of each sign. Each
    /// has the decisions "not 0", "negative", "above 1" for plus and for minus.
    leading: [[Context; 4]; 5],
    x1:      Context,
    large:   LargeContexts
}

/// Contexts and conditioning of a DC destination.
#[derive(Clone, Copy)]
pub(crate) struct ArithDCTables {
    contexts:         DcContexts,
    /// The bounds of a small difference, as powers of 2.
    pub(crate) lower: u8,
    pub(crate) upper: u8
}

impl Default for ArithDCTables {
    fn default() -> Self {
        // F.1.4.4.1.4
        Self { contexts: DcContexts::default(), lower: 0, upper: 1 }
    }
}

#[derive(Clone, Copy)]
struct AcContexts {
    /// By position, from 1: "end of block", "not 0", and "above 1" with "above 2".
    leading: [[Context; 3]; 63],
    /// Up to position `kx`, and above it.
    large:   [LargeContexts; 2]
}

impl Default for AcContexts {
    fn default() -> Self {
        Self { leading: [Default::default(); 63], large: Default::default() }
    }
}

/// Contexts and conditioning of an AC destination.
#[derive(Clone, Copy)]
pub(crate) struct ArithACTables {
    contexts:      AcContexts,
    /// The last position whose large magnitudes use the first contexts.
    pub(crate) kx: u8
}

impl Default for ArithACTables {
    fn default() -> Self {
        // F.1.4.4.2.1
        Self { contexts: AcContexts::default(), kx: 5 }
    }
}

/// The arithmetic side of [`BitStream`](crate::zune_jpeg::bitstream::BitStream). It is not
/// resumed: a picture is decoded in one go.
///
/// What decodes a block is never inlined, to keep it out of the way of Huffman coding in
/// the loops that serve both.
pub(crate) struct BitStreamArithmetic {
    /// Whether the first two bytes are read.
    started:             bool,
    /// The `A` register; 0x10000 at the start.
    a:                   u32,
    /// The `C` register, both halves.
    c:                   u32,
    /// Shifts left before the next byte is due.
    pub(crate) ct:       u8,
    pub(crate) marker:   Option<Marker>,
    pub(crate) seen_eoi: bool,
    /// Zero bytes made up since the data ended.
    zeros:               u16,
    /// Nothing more is decoded up to the next restart.
    failed:              bool,
    pub(crate) strict:   bool,
    /// Bytes wanted past the end of the file; counted in strict mode only.
    pub(crate) overread_by: usize,
    /// The bit an AC or DC refinement scan adds.
    successive_low_mask: i16,
    spec_start:          u8,
    spec_end:            u8
}

impl BitStreamArithmetic {
    /// The next byte of the data. Zeros follow a marker, and the end of the file is
    /// read as an EOI marker.
    fn next_byte<T: ZByteReaderTrait>(&mut self, reader: &mut ZReader<T>) -> u32 {
        if self.marker.is_none() && !self.seen_eoi {
            match reader.read_u8_err() {
                Ok(0xFF) => {
                    let mut code = reader.read_u8_err();
                    while matches!(code, Ok(0xFF)) {
                        code = reader.read_u8_err();
                    }
                    match code {
                        Ok(0) => return 0xFF,
                        Ok(code) => self.marker = Marker::from_u8(code),
                        Err(_) => self.end_of_file()
                    }
                }
                Ok(byte) => return u32::from(byte),
                Err(_) => self.end_of_file()
            }
        }
        self.zeros += 1;
        if self.zeros == MAX_ZEROS {
            self.failed = true;
            self.zeros = 0;
        }
        0
    }

    fn end_of_file(&mut self) {
        self.marker = Some(Marker::EOI);
        self.overread_by += usize::from(self.strict);
    }

    /// Read the first two bytes if they are still to be read. False when nothing more is
    /// decoded of this scan or restart interval: after a bad code, or when the file
    /// ends before it. libjpeg makes blocks up for that. One that is empty before a
    /// marker is not damaged: its code is 0, and an encoder leaves final zeros out.
    #[inline]
    fn start<T: ZByteReaderTrait>(&mut self, reader: &mut ZReader<T>) -> bool {
        if !self.started {
            self.started = true;
            self.a = 0x10000;
            self.failed = reader.eof().unwrap_or(true);
            self.c = self.next_byte(reader) << 24;
            self.c |= self.next_byte(reader) << 16;
            self.ct = 0;
        }
        !self.failed
    }

    /// Decode one decision, after [`Self::start`].
    #[inline]
    fn decode<T: ZByteReaderTrait>(
        &mut self, context: &mut Context, reader: &mut ZReader<T>
    ) -> bool {
        let (qe, lps_next, mps_next, switch) = STATE_MACHINE[usize::from(context.state)];
        let qe = u32::from(qe);
        self.a -= qe;
        let below = self.c >> 16 < self.a;
        if below && self.a >= 0x8000 {
            return context.mps;
        }
        // The smaller part is the less probable symbol's, whichever it is.
        let mps = below != (self.a < qe);
        if !below {
            self.c -= self.a << 16;
            self.a = qe;
        }
        let decision = context.mps == mps;
        if mps {
            context.state = mps_next;
        } else {
            context.mps ^= switch != 0;
            context.state = lps_next;
        }
        while self.a < 0x8000 {
            if self.ct == 0 {
                self.c |= self.next_byte(reader) << 8;
                self.ct = 8;
            }
            self.a <<= 1;
            self.c <<= 1;
            self.ct -= 1;
        }
        decision
    }

    /// Decode a decision of even odds, whose context does not adapt.
    fn decode_even<T: ZByteReaderTrait>(&mut self, reader: &mut ZReader<T>) -> bool {
        self.decode(&mut Context::default(), reader)
    }

    /// Decode a magnitude above 2. `None` for one of more than 15 bits.
    fn decode_large<T: ZByteReaderTrait>(
        &mut self, contexts: &mut LargeContexts, reader: &mut ZReader<T>
    ) -> Option<i32> {
        let mut top = 2;
        for (x, m) in contexts.x.iter_mut().zip(&mut contexts.m) {
            if !self.decode(x, reader) {
                let mut value = top;
                let mut bit = top >> 1;
                while bit != 0 {
                    if self.decode(m, reader) {
                        value |= bit;
                    }
                    bit >>= 1;
                }
                return Some(value + 1);
            }
            top <<= 1;
        }
        None
    }

    fn decode_dc<T: ZByteReaderTrait>(
        &mut self, reader: &mut ZReader<T>, table: &mut ArithDCTables, prediction: &mut i32,
        last_difference: &mut i32
    ) -> Result<(), DecodeErrors> {
        let before = last_difference.unsigned_abs();
        let class = if before <= (1 << table.lower) >> 1 {
            2
        } else {
            match (before <= 1 << table.upper, *last_difference < 0) {
                (false, true) => 0,
                (true, true) => 1,
                (true, false) => 3,
                (false, false) => 4
            }
        };
        let contexts = &mut table.contexts;
        let [not_zero, negative, plus, minus] = &mut contexts.leading[class];
        *last_difference = 0;
        if self.decode(not_zero, reader) {
            let negative = self.decode(negative, reader);
            let magnitude = if !self.decode(if negative { minus } else { plus }, reader) {
                1
            } else if !self.decode(&mut contexts.x1, reader) {
                2
            } else {
                match self.decode_large(&mut contexts.large, reader) {
                    Some(magnitude) => magnitude,
                    None => return self.fail()
                }
            };
            *last_difference = if negative { -magnitude } else { magnitude };
        }
        *prediction = prediction.wrapping_add(*last_difference);
        Ok(())
    }

    /// Decode the coefficient at `position`, which is not 0. `None` for a bad code.
    fn decode_ac<T: ZByteReaderTrait>(
        &mut self, reader: &mut ZReader<T>, table: &mut ArithACTables, position: usize
    ) -> Option<i16> {
        let negative = self.decode_even(reader);
        let above = &mut table.contexts.leading[position - 1][2];
        let magnitude = if !self.decode(above, reader) {
            1
        } else if !self.decode(above, reader) {
            2
        } else {
            let large = usize::from(position > usize::from(table.kx));
            self.decode_large(&mut table.contexts.large[large], reader)?
        };
        Some(if negative { -magnitude } else { magnitude } as i16)
    }

    /// Decode the coefficients from `position` to `last`, each given to `store` with
    /// its place in the block. Returns the position past the last one.
    fn decode_band<T: ZByteReaderTrait>(
        &mut self, reader: &mut ZReader<T>, table: &mut ArithACTables, mut position: usize,
        last: usize, mut store: impl FnMut(usize, i16)
    ) -> Result<usize, DecodeErrors> {
        while position <= last {
            if self.decode(&mut table.contexts.leading[position - 1][0], reader) {
                break;
            }
            while !self.decode(&mut table.contexts.leading[position - 1][1], reader) {
                position += 1;
                if position > last {
                    self.fail()?;
                    return Ok(position);
                }
            }
            let Some(value) = self.decode_ac(reader, table, position) else {
                self.fail()?;
                return Ok(position);
            };
            store(UN_ZIGZAG[position] & 63, value);
            position += 1;
        }
        Ok(position)
    }

    /// A bad code: an error in strict mode, else no more of this interval is decoded.
    #[cold]
    fn fail(&mut self) -> Result<(), DecodeErrors> {
        if self.strict {
            return Err(DecodeErrors::FormatStatic("Bad arithmetic code, corrupt JPEG"));
        }
        self.failed = true;
        Ok(())
    }

    /// The band of an AC scan as positions in a block. It never starts at the DC.
    fn band(&self) -> (usize, usize) {
        (usize::from(self.spec_start).max(1), usize::from(self.spec_end).min(63))
    }
}

fn missing(kind: &str, position: usize) -> DecodeErrors {
    DecodeErrors::Format(format!("No arithmetic {kind} table {position}"))
}

impl BitStreamArithmetic {
    pub(crate) fn get_dc_table(
        tables: &mut EntropyTables, dc_pos: usize
    ) -> Result<&mut ArithDCTables, DecodeErrors> {
        tables.dc_arithmetic.get_mut(dc_pos).ok_or_else(|| missing("DC", dc_pos))
    }

    pub(crate) fn get_ac_table(
        tables: &mut EntropyTables, ac_pos: usize
    ) -> Result<&mut ArithACTables, DecodeErrors> {
        tables.ac_arithmetic.get_mut(ac_pos).ok_or_else(|| missing("AC", ac_pos))
    }

    pub(crate) fn get_dc_ac_tables(
        tables: &mut EntropyTables, dc_pos: usize, ac_pos: usize
    ) -> Result<(&mut ArithDCTables, &mut ArithACTables), DecodeErrors> {
        Ok((
            tables.dc_arithmetic.get_mut(dc_pos).ok_or_else(|| missing("DC", dc_pos))?,
            tables.ac_arithmetic.get_mut(ac_pos).ok_or_else(|| missing("AC", ac_pos))?
        ))
    }

    /// Start the statistics over; the conditioning stays.
    pub(crate) fn reset_tables(tables: &mut EntropyTables) {
        for table in &mut tables.dc_arithmetic {
            table.contexts = DcContexts::default();
        }
        for table in &mut tables.ac_arithmetic {
            table.contexts = AcContexts::default();
        }
    }

    /// The last three are of a progressive scan, 0 in a sequential one.
    pub(crate) fn new(al: u8, spec_start: u8, spec_end: u8) -> BitStreamArithmetic {
        BitStreamArithmetic {
            started: false,
            a: 0x10000,
            c: 0,
            ct: 0,
            marker: None,
            seen_eoi: false,
            zeros: 0,
            failed: false,
            strict: false,
            overread_by: 0,
            successive_low_mask: 1 << al,
            spec_start,
            spec_end
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    pub(crate) fn decode_mcu_block<T: ZByteReaderTrait>(
        &mut self, reader: &mut ZReader<T>, dc_table: &mut ArithDCTables,
        ac_table: &mut ArithACTables, qt_table: &[i32; DCT_BLOCK], block: &mut [i32; 64],
        dc_prediction: &mut i32, last_dc_diff: &mut i32
    ) -> Result<u16, DecodeErrors> {
        if !self.start(reader) {
            return Ok(0);
        }
        self.decode_dc(reader, dc_table, dc_prediction, last_dc_diff)?;
        if self.failed {
            return Ok(0);
        }
        block[0] = i32::from(*dc_prediction as i16).wrapping_mul(qt_table[0]);
        let end = self.decode_band(reader, ac_table, 1, 63, |at, value| {
            block[at] = i32::from(value).wrapping_mul(qt_table[at]);
        })?;
        Ok(end as u16)
    }

    #[inline(never)]
    pub(crate) fn discard_mcu_block<T: ZByteReaderTrait>(
        &mut self, reader: &mut ZReader<T>, dc_table: &mut ArithDCTables,
        ac_table: &mut ArithACTables, last_dc_diff: &mut i32
    ) -> Result<u16, DecodeErrors> {
        let (tables, mut block) = ([0; DCT_BLOCK], [0; 64]);
        self.decode_mcu_block(
            reader, dc_table, ac_table, &tables, &mut block, &mut 0, last_dc_diff
        )
    }

    #[inline(never)]
    pub(crate) fn decode_prog_dc_first<T: ZByteReaderTrait>(
        &mut self, reader: &mut ZReader<T>, dc_table: &mut ArithDCTables, block: &mut i16,
        dc_prediction: &mut i32, last_dc_diff: &mut i32
    ) -> Result<(), DecodeErrors> {
        if !self.start(reader) {
            return Ok(());
        }
        self.decode_dc(reader, dc_table, dc_prediction, last_dc_diff)?;
        if !self.failed {
            *block = (*dc_prediction as i16).wrapping_mul(self.successive_low_mask);
        }
        Ok(())
    }

    #[inline(never)]
    pub(crate) fn decode_prog_dc_refine<T: ZByteReaderTrait>(
        &mut self, reader: &mut ZReader<T>, block: &mut i16
    ) -> Result<(), DecodeErrors> {
        // Never given up, as in libjpeg: it is one decision a block.
        self.start(reader);
        if self.decode_even(reader) {
            *block |= self.successive_low_mask;
        }
        Ok(())
    }

    #[inline(never)]
    pub(crate) fn decode_mcu_ac_first<T: ZByteReaderTrait>(
        &mut self, reader: &mut ZReader<T>, ac_table: &mut ArithACTables, block: &mut [i16; 64]
    ) -> Result<(), DecodeErrors> {
        if !self.start(reader) {
            return Ok(());
        }
        let (first, last) = self.band();
        let bit = self.successive_low_mask;
        self.decode_band(reader, ac_table, first, last, |at, value| {
            block[at] = value.wrapping_mul(bit);
        })?;
        Ok(())
    }

    #[inline(never)]
    pub(crate) fn decode_mcu_ac_refine<T: ZByteReaderTrait>(
        &mut self, reader: &mut ZReader<T>, ac_table: &mut ArithACTables, block: &mut [i16; 64]
    ) -> Result<(), DecodeErrors> {
        if !self.start(reader) {
            return Ok(());
        }
        let (mut position, last) = self.band();
        let bit = self.successive_low_mask;
        // Up to the last coefficient there was, the block cannot end.
        let known = (1..=last).rev().find(|&k| block[UN_ZIGZAG[k] & 63] != 0).unwrap_or(0);

        while position <= last {
            let contexts = &mut ac_table.contexts.leading;
            if position > known && self.decode(&mut contexts[position - 1][0], reader) {
                break;
            }
            loop {
                let [_, not_zero, more] = &mut contexts[position - 1];
                let coefficient = &mut block[UN_ZIGZAG[position] & 63];
                if *coefficient != 0 {
                    if self.decode(more, reader) {
                        let step = if *coefficient < 0 { bit.wrapping_neg() } else { bit };
                        *coefficient = coefficient.wrapping_add(step);
                    }
                    break;
                }
                if self.decode(not_zero, reader) {
                    let negative = self.decode_even(reader);
                    *coefficient = if negative { bit.wrapping_neg() } else { bit };
                    break;
                }
                position += 1;
                if position > last {
                    return self.fail();
                }
            }
            position += 1;
        }
        Ok(())
    }

    pub(crate) fn update_progressive_params(&mut self, al: u8, spec_start: u8, spec_end: u8) {
        self.successive_low_mask = 1 << al;
        self.spec_start = spec_start;
        self.spec_end = spec_end;
    }

    /// Start over after a restart marker or for the next scan.
    #[cold]
    pub(crate) fn reset(&mut self) {
        self.marker = None;
        self.started = false;
        self.zeros = 0;
        self.failed = false;
    }
}

#[cfg(test)]
mod tests {
    use zune_core::bytestream::{ZCursor, ZReader};

    use super::{BitStreamArithmetic, Context};

    /// The test sequence of T.81 K.4.1.
    #[test]
    fn the_sequence_of_the_standard_is_decoded() {
        let decoded: [u8; 32] = [
            0x00, 0x02, 0x00, 0x51, 0x00, 0x00, 0x00, 0xC0, 0x03, 0x52, 0x87, 0x2A, 0xAA, 0xAA,
            0xAA, 0xAA, 0x82, 0xC0, 0x20, 0x00, 0xFC, 0xD7, 0x9E, 0xF6, 0x74, 0xEA, 0xAB, 0xF7,
            0x69, 0x7E, 0xE7, 0x4C
        ];
        let coded: [u8; 32] = [
            0x65, 0x5B, 0x51, 0x44, 0xF7, 0x96, 0x9D, 0x51, 0x78, 0x55, 0xBF, 0xFF, 0x00, 0xFC,
            0x51, 0x84, 0xC7, 0xCE, 0xF9, 0x39, 0x00, 0x28, 0x7D, 0x46, 0x70, 0x8E, 0xCB, 0xC0,
            0xF6, 0xFF, 0xD9, 0x00
        ];

        let mut stream = BitStreamArithmetic::new(0, 0, 0);
        let mut reader = ZReader::new(ZCursor::new(&coded[..]));
        let mut context = Context::default();
        assert!(stream.start(&mut reader));
        let got: [u8; 32] = core::array::from_fn(|_| {
            (0..8).fold(0, |byte, _| {
                byte << 1 | u8::from(stream.decode(&mut context, &mut reader))
            })
        });
        assert_eq!(got, decoded);
    }
}

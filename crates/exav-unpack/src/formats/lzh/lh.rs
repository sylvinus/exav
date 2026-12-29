//! `-lh4-` to `-lh7-` and `-lhx-`: blocks of commands, each block with its own
//! Huffman codes.

use super::huffman::Huffman;
use super::{Fail, Input, Res, Token};

/// Literals and match lengths.
const COMMANDS: usize = 510;
/// The code the command lengths are written in.
const TEMP: usize = 31;
const MAX_HISTORY_BITS: usize = 20;

pub(super) struct Lh {
    history_bits: u32,
    /// The width of the offset code's count.
    offset_bits: u32,
    temp: Huffman,
    command: Huffman,
    offset: Huffman,
    /// Commands left in the block.
    remaining: u16,
}

/// A code length: 3 bits, 7 going on with one bit per further step.
fn code_length(input: &mut Input) -> Res<u8> {
    let mut len = input.read(3)? as u8;
    if len == 7 {
        while input.bit()? {
            len = len
                .checked_add(1)
                .ok_or(Fail::Bad("code length is too large"))?;
        }
    }
    Ok(len)
}

impl Lh {
    pub(super) fn new(history_bits: u32, offset_bits: u32) -> Self {
        Lh {
            history_bits,
            offset_bits,
            temp: Huffman::default(),
            command: Huffman::default(),
            offset: Huffman::default(),
            remaining: 0,
        }
    }

    fn read_temp(&mut self, input: &mut Input) -> Res<()> {
        let n = input.read(5)? as usize;
        if n == 0 {
            self.temp.set_single(input.read(5)? as u16);
            return Ok(());
        }
        let mut lengths = [0u8; TEMP];
        for p in lengths[..n.min(3)].iter_mut() {
            *p = code_length(input)?;
        }
        if n >= 3 {
            let skip = input.read(2)? as usize;
            for p in lengths[..n].iter_mut().skip(3 + skip) {
                *p = code_length(input)?;
            }
        }
        self.temp.build(&lengths[..n])
    }

    fn read_command_code(&mut self, input: &mut Input) -> Res<()> {
        let n = input.read(9)? as usize;
        if n == 0 {
            let symbol = input.read(9)? as usize;
            if symbol >= COMMANDS {
                return Err(Fail::Bad("command code is too large"));
            }
            self.command.set_single(symbol as u16);
            return Ok(());
        }
        if n > COMMANDS {
            return Err(Fail::Bad("commands code length table is too large"));
        }
        let mut lengths = [0u8; COMMANDS];
        let mut i = 0;
        while i < n {
            // 0 to 2 skip unused commands; the rest are lengths, 2 above.
            match self.temp.decode(input)? {
                0 => i += 1,
                1 => i += input.read(4)? as usize + 3,
                2 => i += input.read(9)? as usize + 20,
                s => {
                    lengths[i] = (s - 2) as u8;
                    i += 1;
                }
            }
        }
        self.command.build(&lengths[..n])
    }

    fn read_offset_code(&mut self, input: &mut Input) -> Res<()> {
        let n = input.read(self.offset_bits)? as usize;
        if n == 0 {
            let symbol = input.read(self.offset_bits)?;
            if symbol >= self.history_bits {
                return Err(Fail::Bad("offset code is too large"));
            }
            self.offset.set_single(symbol as u16);
            return Ok(());
        }
        if n > self.history_bits as usize {
            return Err(Fail::Bad("offset code length table is too large"));
        }
        let mut lengths = [0u8; MAX_HISTORY_BITS];
        for p in lengths[..n].iter_mut() {
            *p = code_length(input)?;
        }
        self.offset.build(&lengths[..n])
    }

    pub(super) fn token(&mut self, input: &mut Input) -> Res<Token> {
        while self.remaining == 0 {
            let remaining = input.read(16)? as u16;
            self.read_temp(input)?;
            self.read_command_code(input)?;
            self.read_offset_code(input)?;
            self.remaining = remaining;
        }
        self.remaining -= 1;
        let command = self.command.decode(input)?;
        if command < 256 {
            return Ok(Token::Literal(command as u8));
        }
        // The offset code gives the number of bits of the offset.
        let offset = match u32::from(self.offset.decode(input)?) {
            n @ 0..=1 => n,
            n => input.read(n - 1)? | 1 << (n - 1),
        };
        Ok(Token::Copy {
            distance: offset as usize + 1,
            len: usize::from(command) - 256 + 3,
        })
    }
}

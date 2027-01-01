//! PMarc's `-pm1-` and `-pm2-`: literals are places in a list of the bytes
//! last seen. The tables are `delharc`'s (MIT OR Apache-2.0, copyright Rafal
//! Michalski).

use super::huffman::Huffman;
use super::{Fail, Input, Res, Token};

/// The bytes, the most recently seen first, as a ring.
struct Recent {
    /// The next byte down the list, and the next one up.
    links: [(u8, u8); 256],
    head: u8,
}

impl Recent {
    fn new() -> Self {
        let mut r = Recent {
            links: std::array::from_fn(|i| {
                let i = i as u8;
                (i.wrapping_add(1), i.wrapping_sub(1))
            }),
            head: 0x20,
        };
        // The ranges start in the order 0x20, 0x00, 0xa0, 0x80, 0xe0.
        for (from, to) in [
            (0x7f, 0x00),
            (0x1f, 0xa0),
            (0xdf, 0x80),
            (0x9f, 0xe0),
            (0xff, 0x20),
        ] {
            r.links[from].0 = to as u8;
            r.links[to].1 = from as u8;
        }
        r
    }

    /// The byte `place` steps from the head, backwards for 128 and up.
    fn get(&self, place: u8) -> u8 {
        let mut at = self.head;
        if place < 128 {
            for _ in 0..place {
                at = self.links[usize::from(at)].0;
            }
        } else {
            for _ in 0..place.wrapping_neg() {
                at = self.links[usize::from(at)].1;
            }
        }
        at
    }

    fn seen(&mut self, byte: u8) {
        let head = self.head;
        if head == byte {
            return;
        }
        let (down, up) = self.links[usize::from(byte)];
        self.links[usize::from(up)].0 = down;
        self.links[usize::from(down)].1 = up;
        let above = self.links[usize::from(head)].1;
        self.links[usize::from(byte)] = (head, above);
        self.links[usize::from(above)].0 = byte;
        self.links[usize::from(head)].1 = byte;
        self.head = byte;
    }
}

/// A number of `bits` bits above `base`.
fn ranged(input: &mut Input, (base, bits): (u16, u32)) -> Res<u16> {
    Ok(base + input.read(bits)? as u16)
}

/// The shapes of `-pm1-`'s code for the range of a literal. A node is a byte
/// of two nibbles, one per bit: 10 to 15 name a range, less is how far ahead
/// the child node is.
#[rustfmt::skip]
const TREES: [[u8; 5]; 32] = [
    [0x12, 0x2d, 0xef, 0x1c, 0xab], [0x12, 0x23, 0xde, 0xab, 0xcf],
    [0x12, 0x2c, 0xd2, 0xab, 0xef], [0x12, 0xa2, 0xd2, 0xbc, 0xef],
    [0x12, 0xa2, 0xc2, 0xbd, 0xef], [0x12, 0xa2, 0xcd, 0xb1, 0xef],
    [0x12, 0xab, 0x12, 0xcd, 0xef], [0x12, 0xab, 0x1d, 0xc1, 0xef],
    [0x12, 0xab, 0xc1, 0xd1, 0xef], [0xa1, 0x12, 0x2c, 0xde, 0xbf],
    [0xa1, 0x1d, 0x1c, 0xb1, 0xef], [0xa1, 0x12, 0x2d, 0xef, 0xbc],
    [0xa1, 0x12, 0xb2, 0xde, 0xcf], [0xa1, 0x12, 0xbc, 0xd1, 0xef],
    [0xa1, 0x1c, 0xb1, 0xd1, 0xef], [0xa1, 0xb1, 0x12, 0xcd, 0xef],
    [0xa1, 0xb1, 0xc1, 0xd1, 0xef], [0x12, 0x1c, 0xde, 0xab, 0],
    [0x12, 0xa2, 0xcd, 0xbe, 0],    [0x12, 0xab, 0xc1, 0xde, 0],
    [0xa1, 0x1d, 0x1c, 0xbe, 0],    [0xa1, 0x12, 0xbc, 0xde, 0],
    [0xa1, 0x1c, 0xb1, 0xde, 0],    [0xa1, 0xb1, 0xc1, 0xde, 0],
    [0x1d, 0x1c, 0xab, 0, 0],       [0x1c, 0xa1, 0xbd, 0, 0],
    [0x12, 0xab, 0xcd, 0, 0],       [0xa1, 0x1c, 0xbd, 0, 0],
    [0xa1, 0xb1, 0xcd, 0, 0],       [0xa1, 0xbc, 0, 0, 0],
    [0xab, 0, 0, 0, 0],             [0, 0, 0, 0, 0],
];

/// The literals of one block of `-pm1-`; a shorter block is followed by a
/// match.
const BLOCK_MAX: u16 = 216;

pub(super) struct Pm1 {
    recent: Recent,
    /// Read from the stream's first 5 bits.
    tree: Option<[u8; 5]>,
    /// Bytes given so far, as far as 16 bits count.
    given: u16,
    /// Literals left in the block.
    block: u16,
    match_follows: bool,
}

impl Pm1 {
    pub(super) fn new() -> Self {
        Pm1 {
            recent: Recent::new(),
            tree: None,
            given: 0,
            block: 0,
            match_follows: false,
        }
    }

    pub(super) fn output(&mut self, byte: u8) {
        self.recent.seen(byte);
        self.given = self.given.saturating_add(1);
    }

    fn literal(&mut self, input: &mut Input, tree: [u8; 5]) -> Res<u8> {
        const RANGES: [(u16, u32); 6] = [(0, 4), (16, 4), (32, 5), (64, 6), (128, 6), (192, 6)];
        let mut range = 0;
        if tree[0] != 0 {
            let mut at = 0;
            loop {
                let node = tree[at];
                let child = usize::from(if input.bit()? { node } else { node >> 4 } & 0x0f);
                if child >= 10 {
                    range = child - 10;
                    break;
                }
                at += child;
                if child == 0 || at >= tree.len() {
                    return Err(Fail::Bad("literal code is invalid"));
                }
            }
        }
        Ok(self.recent.get(ranged(input, RANGES[range])? as u8))
    }

    fn block_len(input: &mut Input) -> Res<u16> {
        let x = input.read(2)? as u16;
        if x < 3 {
            return Ok(x + 1);
        }
        let x = input.read(3)? as u16;
        if x < 7 {
            return Ok(x + 4);
        }
        match input.read(4)? as u16 {
            15 => ranged(input, (89, 7)),
            14 => ranged(input, (25, 6)),
            x => Ok(x + 11),
        }
    }

    fn match_len(input: &mut Input) -> Res<u16> {
        let x = input.read(2)? as u16;
        if x < 3 {
            return Ok(x + 3);
        }
        match input.read(3)? as u16 {
            7 => match input.read(6)? as u16 {
                63 => ranged(input, (117, 7)),
                62 => ranged(input, (85, 5)),
                x => Ok(x + 23),
            },
            6 => ranged(input, (15, 3)),
            5 => ranged(input, (11, 2)),
            x => Ok(x + 6),
        }
    }

    /// Which of the distance ranges the next match uses; how that is written
    /// depends on how far back there is to go.
    fn distance_range(&self, input: &mut Input) -> Res<usize> {
        let t = self.given;
        if t < 64 {
            return Ok(input.read(1)? as usize * 2);
        }
        let x = input.read(2)? as usize;
        if t < 576 {
            return Ok((x >> 1) ^ x);
        }
        Ok(match x {
            0 => input.read(1)? as usize,
            1 => 4,
            2 => 3,
            _ if t < 2624 || input.bit()? => 2,
            _ => 5,
        })
    }

    fn copy(&mut self, input: &mut Input) -> Res<Token> {
        const RANGES: [(u16, u32); 6] = [(0, 6), (64, 8), (0, 6), (64, 9), (576, 11), (2624, 13)];
        let range = self.distance_range(input)?;
        let len = if range < 2 {
            2
        } else {
            Self::match_len(input)?
        };
        let (base, mut bits) = RANGES[range];
        if bits > 8 {
            let reach = self.given.saturating_sub(base);
            bits = (u16::BITS - reach.leading_zeros()).clamp(8, bits);
        }
        let offset = ranged(input, (base, bits))?;
        if offset >= self.given {
            return Err(Fail::Bad("history distance is too large"));
        }
        Ok(Token::Copy {
            distance: usize::from(offset) + 1,
            len: usize::from(len),
        })
    }

    pub(super) fn token(&mut self, input: &mut Input) -> Res<Token> {
        let tree = match self.tree {
            Some(t) => t,
            None => {
                let t = TREES[input.read(5)? as usize];
                self.tree = Some(t);
                t
            }
        };
        if self.block == 0 {
            if std::mem::take(&mut self.match_follows) {
                return self.copy(input);
            }
            if !input.bit()? {
                return self.copy(input);
            }
            self.block = Self::block_len(input)?;
            self.match_follows = self.block < BLOCK_MAX;
        }
        self.block -= 1;
        Ok(Token::Literal(self.literal(input, tree)?))
    }
}

/// How far `-pm2-` goes before it reads codes again.
#[derive(Clone, Copy)]
enum Stage {
    Start,
    At1k,
    At2k,
    At4k,
    Every4k,
}

/// Symbols of `-pm2-`'s command code.
const COMMANDS: usize = 29;

pub(super) struct Pm2 {
    recent: Recent,
    command: Huffman,
    offset: Huffman,
    need_offset: bool,
    stage: Stage,
    /// Bytes to give before the codes are read again.
    left: u16,
}

impl Pm2 {
    pub(super) fn new() -> Self {
        Pm2 {
            recent: Recent::new(),
            command: Huffman::default(),
            offset: Huffman::default(),
            need_offset: false,
            stage: Stage::Start,
            left: 0,
        }
    }

    pub(super) fn output(&mut self, byte: u8) {
        self.recent.seen(byte);
        self.left = self.left.saturating_sub(1);
    }

    fn read_command_code(&mut self, input: &mut Input) -> Res<()> {
        let n = input.read(5)? as usize;
        if n > COMMANDS {
            return Err(Fail::Bad("commands code length table is too large"));
        }
        let shortest = input.read(3)? as u8;
        self.need_offset = n >= 10 && !(n == COMMANDS && shortest == 0);
        if shortest == 0 {
            let symbol = n
                .checked_sub(1)
                .ok_or(Fail::Bad("command code is too large"))?;
            self.command.set_single(symbol as u16);
            return Ok(());
        }
        let width = input.read(3)?;
        let mut lengths = [0u8; COMMANDS];
        for p in lengths[..n].iter_mut() {
            let v = input.read(width)? as u8;
            if v != 0 {
                *p = shortest + v - 1;
            }
        }
        self.command.build(&lengths[..n])
    }

    fn read_offset_code(&mut self, input: &mut Input, n: usize) -> Res<()> {
        if !self.need_offset {
            return Ok(());
        }
        let mut lengths = [0u8; 8];
        let (mut used, mut only) = (0, 0);
        for (i, p) in lengths[..n].iter_mut().enumerate() {
            *p = input.read(3)? as u8;
            if *p != 0 {
                only = i as u16;
                used += 1;
            }
        }
        if used == 1 {
            self.offset.set_single(only);
            return Ok(());
        }
        self.offset.build(&lengths[..n])
    }

    /// Read the codes of the next stretch of output, if this one is over.
    pub(super) fn rebuild_if_due(&mut self, input: &mut Input) -> Res<()> {
        if self.left != 0 {
            return Ok(());
        }
        let (next, left) = match self.stage {
            Stage::Start => {
                input.bit()?;
                self.read_command_code(input)?;
                self.read_offset_code(input, 5)?;
                (Stage::At1k, 1024)
            }
            Stage::At1k => {
                self.read_offset_code(input, 6)?;
                (Stage::At2k, 1024)
            }
            Stage::At2k => {
                self.read_offset_code(input, 7)?;
                (Stage::At4k, 2048)
            }
            Stage::At4k => {
                if input.bit()? {
                    self.read_command_code(input)?;
                }
                self.read_offset_code(input, 8)?;
                (Stage::Every4k, 4096)
            }
            Stage::Every4k => {
                if input.bit()? {
                    self.read_command_code(input)?;
                    self.read_offset_code(input, 8)?;
                }
                (Stage::Every4k, 4096)
            }
        };
        self.stage = next;
        self.left = left;
        Ok(())
    }

    pub(super) fn token(&mut self, input: &mut Input) -> Res<Token> {
        self.rebuild_if_due(input)?;
        let command = self.command.decode(input)?;
        if command < 8 {
            const PLACES: [(u16, u32); 8] = [
                (0, 3),
                (8, 3),
                (16, 4),
                (32, 5),
                (64, 5),
                (96, 5),
                (128, 6),
                (192, 6),
            ];
            let place = ranged(input, PLACES[usize::from(command)])?;
            return Ok(Token::Literal(self.recent.get(place as u8)));
        }
        const LENGTHS: [(u16, u32); 6] = [(17, 3), (25, 3), (33, 5), (65, 6), (129, 7), (256, 0)];
        // 0 to 20: the single code, too, stays below `COMMANDS`.
        let kind = command - 8;
        let len = match kind {
            0..15 => kind + 2,
            _ => ranged(input, LENGTHS[usize::from(kind - 15)])?,
        };
        let offset = match kind {
            0 => input.read(6)? as u16,
            1..20 => match u32::from(self.offset.decode(input)?) {
                0 => input.read(6)? as u16,
                v => 1 << (v + 5) | input.read(v + 5)? as u16,
            },
            _ => 0,
        };
        Ok(Token::Copy {
            distance: usize::from(offset) + 1,
            len: usize::from(len),
        })
    }
}

//! `-lh1-`: an adaptive Huffman code over literals and match lengths, and a
//! fixed code for the high bits of the offsets.

use super::{Input, Res, Token};

/// Literals and match lengths.
const LEAVES: usize = 314;
const NODES: usize = LEAVES * 2 - 1;
/// The root's frequency at which the tree is rebuilt with halved ones.
const REBUILD_AT: u16 = 32 * 1024;

#[derive(Clone, Copy)]
enum Entry {
    Leaf(u16),
    /// The higher of the two children, which are next to each other.
    Branch(u16),
}

#[derive(Clone, Copy)]
struct Node {
    entry: Entry,
    freq: u16,
    parent: u16,
}

/// Nodes in order of frequency, the highest first and the root at 0.
pub(super) struct Lh1 {
    nodes: [Node; NODES],
    /// The node of each leaf value.
    leaves: [u16; LEAVES],
}

impl Lh1 {
    pub(super) fn new() -> Self {
        let mut t = Lh1 {
            nodes: [Node {
                entry: Entry::Leaf(0),
                freq: 1,
                parent: 0,
            }; NODES],
            leaves: [0; LEAVES],
        };
        for v in 0..LEAVES {
            t.nodes[NODES - 1 - v].entry = Entry::Leaf(v as u16);
            t.leaves[v] = (NODES - 1 - v) as u16;
        }
        for child in (2..NODES).rev().step_by(2) {
            let index = child / 2 - 1;
            let freq = t.nodes[child - 1].freq + t.nodes[child].freq;
            t.nodes[child - 1].parent = index as u16;
            t.nodes[child].parent = index as u16;
            t.nodes[index] = Node {
                entry: Entry::Branch(child as u16),
                freq,
                parent: 0,
            };
        }
        t
    }

    /// Point what `node` holds back at it.
    fn link(&mut self, node: usize) {
        match self.nodes[node].entry {
            Entry::Leaf(v) => self.leaves[usize::from(v)] = node as u16,
            Entry::Branch(c) => {
                self.nodes[usize::from(c) - 1].parent = node as u16;
                self.nodes[usize::from(c)].parent = node as u16;
            }
        }
    }

    /// The first of the nodes that have the frequency of `node`: they are next
    /// to each other. Steps back by growing then shrinking powers of two, as
    /// the run is mostly short.
    #[inline]
    fn first_of_frequency(&self, node: usize) -> usize {
        let freq = self.nodes[node].freq;
        let (mut first, mut step) = (node, 1);
        while step <= first && self.nodes[first - step].freq == freq {
            first -= step;
            step *= 2;
        }
        while step > 1 {
            step /= 2;
            if step <= first && self.nodes[first - step].freq == freq {
                first -= step;
            }
        }
        first
    }

    fn count(&mut self, value: u16) {
        if self.nodes[0].freq >= REBUILD_AT {
            self.rebuild();
        }
        self.nodes[0].freq += 1;
        let mut node = usize::from(self.leaves[usize::from(value)]);
        while node != 0 {
            // Change places with the first node of the same frequency, so that
            // the order holds once this one is counted.
            let first = self.first_of_frequency(node);
            if first != node {
                let moved = self.nodes[first].entry;
                self.nodes[first].entry = self.nodes[node].entry;
                self.nodes[node].entry = moved;
                self.link(node);
                self.link(first);
                node = first;
            }
            self.nodes[node].freq += 1;
            node = usize::from(self.nodes[node].parent);
        }
    }

    fn rebuild(&mut self) {
        let mut leaves = self
            .nodes
            .iter()
            .rev()
            .filter_map(|n| match n.entry {
                Entry::Leaf(v) => Some((v, n.freq.div_ceil(2))),
                Entry::Branch(_) => None,
            })
            .collect::<Vec<_>>()
            .into_iter();
        // Fill from the end, taking the next leaf or the next pair of nodes,
        // whichever is lighter. `target` wraps once the root is placed.
        let mut target = NODES - 1;
        let mut child = NODES - 1;
        let mut pair = 0u16;
        let mut next = leaves.next();
        while target < NODES {
            match next {
                Some((value, freq)) if freq <= pair || child - target < 2 => {
                    self.leaves[usize::from(value)] = target as u16;
                    self.nodes[target].entry = Entry::Leaf(value);
                    self.nodes[target].freq = freq;
                    target = target.wrapping_sub(1);
                    next = leaves.next();
                }
                _ if pair == 0 => {
                    pair = self.nodes[child - 1].freq + self.nodes[child].freq;
                }
                _ => {
                    self.nodes[target].entry = Entry::Branch(child as u16);
                    self.nodes[target].freq = pair;
                    pair = 0;
                    self.link(target);
                    child -= 2;
                    target = target.wrapping_sub(1);
                }
            }
        }
    }

    fn symbol(&mut self, input: &mut Input) -> Res<u16> {
        let mut node = 0;
        loop {
            match self.nodes[node].entry {
                Entry::Leaf(v) => {
                    self.count(v);
                    return Ok(v);
                }
                Entry::Branch(c) => node = usize::from(c) - usize::from(input.bit()?),
            }
        }
    }

    pub(super) fn token(&mut self, input: &mut Input) -> Res<Token> {
        let symbol = self.symbol(input)?;
        if symbol < 256 {
            return Ok(Token::Literal(symbol as u8));
        }
        let (high, extra) = offset_code(input.read(9)? as usize);
        let offset = high | input.read(extra)? as usize;
        Ok(Token::Copy {
            distance: offset + 1,
            len: usize::from(symbol) - 256 + 3,
        })
    }
}

/// The fixed code of an offset from its first 9 bits: what they give of the
/// offset, and how many bits follow.
fn offset_code(bits: usize) -> (usize, u32) {
    match bits {
        0..64 => (bits, 0),
        64..160 => ((bits - 32) << 1, 1),
        160..288 => ((bits - 96) << 2, 2),
        288..384 => ((bits - 192) << 3, 3),
        384..480 => ((bits - 288) << 4, 4),
        _ => ((bits - 384) << 5, 5),
    }
}

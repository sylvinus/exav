//! A picture's samples averaged to the size it is drawn at, as its rows come.

use super::scene::Window;

/// `from` source pixels laid over `to` output pixels, all but `lead` eighths
/// of the first and `trail` eighths of the last. Positions are counted in
/// `length`ths of a source pixel, `length` being the eighths covered.
#[derive(Clone, Copy)]
struct Axis {
    from: u64,
    lead: u64,
    length: u64,
}

impl Axis {
    fn new(from: u32, to: u32, lead: u8, trail: u8) -> Self {
        let (lead, trail) = (u64::from(lead.min(7)), u64::from(trail.min(7)));
        Self {
            from: u64::from(from),
            lead,
            length: (u64::from(to) * 8).saturating_sub(lead + trail).max(1),
        }
    }

    /// Where the covered part of output pixel `at` starts and ends.
    fn pixel(self, at: u32) -> (u64, u64) {
        let edge = |eighths: u64| {
            (eighths.saturating_sub(self.lead) * self.from).min(self.from * self.length)
        };
        (edge(u64::from(at) * 8), edge(u64::from(at) * 8 + 8))
    }
}

/// What one output pixel covers across a row: the first and last source pixels
/// and how much of each. Those between count whole, and the weights add up to
/// `weight`. Where `first` is `last`, `head` is all of it.
#[derive(Clone, Copy)]
struct Span {
    first: usize,
    last: usize,
    head: u64,
    tail: u64,
    weight: u64,
}

impl Span {
    fn new(at: u32, axis: Axis) -> Self {
        let of = axis.length;
        let (start, end) = axis.pixel(at);
        let (first, last) = (start / of, (end - 1) / of);
        Self {
            first: first as usize,
            last: last as usize,
            head: end.min((first + 1) * of) - start,
            tail: end - (last * of).max(start),
            weight: end - start,
        }
    }
}

/// A row of samples made as wide as there are spans, each sum in `of`ths.
fn across<const N: usize>(spans: &[Span], of: u64, samples: &[u8], line: &mut [u64]) {
    let pixels = samples.as_chunks::<N>().0;
    for (span, out) in spans.iter().zip(line.as_chunks_mut::<N>().0) {
        let first = &pixels[span.first];
        if span.first == span.last {
            *out = std::array::from_fn(|c| span.head * u64::from(first[c]));
            continue;
        }
        let mut whole = [0u64; N];
        for pixel in &pixels[span.first + 1..span.last] {
            for (sum, &sample) in whole.iter_mut().zip(pixel) {
                *sum += u64::from(sample);
            }
        }
        let last = &pixels[span.last];
        *out = std::array::from_fn(|c| {
            span.head * u64::from(first[c]) + of * whole[c] + span.tail * u64::from(last[c])
        });
    }
}

/// `n / by` by a multiplication, which costs much less than a 64-bit division
/// for each byte of a row. Exact while the quotient is under 2^32: the
/// estimate is then at most one off, and is corrected.
fn divider(by: u64) -> impl Fn(u64) -> u64 {
    let inverse = 1.0 / by as f64;
    move |n| {
        let near = (n as f64 * inverse) as u64;
        if near * by > n {
            near - 1
        } else if n - near * by >= by {
            near + 1
        } else {
            near
        }
    }
}

/// Makes rows of samples into rows of another size: each output pixel is the
/// average of the source pixels its box covers, weighed by how much of each it
/// covers. Holds two rows of the output's width.
#[doc(hidden)]
pub struct Reducer {
    from: (u32, u32),
    to: (u32, u32),
    window: Window,
    channels: usize,
    /// The source rows taken, and the output rows given.
    taken: u32,
    given: u32,
    /// One span an output column, made with the first row.
    spans: Vec<Span>,
    /// The last source row at the output's width.
    line: Vec<u64>,
    /// The source rows of the output row, summed.
    sums: Vec<u64>,
    row: Vec<u8>,
}

impl Reducer {
    #[doc(hidden)]
    pub fn new(from: (u32, u32), to: (u32, u32), channels: usize) -> Self {
        Self {
            from,
            to,
            window: Window::default(),
            channels,
            taken: 0,
            given: 0,
            spans: Vec::new(),
            line: Vec::new(),
            sums: Vec::new(),
            row: Vec::new(),
        }
    }

    /// Lays the picture over only the part of its output pixels that `window`
    /// leaves it.
    #[doc(hidden)]
    pub fn within(mut self, window: Window) -> Self {
        self.window = window;
        self
    }

    /// Takes the next source row and calls `give` with each output row that it
    /// completes, and that row's number.
    #[doc(hidden)]
    pub fn push(&mut self, samples: &[u8], give: &mut dyn FnMut(u32, &[u8])) {
        if self.taken >= self.from.1 {
            return;
        }
        let at = self.taken;
        self.taken += 1;
        let window = self.window;
        if self.from == self.to && window == Window::default() {
            give(at, samples);
            return;
        }
        let wide = Axis::new(self.from.0, self.to.0, window.lead[0], window.trail[0]);
        let tall = Axis::new(self.from.1, self.to.1, window.lead[1], window.trail[1]);
        if self.spans.is_empty() {
            let to = self.to.0;
            self.spans.extend((0..to).map(|x| Span::new(x, wide)));
            self.line.resize(to as usize * self.channels, 0);
        }
        let of = wide.length;
        let across = match self.channels {
            1 => across::<1>,
            2 => across::<2>,
            3 => across::<3>,
            _ => across::<4>,
        };
        across(&self.spans, of, samples, &mut self.line);
        self.sums.resize(self.line.len(), 0);
        // In the units of `tall`, a source row is `tall.length` high.
        let (top, bottom) = (u64::from(at) * tall.length, u64::from(at + 1) * tall.length);
        // Of a pixel the picture covers all the width of.
        let full = 8 * wide.from;
        while self.given < self.to.1 {
            let (start, end) = tall.pixel(self.given);
            let part = bottom.min(end).saturating_sub(top.max(start));
            for (sum, &sample) in self.sums.iter_mut().zip(&self.line) {
                *sum += part * sample;
            }
            if bottom < end {
                break;
            }
            self.row.clear();
            let total = full * (end - start);
            let mean = divider(total);
            self.row
                .extend(self.sums.iter().map(|&s| mean(s + total / 2) as u8));
            // The first and last columns may cover less than `full`.
            for x in [0, self.spans.len() - 1] {
                let weight = self.spans[x].weight;
                if weight == full {
                    continue;
                }
                let total = weight * (end - start);
                let values = x * self.channels..(x + 1) * self.channels;
                for (value, &sum) in self.row[values.clone()].iter_mut().zip(&self.sums[values]) {
                    *value = ((sum + total / 2) / total) as u8;
                }
            }
            self.sums.fill(0);
            give(self.given, &self.row);
            self.given += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Reducer, divider};

    #[test]
    fn the_divider_is_the_integer_division() {
        for by in [1u64, 3, 7, 49, 1_700 * 2_200, 4_294_967_295] {
            for quotient in [1u64, 2, 49, 254, 255] {
                for n in [quotient * by - 1, quotient * by, quotient * by + by / 2] {
                    assert_eq!(divider(by)(n), n / by, "{n} / {by}");
                }
            }
        }
    }

    /// How much of source pixel `i` output pixel `o` covers, in `of`ths of a
    /// source pixel, for `from` pixels made into `of`.
    fn covered(o: u32, i: u32, from: u32, of: u32) -> u64 {
        let [o, i, from, of] = [o, i, from, of].map(u64::from);
        ((o + 1) * from)
            .min((i + 1) * of)
            .saturating_sub((o * from).max(i * of))
    }

    #[test]
    fn a_reduced_picture_is_the_average_of_what_each_pixel_covers() {
        for (from, to) in [
            ((7, 5), (3, 2)),
            ((10, 9), (9, 8)),
            ((8, 8), (8, 3)),
            ((9, 4), (4, 4)),
            ((100, 3), (7, 1)),
            ((5, 3), (1, 1)),
        ] {
            for channels in 1..=4usize {
                let wide = from.0 as usize * channels;
                let samples: Vec<u8> = (0..wide * from.1 as usize)
                    .map(|i| (i * 89 % 256) as u8)
                    .collect();
                let mut got = Vec::new();
                let mut reducer = Reducer::new(from, to, channels);
                for row in samples.chunks_exact(wide) {
                    reducer.push(row, &mut |_, row| got.extend_from_slice(row));
                }
                let mut expected = Vec::new();
                let total = u64::from(from.0) * u64::from(from.1);
                for (y, x) in (0..to.1).flat_map(|y| (0..to.0).map(move |x| (y, x))) {
                    for c in 0..channels {
                        let mut sum = 0;
                        for (j, row) in samples.chunks_exact(wide).enumerate() {
                            let tall = covered(y, j as u32, from.1, to.1);
                            for i in 0..from.0 {
                                let across = covered(x, i, from.0, to.0);
                                sum += tall * across * u64::from(row[i as usize * channels + c]);
                            }
                        }
                        expected.push(((sum + total / 2) / total) as u8);
                    }
                }
                assert_eq!(got, expected, "{from:?} to {to:?}, {channels} channels");
            }
        }
    }
}

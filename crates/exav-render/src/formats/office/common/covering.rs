//! The first of a list of ranges that covers a position, and the run of a
//! list of runs that does, found by a search. Walking the list for each
//! position is quadratic where a document has many ranges (links, columns) or
//! runs and many positions to ask about.

use std::collections::BTreeSet;

#[cfg(test)]
thread_local! {
    /// The entries of the searches of this module and of the callers that
    /// count with it, looked at on this thread, for the tests that count them.
    pub(crate) static PROBES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// For each position, the first range of a list that covers it.
#[derive(Debug, Default)]
pub struct Covering {
    /// From each position, the range that covers it up to the next one.
    steps: Vec<(u64, Option<usize>)>,
}

impl Covering {
    /// The ranges as `(from, to)`, `to` excluded, which may overlap and come
    /// in any order. One with `from >= to` covers nothing.
    pub fn new(ranges: impl Iterator<Item = (u64, u64)>) -> Covering {
        // A range comes in at its first position and goes out at its end.
        let mut events: Vec<(u64, bool, usize)> = vec![];
        for (k, (from, to)) in ranges.enumerate() {
            if from < to {
                events.push((from, false, k));
                events.push((to, true, k));
            }
        }
        events.sort_unstable();
        let mut active = BTreeSet::new();
        let mut steps: Vec<(u64, Option<usize>)> = vec![];
        let mut i = 0;
        while i < events.len() {
            let at = events[i].0;
            while let Some(&(pos, out, k)) = events.get(i)
                && pos == at
            {
                if out {
                    active.remove(&k);
                } else {
                    active.insert(k);
                }
                i += 1;
            }
            steps.push((at, active.first().copied()));
        }
        Covering { steps }
    }

    /// The place in the list of the first range that covers `pos`.
    pub fn at(&self, pos: u64) -> Option<usize> {
        let k = self.steps.partition_point(|&(from, _)| {
            #[cfg(test)]
            PROBES.with(|c| c.set(c.get() + 1));
            from <= pos
        });
        self.steps[k.checked_sub(1)?].1
    }
}

/// Where each run of a list of runs ends, to find the run that covers a
/// character by a search, not by walking the list from its start.
#[derive(Debug)]
pub struct Ends(Vec<usize>);

impl Ends {
    /// The ends of runs that cover `counts` characters each, in order. A sum
    /// that does not fit stops at `usize::MAX`.
    pub fn new(counts: &mut dyn Iterator<Item = usize>) -> Ends {
        let mut end = 0usize;
        Ends(
            counts
                .map(|n| {
                    end = end.saturating_add(n);
                    end
                })
                .collect(),
        )
    }

    /// The place in the list of the first run that covers character `at`:
    /// how many runs there are when none does. A run of no characters covers
    /// none.
    pub fn index(&self, at: usize) -> usize {
        self.0.partition_point(|&end| {
            #[cfg(test)]
            PROBES.with(|c| c.set(c.get() + 1));
            end <= at
        })
    }

    /// Where the run at place `k` of the list ends.
    pub fn end(&self, k: usize) -> Option<usize> {
        self.0.get(k).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Overlapping ranges, in no order, with an empty one and one at the end
    /// of the positions: each position gets the first range of the list that
    /// covers it, as a walk of the list would give.
    #[test]
    fn the_first_range_of_the_list_that_covers_a_position() {
        let ranges: Vec<(u64, u64)> = vec![
            (10, 20),
            (5, 12),
            (15, 15),
            (0, 3),
            (12, 30),
            (u64::MAX - 1, u64::MAX),
            (18, 19),
        ];
        let covering = Covering::new(ranges.iter().copied());
        for pos in (0..40).chain(u64::MAX - 3..=u64::MAX) {
            let walked = ranges
                .iter()
                .position(|&(from, to)| from <= pos && pos < to);
            assert_eq!(covering.at(pos), walked, "position {pos}");
        }
        assert_eq!(Covering::new(std::iter::empty()).at(0), None);
    }
}

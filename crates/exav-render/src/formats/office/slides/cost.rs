//! What a shape and its text cost in the presentation model, counted against
//! the memory limit.

use crate::formats::office::common::error::{Error, Result};
use crate::formats::office::common::limits::Budget;
use crate::formats::office::slides::model::{Paragraph, Run, RunKind, Shape, Sp, TextBody};

/// What one shape costs in the model, beyond its text and pictures: the shape
/// and the largest of what it holds.
pub(crate) const SHAPE_BYTES: u64 = (size_of::<Shape>() + size_of::<Sp>()) as u64;

/// What the paragraphs and runs of a text body take in the model: each one's
/// size, as it is held, and the text of the runs.
pub(crate) fn text_bytes(text: &TextBody) -> u64 {
    text.paras
        .iter()
        .map(|p| {
            let runs: usize = p
                .runs
                .iter()
                .map(|r| {
                    size_of::<Run>()
                        + match &r.kind {
                            RunKind::Text(s) | RunKind::Field(_, s) => s.len(),
                            RunKind::Break => 0,
                        }
                })
                .sum();
            (size_of::<Paragraph>() + runs) as u64
        })
        .sum()
}

impl Budget {
    /// One more shape, and `extra` bytes of its own text.
    pub fn shape(&mut self, extra: usize) -> Result<()> {
        self.shapes += 1;
        if self.shapes > self.limits.max_shapes {
            return Err(Error::TooLarge("shapes"));
        }
        self.alloc(SHAPE_BYTES + extra as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::office::common::limits::Limits;

    #[test]
    fn shapes_are_bounded() {
        let mut b = Budget::new(Limits::default().with_max_shapes(2));
        assert!(b.shape(0).is_ok());
        assert!(b.shape(0).is_ok());
        assert_eq!(b.shape(0), Err(Error::TooLarge("shapes")));
    }
}

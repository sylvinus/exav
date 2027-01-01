//! What a shape and its text cost in the presentation model, counted against
//! the memory limit.

use crate::formats::office::common::error::{Error, Result};
use crate::formats::office::common::limits::Budget;
use crate::formats::office::slides::model::{
    Geometry, Link, Paragraph, PathCmd, Run, RunKind, RunProps, Shape, Sp, TextBody,
};

/// What one shape costs in the model, beyond its text and pictures: the shape
/// and the largest of what it holds.
pub(crate) const SHAPE_BYTES: u64 = (size_of::<Shape>() + size_of::<Sp>()) as u64;

/// The names of fonts and the link run properties hold.
fn strings(p: &RunProps) -> usize {
    let fonts = [&p.font, &p.ea_font, &p.cs_font, &p.sym_font];
    let link = match &p.link {
        Some(Link::Url(u)) => u.len(),
        _ => 0,
    };
    fonts.into_iter().flatten().map(String::len).sum::<usize>() + link
}

/// What a run takes in the model: its size, its text and what its properties
/// hold.
pub(crate) fn run_bytes(kind: &RunKind, props: &RunProps) -> u64 {
    let text = match kind {
        RunKind::Text(s) | RunKind::Field(_, s) => s.len(),
        RunKind::Break => 0,
    };
    (size_of::<Run>() + text + strings(props)) as u64
}

/// What a paragraph takes besides its runs; `end` are the properties of its
/// mark.
pub(crate) fn paragraph_bytes(end: &RunProps) -> u64 {
    (size_of::<Paragraph>() + strings(end)) as u64
}

/// What the commands of a geometry's paths take in the model.
pub(crate) fn geometry_bytes(g: &Geometry) -> u64 {
    match g {
        Geometry::Preset { .. } => 0,
        Geometry::Custom(paths) => {
            let cmds: usize = paths.iter().map(|p| p.cmds.len()).sum();
            (cmds * size_of::<PathCmd>()) as u64
        }
    }
}

/// What the paragraphs and runs of a text body take in the model.
pub(crate) fn text_bytes(text: &TextBody) -> u64 {
    text.paras
        .iter()
        .map(|p| {
            let runs: u64 = p.runs.iter().map(|r| run_bytes(&r.kind, &r.props)).sum();
            paragraph_bytes(&p.end) + runs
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

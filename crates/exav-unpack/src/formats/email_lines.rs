//! The lines of a message that none of its parts holds: its header block, the
//! headers of each part, the delimiters, and the text before the first part and
//! after the last. A consumer that searches a mail by lines asks for them
//! ([`crate::Budget::set_unheld_lines`]), one member for each message and each
//! message attached to one, so that every line of the mail is found once: in a
//! part when a part holds it, in this member when none does.
//!
//! The member is the message as it lies, with the bytes of the body of each
//! part, and of each message attached to it, left out. Their line breaks stay,
//! so that a line of the member is numbered as in the message.

use crate::source::{ByteSource, CHUNK};
use crate::stream::MemberMeta;
use std::io::{self, Read};
use std::ops::Range;

/// A message whose lines are handed over: what it is called, where it lies in
/// the bytes the ranges are in, and which ranges a part, or a message attached
/// to it, holds.
pub(super) struct Unheld {
    /// The name of the member. The message's own is `headers`; that of an
    /// attached message, `email-part-3/headers`.
    pub name: String,
    pub region: Range<usize>,
    pub held: Vec<Range<usize>>,
}

impl Unheld {
    /// The message that is the whole of what the reader was given.
    pub fn first(prefix: &str, region: Range<usize>) -> Self {
        Unheld {
            name: format!("{prefix}headers"),
            region,
            held: Vec::new(),
        }
    }

    /// The message that is the part called `part`, lying in `region`.
    pub fn attached(part: &str, region: Range<usize>) -> Self {
        Unheld {
            name: format!("{part}/headers"),
            region,
            held: Vec::new(),
        }
    }

    /// What the visitor is told of the member.
    pub fn meta(&self) -> MemberMeta {
        MemberMeta {
            name: self.name.clone(),
            unheld_lines: true,
            ..MemberMeta::default()
        }
    }
}

/// The lines of one message: the bytes of `region` of `src` that no range of
/// `held` covers, and the line breaks of those that one does. What `lead` has
/// comes first: the line that starts a message of a mailbox.
pub(super) struct Rest<'a> {
    src: &'a dyn ByteSource,
    lead: &'a [u8],
    at: usize,
    end: usize,
    /// Sorted, apart, within the region.
    held: Vec<Range<usize>>,
    next: usize,
    /// Line breaks of held bytes read, not yet handed over.
    owed: usize,
}

impl<'a> Rest<'a> {
    pub fn new(
        src: &'a dyn ByteSource,
        lead: &'a [u8],
        region: Range<usize>,
        held: Vec<Range<usize>>,
    ) -> Self {
        let mut held: Vec<Range<usize>> = held
            .into_iter()
            .map(|r| r.start.max(region.start)..r.end.min(region.end))
            .filter(|r| r.start < r.end)
            .collect();
        held.sort_unstable_by_key(|r| r.start);
        let mut apart: Vec<Range<usize>> = Vec::with_capacity(held.len());
        for r in held {
            match apart.last_mut() {
                Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
                _ => apart.push(r),
            }
        }
        Rest {
            src,
            lead,
            at: region.start,
            end: region.end,
            held: apart,
            next: 0,
            owed: 0,
        }
    }

    /// Whether there is anything to read.
    pub fn is_empty(&self) -> bool {
        self.lead.is_empty() && self.at >= self.end
    }

    fn ended_early(&self) -> io::Error {
        io::Error::other(
            self.src
                .read_error()
                .unwrap_or_else(|| "the source ended early".to_string()),
        )
    }
}

impl Read for Rest<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if !self.lead.is_empty() {
            let n = self.lead.len().min(buf.len());
            buf[..n].copy_from_slice(&self.lead[..n]);
            self.lead = &self.lead[n..];
            return Ok(n);
        }
        loop {
            if self.owed > 0 {
                let n = self.owed.min(buf.len());
                buf[..n].fill(b'\n');
                self.owed -= n;
                return Ok(n);
            }
            if self.at >= self.end {
                return Ok(0);
            }
            match self.held.get(self.next) {
                // In a held range: only its line breaks are kept.
                Some(r) if r.start <= self.at => {
                    let stop = r.end;
                    let w = self.src.window(self.at, (stop - self.at).min(CHUNK));
                    if w.is_empty() {
                        return Err(self.ended_early());
                    }
                    self.owed += memchr::memchr_iter(b'\n', &w).count();
                    self.at += w.len();
                    if self.at >= stop {
                        self.next += 1;
                    }
                }
                held => {
                    let stop = held.map_or(self.end, |r| r.start);
                    let w = self.src.window(self.at, (stop - self.at).min(buf.len()));
                    if w.is_empty() {
                        return Err(self.ended_early());
                    }
                    buf[..w.len()].copy_from_slice(&w);
                    self.at += w.len();
                    return Ok(w.len());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &[u8], lead: &[u8], region: Range<usize>, held: Vec<Range<usize>>) -> Vec<u8> {
        let src: &[u8] = text;
        let mut out = Vec::new();
        Rest::new(&src, lead, region, held)
            .read_to_end(&mut out)
            .unwrap();
        out
    }

    /// What a part holds is left out but for its line breaks, ranges that
    /// overlap are one, and the lead comes first.
    #[test]
    fn a_held_range_keeps_its_line_breaks_only() {
        let text = b"head\nbody one\nbody two\ntail\n";
        let out = read(text, b"lead\n", 0..text.len(), vec![10..22, 5..15]);
        assert_eq!(out, b"lead\nhead\n\n\ntail\n");
        // A range outside the region is not one.
        let before = 0..14;
        assert_eq!(
            read(text, b"", 5..text.len(), vec![before]),
            b"\nbody two\ntail\n"
        );
    }

    /// The line breaks of a range longer than a chunk are all kept.
    #[test]
    fn the_line_breaks_of_a_range_longer_than_a_chunk_are_kept() {
        let text = b"x\n".repeat(10 * CHUNK);
        let held = 2..text.len() - 2;
        let out = read(&text, b"", 0..text.len(), vec![held]);
        let mut want = b"x\n".to_vec();
        want.extend(std::iter::repeat_n(b'\n', 10 * CHUNK - 2));
        want.extend_from_slice(b"x\n");
        assert!(out == want, "{} bytes", out.len());
    }
}

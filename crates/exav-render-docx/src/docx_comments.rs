//! exav's own: the comments of a document, each with its replies, and where the
//! text they are about is drawn. The layout does not know of comments, so that
//! a document is drawn the same with and without them: their text is found
//! again among the paragraphs drawn.

use std::collections::{HashMap, HashSet};

use exav_render_ooxml::shim::guard;
use exav_render_ooxml::view::Limits;

use crate::docx_parse::BlockContent;
use crate::docx_parse::comments::Comment as Parsed;
use crate::docx_parse::inline::{InlineNode, Run, RunContent};
use crate::docx_parse::paragraph::{Paragraph, ParagraphContent};
use crate::docx_places::{AHEAD, PARAGRAPHS, same};

/// Elements inside each other that are followed.
const DEPTH: usize = 32;
/// How far what is drawn and what the file says are looked for again in each
/// other after they differ: a list label, the number of a note, a field.
const RESUME: usize = 48;
/// Characters that must agree there.
const AGREE: usize = 4;
/// Characters that tell whether a paragraph is the one drawn.
const TELLING: usize = 64;

/// What a comment says, or a reply to one.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Said {
    pub author: String,
    /// ISO 8601, without a zone where the file gives the author's local time.
    pub date: String,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Comment {
    pub said: Said,
    pub resolved: bool,
    pub replies: Vec<Said>,
    /// `[x, y, width, height]` of the text it is about, of its first line when
    /// there are several.
    pub area: Option<[f64; 4]>,
}

pub(crate) struct Thread {
    id: i64,
    pub(crate) said: Said,
    pub(crate) resolved: bool,
    pub(crate) replies: Vec<Said>,
}

#[derive(Default)]
pub(crate) struct Threads {
    /// In the order of the file.
    pub(crate) list: Vec<Thread>,
    /// Some comments or some of their text are left out.
    pub(crate) capped: bool,
}

/// Puts replies under the comment they lead to, as Word shows them.
pub(crate) fn threads(comments: &[Parsed], limits: &Limits) -> Threads {
    let mut by_id = HashMap::with_capacity(comments.len());
    for (at, comment) in comments.iter().enumerate() {
        by_id.entry(comment.id as i64).or_insert(at);
    }
    let up = |at: usize| {
        let parent = comments[at].parent_id? as i64;
        by_id.get(&parent).copied().filter(|&up| up != at)
    };
    // Each chain is walked once, however long the file makes it.
    let mut roots: Vec<Option<usize>> = vec![None; comments.len()];
    for from in 0..comments.len() {
        let (mut at, mut path) = (from, HashSet::new());
        // In a ring of replies the first one met again is the comment.
        while roots[at].is_none() && path.insert(at) {
            match up(at) {
                Some(up) => at = up,
                None => break,
            }
        }
        let root = roots[at].unwrap_or(at);
        for member in path {
            roots[member] = Some(root);
        }
    }

    let most = |limit: u64| match limit {
        0 => u64::MAX,
        limit => limit,
    };
    let (mut room, mut bytes) = (most(limits.max_comments), most(limits.max_comment_bytes));
    let mut threads = Threads::default();
    let mut place = HashMap::new();
    // The comments first, as a reply may be before its own in the file.
    for replies in [false, true] {
        for (at, comment) in comments.iter().enumerate() {
            let root = roots[at].unwrap_or(at);
            if (root != at) != replies {
                continue;
            }
            let thread = place.get(&root).copied();
            if replies && thread.is_none() {
                continue;
            }
            if room == 0 || bytes == 0 {
                threads.capped = true;
                return threads;
            }
            room -= 1;
            let Some(said) = said(comment, &mut bytes, &mut threads.capped) else {
                threads.capped = true;
                return threads;
            };
            if let Some(thread) = thread {
                let thread: &mut Thread = &mut threads.list[thread];
                thread.replies.push(said);
                continue;
            }
            place.insert(at, threads.list.len());
            threads.list.push(Thread {
                id: comment.id as i64,
                said,
                resolved: comment.done == Some(true),
                replies: Vec::new(),
            });
        }
    }
    threads
}

/// `None` when there is no memory left. `bytes` is the room for text; what does
/// not fit is cut, and `cut` set.
fn said(comment: &Parsed, bytes: &mut u64, cut: &mut bool) -> Option<Said> {
    let mut take = |text: &str| {
        let mut end = usize::try_from(*bytes).map_or(text.len(), |most| most.min(text.len()));
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        // Text that does not fit ends the list, also where no byte of it does.
        if end < text.len() {
            *cut = true;
            *bytes = 0;
        } else {
            *bytes -= end as u64;
        }
        guard::memory(end as u64 + 64).then(|| text[..end].to_owned())
    };
    let author = take(&comment.author)?;
    let mut text = String::new();
    for (at, paragraph) in comment.content.iter().enumerate() {
        if at > 0 {
            text.push('\n');
        }
        walk(paragraph, &mut |event| {
            if let Event::Text(part) = event
                && guard::work(part.len() as u64 / 16 + 1)
            {
                text.push_str(part);
            }
        });
    }
    // The model holds it already: this copy is dropped at once.
    let text = take(text.trim())?;
    // What the comment itself says is the author's clock, though marked as UTC.
    let date = comment.date.as_deref().unwrap_or_default();
    let date = match comment.date_utc {
        Some(_) => date,
        None => date.strip_suffix('Z').unwrap_or(date),
    };
    let date = date.chars().take(40).collect();
    Some(Said { author, date, text })
}

enum Event<'a> {
    Text(&'a str),
    Start(f64),
    /// The end of a comment's range, or its mark.
    End(f64),
}

fn walk<'a>(paragraph: &'a Paragraph, each: &mut dyn FnMut(Event<'a>)) {
    for content in &paragraph.content {
        match content {
            ParagraphContent::Inline(node) => inline(node, 0, each),
            ParagraphContent::Tracked(tracked) => {
                for node in &tracked.content {
                    inline(node, 0, each);
                }
            }
            ParagraphContent::CommentRange(range) if range.node_type == "commentRangeStart" => {
                each(Event::Start(range.id));
            }
            ParagraphContent::CommentRange(range) => each(Event::End(range.id)),
            _ => {}
        }
    }
}

fn inline<'a>(node: &'a InlineNode, depth: usize, each: &mut dyn FnMut(Event<'a>)) {
    if depth > DEPTH {
        return;
    }
    let (nodes, runs): (&[InlineNode], &[Run]) = match node {
        InlineNode::Run(run) => return content(&run.content, each),
        InlineNode::Hyperlink(link) => (
            link.structured_children.as_ref().unwrap_or(&link.children),
            &[],
        ),
        InlineNode::InlineSdt(sdt) => (&sdt.content, &[]),
        InlineNode::Tracked(tracked) => (&tracked.content, &[]),
        InlineNode::SimpleField(field) => (&[], &field.content),
        InlineNode::ComplexField(field) => (&[], &field.field_result),
        _ => return,
    };
    for node in nodes {
        inline(node, depth + 1, each);
    }
    for run in runs {
        content(&run.content, each);
    }
}

fn content<'a>(content: &'a [RunContent], each: &mut dyn FnMut(Event<'a>)) {
    for content in content {
        match content {
            RunContent::Text { text, .. } => each(Event::Text(text)),
            RunContent::Tab => each(Event::Text("\t")),
            RunContent::Break { .. } => each(Event::Text("\n")),
            RunContent::NoBreakHyphen => each(Event::Text("\u{2011}")),
            RunContent::CommentReference { id: Some(id) } => each(Event::End(*id)),
            _ => {}
        }
    }
}

/// The text of a paragraph as drawn on a page, or a part of it.
pub(crate) struct Fragment {
    pub(crate) page: usize,
    /// Among those of the page.
    pub(crate) number: usize,
    pub(crate) id: Option<String>,
    /// One line: nothing drawn tells which paragraph it is of.
    pub(crate) line: bool,
    /// Without spaces.
    pub(crate) text: String,
}

/// Characters `from..to` of a fragment.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Spot {
    pub(crate) number: usize,
    pub(crate) from: usize,
    pub(crate) to: usize,
}

/// Where a comment is: its thread, its page, and its text there.
pub(crate) struct Placed {
    pub(crate) thread: usize,
    pub(crate) page: Option<usize>,
    pub(crate) spot: Option<Spot>,
}

/// Where the text of a thread is in a paragraph.
struct Span {
    thread: usize,
    from: usize,
    to: usize,
}

/// Comments whose text is not known yet, from paragraph to paragraph.
struct Open<'a> {
    threads: &'a HashMap<i64, usize>,
    done: Vec<bool>,
    /// The threads whose range is open, and the character it starts at.
    from: HashMap<usize, usize>,
    /// Marked where there is no text.
    bare: Vec<usize>,
}

/// Finds the text of `threads` among `shown`, which is in reading order. `notes`
/// is the content of each footnote and endnote.
pub(crate) fn place<'a>(
    threads: &Threads,
    body: &'a [BlockContent],
    notes: impl Iterator<Item = &'a [BlockContent]>,
    shown: &[Fragment],
) -> Vec<Placed> {
    let ids: HashMap<i64, usize> = (threads.list.iter().enumerate())
        .map(|(at, thread)| (thread.id, at))
        .collect();
    let mut open = Open {
        threads: &ids,
        done: vec![false; threads.list.len()],
        from: HashMap::new(),
        bare: Vec::new(),
    };
    let mut by_id: HashMap<&str, Vec<usize>> = HashMap::new();
    for (at, fragment) in shown.iter().enumerate() {
        if let Some(id) = &fragment.id {
            by_id.entry(id).or_default().push(at);
        }
    }
    let mut placed = Vec::new();
    let (mut next, mut page) = (0, None);

    let mut paragraphs = Vec::new();
    collect(body, 0, &mut paragraphs);
    let of_body = paragraphs.len();
    for note in notes {
        collect(note, 0, &mut paragraphs);
    }
    for (at, paragraph) in paragraphs.into_iter().enumerate() {
        if !guard::work(1) {
            break;
        }
        let (text, spans) = open.read(paragraph);
        if text.is_empty() {
            continue;
        }
        let known = (paragraph.para_id.as_deref())
            .filter(|_| paragraph.repeated_para_id != Some(true))
            .and_then(|id| by_id.get(id));
        let found = match known {
            Some(list) => Some(whole(list.iter().copied(), &text, shown)),
            // The notes are drawn in another order than they are written in.
            None if at >= of_body => None,
            None => (shown[next.min(shown.len())..].iter())
                .take(AHEAD)
                .position(|f| same(&f.text, &text) || (!spans.is_empty() && close(&f.text, &text)))
                .map(|ahead| {
                    let first = next + ahead;
                    let mut length = 0;
                    let later = |&at: &usize| {
                        let on = match &shown[at] {
                            _ if at == first => true,
                            f if f.line => goes_on(&text, length, &f.text),
                            f => f.page > shown[at - 1].page,
                        };
                        length += shown[at].text.len();
                        on
                    };
                    whole((first..shown.len()).take_while(later), &text, shown)
                }),
        };
        if let Some(found) = &found
            && at < of_body
            && let (Some(&first), Some(&last)) = (found.first(), found.last())
        {
            next = last + 1;
            page = Some(shown[first].page);
        }
        if spans.is_empty() {
            continue;
        }
        let found = found.unwrap_or_default();
        let aligned = Aligned::new(&text, &found, shown);
        for span in spans {
            let (fallback, spot) = match aligned.spot(&span, shown) {
                Some((page, spot)) => (Some(page), Some(spot)),
                None => (found.first().map(|&at| shown[at].page).or(page), None),
            };
            placed.push(Placed {
                thread: span.thread,
                page: fallback,
                spot,
            });
        }
    }
    // Marked after the last text, or nowhere.
    let marked: HashSet<usize> = open.bare.iter().chain(open.from.keys()).copied().collect();
    for (thread, done) in open.done.iter().enumerate() {
        if !done || marked.contains(&thread) {
            placed.push(Placed {
                thread,
                page: page.filter(|_| marked.contains(&thread)),
                spot: None,
            });
        }
    }
    placed
}

fn collect<'a>(blocks: &'a [BlockContent], depth: usize, paragraphs: &mut Vec<&'a Paragraph>) {
    for block in blocks {
        if paragraphs.len() >= PARAGRAPHS || depth > DEPTH || !guard::work(1) {
            return;
        }
        match block {
            BlockContent::Paragraph(paragraph) => paragraphs.push(paragraph),
            BlockContent::Table(table) => {
                for cell in table.rows.iter().flat_map(|row| &row.cells) {
                    collect(&cell.content, depth + 1, paragraphs);
                }
            }
            BlockContent::BlockSdt(sdt) => collect(&sdt.content, depth + 1, paragraphs),
            BlockContent::RawXml(_) => {}
        }
    }
}

impl Open<'_> {
    /// The text of `paragraph` without spaces, and the comments whose text is
    /// in it and in none before.
    fn read(&mut self, paragraph: &Paragraph) -> (String, Vec<Span>) {
        let (mut text, mut count) = (String::new(), 0);
        let mut spans = Vec::new();
        // Marks without text of their own.
        let mut marks: Vec<(usize, usize)> = Vec::new();
        walk(paragraph, &mut |event| match event {
            Event::Text(part) => {
                if guard::work(part.len() as u64 / 16 + 1) {
                    let part = part.chars().filter(|c| !c.is_whitespace());
                    text.extend(part.inspect(|_| count += 1));
                }
            }
            Event::Start(id) => {
                if let Some(&thread) = self.threads.get(&(id as i64))
                    && !self.done[thread]
                {
                    self.from.entry(thread).or_insert(count);
                }
            }
            Event::End(id) => {
                if let Some(&thread) = self.threads.get(&(id as i64))
                    && !self.done[thread]
                {
                    self.done[thread] = true;
                    match self.from.remove(&thread) {
                        Some(from) if from < count => spans.push(Span {
                            thread,
                            from,
                            to: count,
                        }),
                        _ => marks.push((thread, count)),
                    }
                }
            }
        });
        if count == 0 {
            self.bare
                .extend(marks.into_iter().map(|(thread, _)| thread));
            return (text, spans);
        }
        // Of one marked in an empty paragraph the page alone is known.
        spans.extend(self.bare.drain(..).map(|thread| Span {
            thread,
            from: 0,
            to: 0,
        }));
        // The character before a mark.
        spans.extend(marks.into_iter().map(|(thread, at)| {
            let from = at.saturating_sub(1);
            Span {
                thread,
                from,
                to: from + 1,
            }
        }));
        // One that goes on in the next paragraph has its first line here,
        // unless it starts at the very end.
        for (thread, from) in std::mem::take(&mut self.from) {
            if from < count {
                self.done[thread] = true;
                spans.push(Span {
                    thread,
                    from,
                    to: count,
                });
            } else {
                self.from.insert(thread, 0);
            }
        }
        spans.sort_by_key(|span| (span.from, span.thread));
        (text, spans)
    }
}

/// The first of `list` that together are as long as `text`.
fn whole(list: impl Iterator<Item = usize>, text: &str, shown: &[Fragment]) -> Vec<usize> {
    let mut length = 0;
    list.take_while(|&at| {
        let more = length < text.len() && guard::work(1);
        length += shown[at].text.len();
        more
    })
    .collect()
}

/// Whether `line` is the one of `text` after its first `length` bytes, or a
/// few more or less.
fn goes_on(text: &str, length: usize, line: &str) -> bool {
    let head = line.char_indices().nth(2 * AGREE);
    let head = &line[..head.map_or(line.len(), |(at, _)| at)];
    let from = text.floor_char_boundary(length.saturating_sub(RESUME));
    let to = text.ceil_char_boundary((length + RESUME + head.len()).min(text.len()));
    guard::work(RESUME as u64 / 4) && text[from..to.max(from)].contains(head)
}

fn fold(c: char) -> char {
    c.to_lowercase().next().unwrap_or(c)
}

/// For each character of `text`, the one of `drawn` that shows it.
fn align(text: &[char], drawn: &[char]) -> Vec<Option<usize>> {
    let mut to = vec![None; text.len()];
    let agree = |i: usize, j: usize| {
        (0..AGREE).all(|k| match (text.get(i + k), drawn.get(j + k)) {
            (Some(a), Some(b)) => a == b,
            _ => k > 0,
        })
    };
    let (mut i, mut j) = (0, 0);
    while i < text.len() && j < drawn.len() {
        if text[i] == drawn[j] {
            to[i] = Some(j);
            (i, j) = (i + 1, j + 1);
            continue;
        }
        if !guard::work(RESUME as u64) {
            break;
        }
        let resume = (1..=RESUME).find_map(|by| {
            (agree(i, j + by).then_some((i, j + by)))
                .or_else(|| agree(i + by, j).then_some((i + by, j)))
        });
        (i, j) = resume.unwrap_or((i + 1, j + 1));
    }
    to
}

/// Whether `drawn` is `text` with a few characters more or less.
fn close(drawn: &str, text: &str) -> bool {
    let start = |s: &str| s.chars().take(TELLING).map(fold).collect::<Vec<_>>();
    let (drawn, text) = (start(drawn), start(text));
    if !guard::work(TELLING as u64) {
        return false;
    }
    let least = drawn.len().min(text.len());
    let agreed = align(&text, &drawn).iter().flatten().count();
    least >= AGREE && agreed * 4 >= least * 3
}

/// A paragraph beside the fragments that show it.
struct Aligned {
    /// The first character drawn of each one and those after it.
    after: Vec<Option<usize>>,
    /// The last character drawn of each one and those before it.
    before: Vec<Option<usize>>,
    /// The fragments, and where each ends.
    ends: Vec<(usize, usize)>,
}

impl Aligned {
    fn new(text: &str, found: &[usize], shown: &[Fragment]) -> Self {
        let mut drawn = Vec::new();
        let mut ends = Vec::new();
        for &at in found {
            drawn.extend(shown[at].text.chars().map(fold));
            ends.push((at, drawn.len()));
        }
        let text: Vec<char> = text.chars().map(fold).collect();
        // Two numbers of two words a character, beside those two texts.
        let bytes = 40 * text.len() as u64 + 4 * drawn.len() as u64;
        let to = match guard::hold(bytes) {
            Ok(_held) if guard::work(text.len() as u64) => align(&text, &drawn),
            _ => Vec::new(),
        };
        let mut before = to.clone();
        for at in 1..before.len() {
            before[at] = before[at].or(before[at - 1]);
        }
        let mut after = to;
        for at in (1..after.len()).rev() {
            after[at - 1] = after[at - 1].or(after[at]);
        }
        Self {
            after,
            before,
            ends,
        }
    }

    fn spot(&self, span: &Span, shown: &[Fragment]) -> Option<(usize, Spot)> {
        let last = span.to.checked_sub(1)?;
        let first = (*self.after.get(span.from)?)?;
        let last = (*self.before.get(last)?)?;
        if last < first {
            return None;
        }
        let at = self.ends.partition_point(|&(_, end)| end <= first);
        let &(fragment, end) = self.ends.get(at)?;
        let start = match at {
            0 => 0,
            at => self.ends[at - 1].1,
        };
        let fragment = &shown[fragment];
        let spot = Spot {
            number: fragment.number,
            from: first - start,
            to: (last + 1).min(end) - start,
        };
        Some((fragment.page, spot))
    }
}

#[cfg(test)]
mod tests {
    use super::{align, close};

    fn aligned(text: &str, drawn: &str) -> Vec<Option<usize>> {
        let chars = |s: &str| s.chars().collect::<Vec<_>>();
        align(&chars(text), &chars(drawn))
    }

    #[test]
    fn text_is_found_past_a_label_a_note_number_and_a_field() {
        assert_eq!(aligned("scope", "1.2scope")[0], Some(3));
        assert_eq!(aligned("onetwothree", "one1twothree")[3], Some(4));
        let changed = aligned("page7ofmany", "page12ofmany");
        assert_eq!(changed[5], Some(6));
        assert_eq!(aligned("hiddenshown", "shown")[6], Some(0));
    }

    #[test]
    fn a_paragraph_is_told_with_a_few_characters_more() {
        assert!(close("1.Thefirstof3things", "Thefirstofthings"));
        assert!(close("THEFIRST", "Thefirst"));
        assert!(!close("Anotherparagraph", "Thefirstofthings"));
    }
}

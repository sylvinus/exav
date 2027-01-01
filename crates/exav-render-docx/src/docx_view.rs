//! exav's own: a document kept open for a viewer. It is laid out once, and
//! pages are drawn from the layout.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::ops::Range;

use exav_render_ooxml::shim::guard;
use exav_render_ooxml::view::{
    self, Drawn, END_OF_LINE, Entry, Limits, Link, Needs, RTL, Target, TextData,
};
use exav_render_ooxml::{Error, Face, failed};
use serde_json::Number;

use crate::docx::font::BackstopFonts;
use crate::docx::pages::{LaidOut, WINDOW, window_of};
use crate::docx::{Document as Docx, RenderOptions};
use crate::docx_comments::{Comment, Fragment, Placed, Spot, Threads, place, threads};
use crate::docx_early::{Ask, first_pages};
use crate::docx_layout::display_list::{DisplayList, DisplayPage, Primitive};
use crate::docx_parse::nesting::with_nesting_stack;
use crate::docx_parse::xml::ParseLimits;
use crate::docx_places::{Places, Shown, places, squeeze};
use crate::docx_raster::Window;

/// CSS pixels, which pages are laid out in, to points.
const POINTS: f64 = 0.75;

/// How the first pages compare with those of the whole document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cut {
    Exact,
    /// Page totals, or what stands beside columns and objects, may move.
    Near,
}

/// The windows of pages of a long document kept at a time.
const WINDOWS: usize = 3;

struct Laid {
    /// Of a long document, what is drawn on the pages of `windows` alone.
    pages: DisplayList,
    /// Gives the other pages of a long document.
    rest: Option<LaidOut>,
    /// With what each leaves out. That of the first is the document's.
    windows: VecDeque<(Range<usize>, Vec<String>)>,
    aliases: BackstopFonts,
    /// The characters laid out that are in no font.
    missing: BTreeSet<char>,
    /// Worked out for the first link to a place, the outline or the comments,
    /// with what the search left out.
    places: Option<(Places, Vec<String>)>,
    /// Worked out with `places`: by page, in reading order.
    comments: Vec<Placed>,
}

/// What it takes to cut the first pages again with the fonts since given.
struct Early {
    data: Vec<u8>,
    ask: Ask,
    faces: Vec<(String, bool, bool, Vec<u8>)>,
}

pub struct Document {
    document: Docx,
    limits: Limits,
    needs: Needs,
    gaps: Vec<String>,
    laid: Option<Laid>,
    early: Option<Early>,
    fallbacks: HashSet<(u64, usize, bool, bool)>,
    /// Put together when first asked for.
    threads: Option<Threads>,
}

impl Document {
    /// Reads `data`, a DOCX package.
    pub fn open(data: &[u8], limits: &Limits) -> Result<Self, Error> {
        let ((document, needs), gaps) = view::call(limits, || {
            let needs = view::needs(data, limits)?;
            let document = Docx::open(data).map_err(failed)?;
            Ok((document, needs))
        })?;
        Ok(Self {
            document,
            limits: *limits,
            needs,
            gaps,
            laid: None,
            early: None,
            fallbacks: HashSet::new(),
            threads: None,
        })
    }

    /// The first `pages` pages of `data`, or `None` when there is nothing to
    /// gain by cutting it.
    pub fn open_early(
        data: &[u8],
        limits: &Limits,
        pages: usize,
    ) -> Result<Option<(Self, Cut)>, Error> {
        let ask = Ask {
            pages: pages.max(1),
            ..Ask::VIEWER
        };
        let (found, gaps) = view::call(limits, || {
            let needs = view::needs(data, limits)?;
            let first = first_pages(data, &ParseLimits::default(), &[], Default::default(), ask)
                .map_err(failed)?;
            Ok(first.map(|first| (first, needs, guard::take_missing_glyphs())))
        })?;
        Ok(found.map(|(first, needs, missing)| {
            let cut = if first.may_move {
                Cut::Near
            } else {
                Cut::Exact
            };
            let document = Self {
                document: first.document,
                limits: *limits,
                needs,
                gaps,
                laid: Some(Laid::whole(first.display_list, first.aliases, missing)),
                early: Some(Early {
                    data: data.to_vec(),
                    ask,
                    faces: Vec::new(),
                }),
                fallbacks: HashSet::new(),
                threads: None,
            };
            (document, cut)
        }))
    }

    pub fn font_needs(&self) -> Needs {
        self.needs.clone()
    }

    pub fn register_font(
        &mut self,
        family: &str,
        bold: bool,
        italic: bool,
        data: &[u8],
    ) -> Result<(), Error> {
        let data = view::face(data, bold)?;
        let id = self
            .document
            .register_font(family, bold, italic, &data)
            .map_err(failed)?;
        // One face of the same bytes and style under another name adds no glyph.
        if self
            .fallbacks
            .insert((view::digest(&data), data.len(), bold, italic))
        {
            self.document.register_glyph_fallback(bold, italic, id);
        }
        if let Some(early) = &mut self.early {
            early
                .faces
                .push((family.to_owned(), bold, italic, data.into_owned()));
        }
        self.laid = None;
        Ok(())
    }

    /// Lays the document out if it is not, and gives the number of pages.
    pub fn layout(&mut self) -> Result<usize, Error> {
        if self.laid.is_none() {
            self.lay_out()?;
        }
        let count = self.laid.as_ref().map_or(0, |laid| laid.pages.pages.len());
        Ok(match usize::try_from(self.limits.max_pages) {
            Ok(most) if most != 0 => count.min(most),
            _ => count,
        })
    }

    fn lay_out(&mut self) -> Result<(), Error> {
        if let Some(early) = &self.early {
            let ((laid, missing), gaps) = view::call(&self.limits, || {
                let faces: Vec<Face<'_>> = early
                    .faces
                    .iter()
                    .map(|(family, bold, italic, data)| Face {
                        family,
                        bold: *bold,
                        italic: *italic,
                        data,
                    })
                    .collect();
                first_pages(
                    &early.data,
                    &ParseLimits::default(),
                    &faces,
                    Default::default(),
                    early.ask,
                )
                .map_err(failed)?
                .map(|laid| (laid, guard::take_missing_glyphs()))
                .ok_or_else(|| failed("the file cannot be cut"))
            })?;
            self.document = laid.document;
            self.laid = Some(Laid::whole(laid.display_list, laid.aliases, missing));
            add(&mut self.gaps, gaps);
            return Ok(());
        }
        let document = &self.document;
        let (laid, gaps) = view::call(&self.limits, || {
            with_nesting_stack(document.nesting_depth, || {
                let laid = document.lay_out(Default::default())?;
                let window = window_of(0);
                let pages = laid.pages(document, &|page| window.contains(&page))?;
                let aliases = laid.aliases.clone();
                let long = pages.pages.len() > window.end;
                Ok(Laid {
                    rest: long.then_some(laid),
                    windows: VecDeque::from([(window, Vec::new())]),
                    ..Laid::whole(pages, aliases, guard::take_missing_glyphs())
                })
            })
            .map_err(|why: crate::docx::Error| failed(why))
        })?;
        self.laid = Some(laid);
        add(&mut self.gaps, gaps);
        Ok(())
    }

    pub fn gaps(&self) -> Vec<String> {
        self.gaps.clone()
    }

    /// Works the page out if it is not.
    fn page(&mut self, page: usize) -> Result<&DisplayPage, Error> {
        if page >= self.layout()? {
            return Err(failed("no such page"));
        }
        if let Some(laid) = &mut self.laid
            && let Some(rest) = &laid.rest
            && laid.window(page).is_none()
        {
            let window = window_of(page);
            let ((mut pages, missing), gaps) = view::call(&self.limits, || {
                let pages = pages_of(&self.document, rest, window.clone())?;
                Ok((pages, guard::take_missing_glyphs()))
            })?;
            while laid.windows.len() >= WINDOWS {
                laid.windows.pop_front();
            }
            // What the others show stays; the rest is bare pages in the new list.
            for kept in laid.windows.iter().flat_map(|(window, _)| window.clone()) {
                if let (Some(new), Some(old)) =
                    (pages.pages.get_mut(kept), laid.pages.pages.get_mut(kept))
                {
                    std::mem::swap(new, old);
                }
            }
            laid.pages = pages;
            laid.windows.push_back((window, gaps));
            laid.missing.extend(missing);
        }
        self.laid
            .as_ref()
            .and_then(|laid| laid.pages.pages.get(page))
            .ok_or_else(|| failed("no such page"))
    }

    pub fn page_size(&mut self, page: usize) -> Result<(f64, f64), Error> {
        let page = (page < self.layout()?)
            .then(|| self.laid.as_ref()?.pages.pages.get(page))
            .flatten()
            .ok_or_else(|| failed("no such page"))?;
        Ok((number(&page.width) * POINTS, number(&page.height) * POINTS))
    }

    /// The `width` x `height` pixels whose first is the page's point
    /// `(x, y) / scale`; `scale` is pixels a point.
    #[allow(clippy::too_many_arguments)]
    pub fn draw(
        &mut self,
        page: usize,
        scale: f64,
        x: f64,
        y: f64,
        width: u32,
        height: u32,
        background: u32,
    ) -> Result<Drawn, Error> {
        self.page(page)?;
        let (document, Some(laid)) = (&self.document, &self.laid) else {
            return Err(failed("no such page"));
        };
        let options = RenderOptions {
            scale: (scale * POINTS) as f32,
            fonts: Default::default(),
            window: Some(Window {
                x: x as f32,
                y: y as f32,
                width,
                height,
                background: background.to_be_bytes(),
            }),
        };
        let (rgba, mut gaps) = view::call(&self.limits, || {
            // Known since the page was laid out.
            if let Some(shown) = laid.pages.pages.get(page)
                && !laid.missing.is_empty()
            {
                shown
                    .primitives
                    .iter()
                    .filter_map(piece)
                    .flat_map(|piece| piece.text.chars().collect::<Vec<_>>())
                    .filter(|ch| laid.missing.contains(ch))
                    .for_each(guard::missing_glyph);
            }
            with_nesting_stack(document.nesting_depth, || {
                document.render_display_list_scaled(
                    &laid.pages,
                    page,
                    &options,
                    laid.aliases.clone(),
                    Some(Vec::new()),
                )
            })
            .map(|picture| view::straight(picture.bytes))
            .map_err(failed)
        })?;
        view::add(&mut gaps, laid.window(page).unwrap_or_default());
        Ok(Drawn { rgba, gaps })
    }

    /// The page's text, a run a piece of a line, in the order it is painted.
    pub fn text(&mut self, page: usize) -> Result<(TextData, Vec<String>), Error> {
        let limits = self.limits;
        let page = self.page(page)?;
        view::call(&limits, || {
            let pieces = pieces(page);
            let mut data = TextData::new();
            for (at, piece) in pieces.iter().enumerate() {
                let last = pieces
                    .get(at + 1)
                    .is_none_or(|next| (next.baseline - piece.baseline).abs() > 0.5);
                let flags = if piece.rtl { RTL } else { 0 } | if last { END_OF_LINE } else { 0 };
                data.push(
                    &piece.text,
                    piece.affine(),
                    piece.size * POINTS,
                    piece.width * POINTS,
                    flags,
                    &piece.edges,
                );
            }
            Ok(data)
        })
    }

    /// The links to addresses, and to the bookmarks that are on a page.
    pub fn links(&mut self, page: usize) -> Result<Vec<Link>, Error> {
        let count = self.layout()?;
        let to_place = |piece: Piece<'_>| piece.href.is_some_and(|href| href.starts_with('#'));
        if self
            .page(page)?
            .primitives
            .iter()
            .filter_map(piece)
            .any(to_place)
        {
            self.find_places()?;
        }
        let limits = self.limits;
        let places = self.laid.as_ref().and_then(|laid| laid.places.as_ref());
        let display = self
            .laid
            .as_ref()
            .and_then(|laid| laid.pages.pages.get(page))
            .ok_or_else(|| failed("no such page"))?;
        let (links, _) = view::call(&limits, || {
            let mut links: Vec<Link> = Vec::new();
            for piece in &pieces(display) {
                let to = match piece.href {
                    None => continue,
                    Some("#" | "#_top") => Target::Place { page: 0, y: 0.0 },
                    Some(href) => match href.strip_prefix('#') {
                        None => Target::Url(href.to_owned()),
                        Some(name) => match places.and_then(|(p, _)| p.bookmarks.get(name)) {
                            Some(&(page, top)) if page < count => Target::Place {
                                page,
                                y: top * POINTS,
                            },
                            _ => continue,
                        },
                    },
                };
                let area = [
                    piece.x * POINTS,
                    (piece.baseline - piece.size) * POINTS,
                    piece.width * POINTS,
                    piece.size * 1.25 * POINTS,
                ];
                match links.last_mut() {
                    Some(link) if link.to == to => link.areas.push(area),
                    _ => links.push(Link {
                        areas: vec![area],
                        to,
                    }),
                }
            }
            Ok(links)
        })?;
        Ok(links)
    }

    fn find_places(&mut self) -> Result<(), Error> {
        self.layout()?;
        self.thread()?;
        let (document, Some(laid)) = (&self.document, &mut self.laid) else {
            return Ok(());
        };
        if laid.places.is_none() {
            let threads = self.threads.as_ref().filter(|t| !t.list.is_empty());
            let ((found, comments), gaps) = view::call(&self.limits, || {
                let mut shown = Vec::new();
                let (mut fragments, mut of_notes) = (Vec::new(), Vec::new());
                // Charged past `passing`, which gives back what is charged in it.
                let kept = Cell::new(0);
                let mut look = |pages: &DisplayList, range: Range<usize>| {
                    for (page, display) in pages.pages.iter().enumerate().skip(range.start) {
                        if page >= range.end || !guard::work(display.primitives.len() as u64) {
                            break;
                        }
                        let on_page = paragraphs(&display.primitives).into_iter();
                        shown.extend(on_page.map(|(text, top)| Shown { page, text, top }));
                        if threads.is_some() {
                            for (fragment, note) in fragments_of(page, display) {
                                let to = if note { &mut of_notes } else { &mut fragments };
                                let entry = size_of::<Fragment>() + 32;
                                kept.set(kept.get() + (fragment.text.len() + entry) as u64);
                                to.push(fragment);
                            }
                        }
                    }
                };
                let count = laid.pages.pages.len();
                match &laid.rest {
                    None => look(&laid.pages, 0..count),
                    Some(rest) => {
                        for from in (0..count).step_by(WINDOW) {
                            if !guard::memory(kept.take()) {
                                break;
                            }
                            let window = window_of(from);
                            if laid.window(from).is_some() {
                                look(&laid.pages, window);
                                continue;
                            }
                            guard::passing(|| {
                                pages_of(document, rest, window.clone())
                                    .map(|pages| look(&pages, window))
                            })?;
                        }
                    }
                }
                // Past the budget what is found so far is used.
                let _ = guard::memory(kept.take());
                let model = document.model();
                let found = places(&model.body.content, &shown);
                let Some(threads) = threads else {
                    return Ok((found, Vec::new()));
                };
                fragments.append(&mut of_notes);
                let notes = model.footnotes.iter().chain(&model.endnotes);
                let notes = notes.map(|note| &note.content[..]);
                let mut comments = place(threads, &model.body.content, notes, &fragments);
                // Of the first pages, one not found may be on those to come.
                if self.early.is_some() {
                    comments.retain(|comment| comment.page.is_some());
                }
                comments.sort_by_key(|comment| {
                    let spot = comment.spot.map(|spot| (spot.number, spot.from));
                    let spot = spot.unwrap_or((usize::MAX, 0));
                    (comment.page.unwrap_or(0), spot, comment.thread)
                });
                Ok((found, comments))
            })?;
            laid.places = Some((found, gaps));
            laid.comments = comments;
        }
        Ok(())
    }

    /// Puts the comments together if they are not.
    fn thread(&mut self) -> Result<&Threads, Error> {
        let threads = match self.threads.take() {
            Some(threads) => threads,
            None => {
                let (limits, document) = (&self.limits, &self.document);
                let comments = document.model().body.comments.as_deref();
                let (threads, gaps) =
                    view::call(limits, || Ok(threads(comments.unwrap_or_default(), limits)))?;
                add(&mut self.gaps, gaps);
                threads
            }
        };
        Ok(self.threads.insert(threads))
    }

    /// How many comments the document has, without the replies, and whether the
    /// limits left some or some of their text out. Needs no layout.
    pub fn comment_count(&mut self) -> Result<(usize, bool), Error> {
        let threads = self.thread()?;
        Ok((threads.list.len(), threads.capped))
    }

    /// The comments on what is on a page, in reading order. One on nothing that
    /// is drawn has no area, and is on the first page when its place is unknown.
    pub fn comments(&mut self, page: usize) -> Result<Vec<Comment>, Error> {
        if page >= self.layout()? {
            return Err(failed("no such page"));
        }
        if self.thread()?.list.is_empty() {
            return Ok(Vec::new());
        }
        self.find_places()?;
        let on_page = |laid: &Laid| {
            let of = |comment: &Placed| comment.page.unwrap_or(0);
            let from = laid.comments.partition_point(|c| of(c) < page);
            let to = laid.comments.partition_point(|c| of(c) <= page);
            from..to
        };
        let range = self.laid.as_ref().map(on_page).unwrap_or_default();
        if range.is_empty() {
            return Ok(Vec::new());
        }
        self.page(page)?;
        let (Some(laid), Some(threads)) = (&self.laid, &self.threads) else {
            return Ok(Vec::new());
        };
        let display = laid.pages.pages.get(page);
        let display = display.ok_or_else(|| failed("no such page"))?;
        let (comments, _) = view::call(&self.limits, || {
            let here = &laid.comments[range];
            let numbers = here.iter().filter_map(|c| Some(c.spot?.number)).collect();
            let letters = letters(display, &numbers);
            Ok(here
                .iter()
                .filter_map(|comment| {
                    let thread = threads.list.get(comment.thread)?;
                    let area = comment.spot.and_then(|spot| area(&letters, spot));
                    Some(Comment {
                        said: thread.said.clone(),
                        resolved: thread.resolved,
                        replies: thread.replies.clone(),
                        area,
                    })
                })
                .collect())
        })?;
        Ok(comments)
    }

    /// The headings, where their text is laid out.
    pub fn outline(
        &mut self,
        max_depth: u32,
        max_entries: usize,
    ) -> Result<(Vec<Entry>, Vec<String>), Error> {
        let count = self.layout()?;
        self.find_places()?;
        let places = self.laid.as_ref().and_then(|laid| laid.places.as_ref());
        let gaps = places.map_or(Vec::new(), |(_, gaps)| gaps.clone());
        let most = if max_entries == 0 {
            usize::MAX
        } else {
            max_entries
        };
        let entries = places
            .iter()
            .flat_map(|(places, _)| &places.headings)
            .filter(|h| h.page < count && (max_depth == 0 || h.level <= max_depth))
            .take(most)
            .map(|h| Entry {
                level: h.level,
                title: h.title.clone(),
                page: h.page,
                y: h.top * POINTS,
            })
            .collect();
        Ok((entries, gaps))
    }
}

impl Laid {
    fn whole(pages: DisplayList, aliases: BackstopFonts, missing: BTreeSet<char>) -> Self {
        Self {
            pages,
            rest: None,
            windows: VecDeque::new(),
            aliases,
            missing,
            places: None,
            comments: Vec::new(),
        }
    }

    /// What the window that `page` is in leaves out, if it is kept.
    fn window(&self, page: usize) -> Option<&[String]> {
        let (_, gaps) = self
            .windows
            .iter()
            .find(|(window, _)| window.contains(&page))?;
        Some(gaps)
    }
}

/// The pages of a document, those of `window` with what is drawn on them.
fn pages_of(
    document: &Docx,
    laid: &LaidOut,
    window: Range<usize>,
) -> Result<DisplayList, Error> {
    with_nesting_stack(document.nesting_depth, || {
        laid.pages(document, &|page| window.contains(&page))
    })
    .map_err(failed)
}

fn add(gaps: &mut Vec<String>, new: Vec<String>) {
    for gap in new {
        if !gaps.contains(&gap) {
            gaps.push(gap);
        }
    }
}

fn number(number: &Number) -> f64 {
    number.as_f64().unwrap_or(0.0)
}

/// The text of each paragraph on a page, without spaces, and its top in px.
fn paragraphs(primitives: &[Primitive]) -> Vec<(String, f64)> {
    let mut found: Vec<(String, f64)> = Vec::new();
    let mut last = None;
    for primitive in primitives {
        let Some(piece) = piece(primitive) else {
            continue;
        };
        // Without an id to tell paragraphs by, a line each.
        let line = (piece.paragraph == (None, None)).then(|| piece.baseline.round() as i64);
        let this = (piece.paragraph, line);
        match found.last_mut() {
            Some((text, _)) if last == Some(this) => text.push_str(&squeeze(&piece.text)),
            _ => {
                last = Some(this);
                found.push((squeeze(&piece.text), piece.baseline - piece.size));
            }
        }
    }
    found
}

/// What tells the pieces of a paragraph from the next one's.
type Key<'a> = (Option<&'a str>, Option<&'a Number>, Option<i64>);

/// The text drawn in the body and the notes of a page, each piece with its
/// paragraph, counted from 0, and whether it is of a note.
fn numbered(display: &DisplayPage) -> impl Iterator<Item = (usize, bool, Piece<'_>, Key<'_>)> {
    let notes = display.note_areas.iter().flat_map(|area| &area.primitives);
    let all = display.primitives.iter().map(|p| (p, false));
    let (mut number, mut last) = (0, None);
    all.chain(notes.map(|p| (p, true)))
        .filter(|_| guard::work(1))
        .filter_map(|(p, note)| Some((p, note, piece(p)?)))
        .filter(|(p, _, piece)| !cut_off(p, piece))
        .map(move |(_, note, piece)| {
            let (id, block) = piece.paragraph;
            // Without an id to tell paragraphs by, a line each.
            let line = (id.is_none() && block.is_none()).then(|| piece.baseline.round() as i64);
            let key = (id, block, line);
            if last.is_some_and(|last| last != (key, note)) {
                number += 1;
            }
            last = Some((key, note));
            (number, note, piece, key)
        })
}

/// The paragraphs of a page, or their parts on it, and whether each is a note's.
fn fragments_of(page: usize, display: &DisplayPage) -> Vec<(Fragment, bool)> {
    let mut found: Vec<(Fragment, bool)> = Vec::new();
    for (number, note, piece, (id, _, line)) in numbered(display) {
        let text = squeeze(&piece.text);
        match found.last_mut() {
            Some((last, _)) if last.number == number => last.text.push_str(&text),
            _ => found.push((
                Fragment {
                    page,
                    number,
                    id: id.map(str::to_owned),
                    line: line.is_some(),
                    text,
                },
                note,
            )),
        }
    }
    found
}

/// A character drawn: its start and end across the page, the baseline and the
/// size of its text, in px.
type Letter = [f64; 4];

/// Those of the paragraphs `wanted` of a page, spaces left out.
fn letters(display: &DisplayPage, wanted: &HashSet<usize>) -> HashMap<usize, Vec<Letter>> {
    let mut letters: HashMap<usize, Vec<Letter>> = HashMap::new();
    for (number, _, piece, _) in numbered(display) {
        if !wanted.contains(&number) {
            continue;
        }
        if !guard::memory((piece.edges.len() * size_of::<Letter>()) as u64) {
            break;
        }
        let places = piece.text.chars().zip(&piece.edges);
        let places = places.filter(|(c, _)| !c.is_whitespace());
        letters.entry(number).or_default().extend(places.map(
            |(_, [from, to])| {
                let (from, to) = (f64::from(from.min(*to)), f64::from(from.max(*to)));
                let x = |edge: f64| piece.x + edge / POINTS;
                [x(from), x(to), piece.baseline, piece.size]
            },
        ));
    }
    letters
}

/// The first line of the characters at `spot`, in points.
fn area(letters: &HashMap<usize, Vec<Letter>>, spot: Spot) -> Option<[f64; 4]> {
    let letters = letters.get(&spot.number)?;
    let letters = letters.get(spot.from..spot.to.min(letters.len()))?;
    let &[mut left, mut right, baseline, mut size] = letters.first()?;
    for &[from, to, at, high] in letters {
        // Text of another size may be a little above or below.
        if (at - baseline).abs() > size.max(high) * 0.5 || !guard::work(1) {
            break;
        }
        (left, right, size) = (left.min(from), right.max(to), size.max(high));
    }
    Some([
        left * POINTS,
        (baseline - size) * POINTS,
        (right - left) * POINTS,
        size * 1.25 * POINTS,
    ])
}

/// A run of text as placed, in px.
struct Piece<'a> {
    text: Cow<'a, str>,
    x: f64,
    baseline: f64,
    width: f64,
    size: f64,
    rtl: bool,
    rotation: f64,
    href: Option<&'a str>,
    paragraph: (Option<&'a str>, Option<&'a Number>),
    /// Start and end of each character from `x`, in points.
    edges: Vec<[f32; 2]>,
}

impl Piece<'_> {
    fn affine(&self) -> [f64; 6] {
        let (sin, cos) = {
            let angle = self.rotation.to_radians() as f32;
            (
                f64::from(exav_render_ooxml::shim::libm::sinf(angle)),
                f64::from(exav_render_ooxml::shim::libm::cosf(angle)),
            )
        };
        // Turned about the middle of the run, as it is painted.
        let (cx, cy) = (self.x + self.width / 2.0, self.baseline - self.size * 0.3);
        let (dx, dy) = (self.x - cx, self.baseline - cy);
        [
            cos,
            sin,
            -sin,
            cos,
            (cx + cos * dx - sin * dy) * POINTS,
            (cy + sin * dx + cos * dy) * POINTS,
        ]
    }
}

fn piece(primitive: &Primitive) -> Option<Piece<'_>> {
    match primitive {
        Primitive::GlyphRun(run) => {
            let first = run.glyphs.first()?;
            // Where each cluster starts and ends, in px, by its first byte.
            let mut clusters: Vec<(usize, f64, f64)> = run
                .glyphs
                .iter()
                .map(|g| (g.cluster as usize, g.x, g.x + g.advance))
                .collect();
            clusters.sort_by(|a, b| a.0.cmp(&b.0));
            clusters.dedup_by(|next, kept| {
                let same = next.0 == kept.0;
                if same {
                    kept.1 = kept.1.min(next.1);
                    kept.2 = kept.2.max(next.2);
                }
                same
            });
            let x = clusters.iter().map(|c| c.1).fold(f64::INFINITY, f64::min);
            let end = clusters
                .iter()
                .map(|c| c.2)
                .fold(f64::NEG_INFINITY, f64::max);
            let rtl = run.rtl == Some(true);
            let scale = run
                .horizontal_scale
                .as_ref()
                .map_or(1.0, |s| number(s) / 100.0);
            let mut edges = Vec::new();
            let mut index = 0;
            // The cluster counted, its characters, and how many are done.
            let (mut counted, mut characters, mut done) = (usize::MAX, 1, 0);
            for (byte, _) in run.text.char_indices() {
                while index + 1 < clusters.len() && clusters[index + 1].0 <= byte {
                    index += 1;
                }
                let (start, from, to) = clusters[index];
                if counted != index {
                    let stop = clusters.get(index + 1).map_or(run.text.len(), |c| c.0);
                    characters = run.text.get(start..stop)?.chars().count().max(1);
                    (counted, done) = (index, 0);
                }
                let part = if rtl {
                    characters.saturating_sub(done + 1)
                } else {
                    done
                };
                done += 1;
                let each = (to - from) / characters as f64;
                let low = ((from + each * part as f64 - x) * scale * POINTS) as f32;
                let high = ((from + each * (part + 1) as f64 - x) * scale * POINTS) as f32;
                edges.push(if rtl { [high, low] } else { [low, high] });
            }
            Some(Piece {
                text: Cow::Borrowed(&run.text),
                x,
                baseline: first.y,
                width: (end - x) * scale,
                size: run.size,
                rtl,
                rotation: run.rotation_deg.as_ref().map_or(0.0, number),
                href: run.attrs.href.as_deref(),
                paragraph: (run.attrs.para_id.as_deref(), run.attrs.block_id.as_ref()),
                edges,
            })
        }
        Primitive::Text(run) => {
            // No glyphs are placed: the width is shared by the characters.
            let width = number(&run.width);
            let count = run.text.chars().count().max(1);
            let rtl = run.rtl == Some(true);
            let edges = (0..count)
                .map(|i| {
                    let i = if rtl { count - 1 - i } else { i };
                    let each = width * POINTS / count as f64;
                    let low = (each * i as f64) as f32;
                    let high = (each * (i + 1) as f64) as f32;
                    if rtl { [high, low] } else { [low, high] }
                })
                .collect();
            let size = run
                .font
                .split_whitespace()
                .find_map(|word| word.strip_suffix("px")?.parse().ok())
                .unwrap_or(0.0);
            Some(Piece {
                text: Cow::Borrowed(&run.text),
                x: number(&run.x),
                baseline: number(&run.baseline_y),
                width,
                size,
                rtl,
                rotation: run.rotation_deg.as_ref().map_or(0.0, number),
                href: run.attrs.href.as_deref(),
                paragraph: (run.attrs.para_id.as_deref(), run.attrs.block_id.as_ref()),
                edges,
            })
        }
        _ => None,
    }
}

impl Piece<'_> {
    /// Takes `next` if it goes on where this one stands, and says whether it
    /// did. The layout places each character of a run of its own.
    fn join(&mut self, next: &Self) -> bool {
        let apart = next.x.max(self.x) - (next.x + next.width).min(self.x + self.width);
        let same = (self.baseline - next.baseline).abs() < 0.5
            && (self.size, self.rtl, self.href, self.paragraph)
                == (next.size, next.rtl, next.href, next.paragraph)
            && self.rotation == 0.0
            && next.rotation == 0.0
            && apart <= self.size;
        if !same {
            return false;
        }
        let x = self.x.min(next.x);
        let end = (self.x + self.width).max(next.x + next.width);
        let moved = |edges: &[[f32; 2]], from: f64| -> Vec<[f32; 2]> {
            let by = ((from - x) * POINTS) as f32;
            edges.iter().map(|[a, b]| [a + by, b + by]).collect()
        };
        if x < self.x {
            if !guard::work(self.edges.len() as u64) {
                return false;
            }
            self.edges = moved(&self.edges, self.x);
        }
        let by = ((next.x - x) * POINTS) as f32;
        self.edges
            .extend(next.edges.iter().map(|[a, b]| [a + by, b + by]));
        self.text.to_mut().push_str(&next.text);
        (self.x, self.width) = (x, end - x);
        true
    }
}

/// Whether the area drawn leaves the middle of the letters out: a line of a table
/// cell cut by the end of the page, which the next page shows.
fn cut_off(primitive: &Primitive, piece: &Piece<'_>) -> bool {
    let attrs = match primitive {
        Primitive::GlyphRun(run) => &run.attrs,
        Primitive::Text(run) => &run.attrs,
        _ => return false,
    };
    let clip = attrs.clip_group.as_ref().and_then(|g| g.clip.as_ref());
    let Some(clip) = clip.filter(|_| piece.rotation == 0.0) else {
        return false;
    };
    let top = clip.y.as_ref().map_or(0.0, number);
    let bottom = top + clip.h.as_ref().map_or(0.0, number);
    let middle = piece.baseline - piece.size * 0.3;
    middle < top || middle >= bottom
}

/// The runs of a page: header, body, footer and notes.
fn pieces(page: &DisplayPage) -> Vec<Piece<'_>> {
    let mut pieces: Vec<Piece<'_>> = Vec::new();
    for next in page
        .header
        .iter()
        .flat_map(|header| &header.primitives)
        .chain(&page.primitives)
        .chain(page.footer.iter().flat_map(|footer| &footer.primitives))
        .chain(page.note_areas.iter().flat_map(|area| &area.primitives))
        .filter_map(|primitive| piece(primitive).filter(|piece| !cut_off(primitive, piece)))
        .filter(|piece| !piece.text.is_empty())
    {
        if !pieces.last_mut().is_some_and(|last| last.join(&next)) {
            pieces.push(next);
        }
    }
    pieces
}

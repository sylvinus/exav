//! What drawing a page reads, found without interpreting it: the objects its
//! dictionary leads to, and of each resource dictionary the entries its
//! content names. Looking them up in a file in pieces records the ones that
//! are not there. A name missed here is a read missing during interpretation.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::rc::Rc;

use exav_unpack::hayro::syntax::content::UntypedIter;
use exav_unpack::hayro::syntax::object::{Dict, MaybeRef, Name, Object, ObjectIdentifier, Stream};
use exav_unpack::hayro::syntax::page::{Page, Resources};
use exav_unpack::hayro::syntax::{Pdf, Sparse};

/// Past these the page is drawn once the whole file is there.
const MAX_OBJECTS: usize = 50_000;
const MAX_DEPTH: usize = 64;

/// What a page's dictionary names that drawing it does not read, and its
/// resources, followed by name.
const NOT_DRAWN: [&[u8]; 6] = [
    b"Thumb",
    b"B",
    b"Metadata",
    b"PieceInfo",
    b"AA",
    b"Resources",
];

/// Color spaces a resource dictionary replaces the device ones with.
const DEFAULTS: [&[u8]; 3] = [b"DefaultGray", b"DefaultRGB", b"DefaultCMYK"];

/// The names in the content of a page, or of a stream.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Content {
    Page(u32),
    Stream(ObjectIdentifier),
}

/// Kept while the parts arrive: each content is decoded once.
pub(super) type Names = HashMap<Content, Rc<[Vec<u8>]>>;

/// A resource dictionary and the names looked up in it.
struct Scope<'a> {
    resources: Resources<'a>,
    names: HashSet<Vec<u8>>,
    /// Every entry is followed.
    all: bool,
}

/// How a value was reached.
#[derive(Clone, Copy)]
struct At {
    depth: usize,
    /// Whether to go past its `/Kids`.
    kids: bool,
    /// The resources of the content that led here.
    scope: usize,
    /// A Type 3 glyph procedure.
    glyph: bool,
}

struct Walk<'a, 'n> {
    pdf: &'a Pdf<'a>,
    sparse: &'n Sparse,
    cache: &'n mut Names,
    missing: Vec<Range<u64>>,
    seen: HashSet<ObjectIdentifier>,
    /// Contents that take the resources of what leads to them, and for which
    /// ones they were read.
    scoped: HashSet<ObjectIdentifier>,
    read_for: HashSet<(ObjectIdentifier, usize)>,
    scopes: Vec<Scope<'a>>,
    named: usize,
    /// The values still to look through.
    stack: Vec<(MaybeRef<Object<'a>>, At)>,
}

impl<'a> Walk<'a, '_> {
    fn push(&mut self, value: MaybeRef<Object<'a>>, depth: usize, kids: bool, scope: usize) {
        let at = At {
            depth,
            kids,
            scope,
            glyph: false,
        };
        self.stack.push((value, at));
    }

    fn entries(
        &mut self,
        dict: &Dict<'a>,
        depth: usize,
        kids: bool,
        scope: usize,
        except: &[&[u8]],
    ) {
        for (key, value) in dict.entries() {
            let key: &[u8] = &key;
            // Not up the tree of pages.
            if key == b"Parent" || (!kids && key == b"Kids") || except.contains(&key) {
                continue;
            }
            self.push(value, depth, kids, scope);
        }
    }

    /// Takes what was found missing; `true` if anything was.
    fn drain(&mut self) -> bool {
        let new = self.sparse.take_missing();
        let any = !new.is_empty();
        self.missing.extend(new);
        any
    }

    fn scope(&mut self, resources: Resources<'a>, depth: usize) -> Option<usize> {
        self.scopes.push(Scope {
            resources,
            names: HashSet::new(),
            all: false,
        });
        let scope = self.scopes.len() - 1;
        for name in DEFAULTS {
            self.name(scope, name, depth)?;
        }
        Some(scope)
    }

    /// Follows what `name` is in any category of the scope. `None` past the
    /// bound.
    fn name(&mut self, scope: usize, name: &[u8], depth: usize) -> Option<()> {
        if !self.scopes[scope].names.insert(name.to_vec()) {
            return Some(());
        }
        self.named += 1;
        if self.named > MAX_OBJECTS {
            return None;
        }
        let r = self.scopes[scope].resources.clone();
        for dict in categories(&r) {
            if let Some(value) = dict.get_raw::<Object<'a>>(name) {
                self.push(value, depth, true, scope);
            }
        }
        Some(())
    }

    fn everything(&mut self, scope: usize, depth: usize) {
        if std::mem::replace(&mut self.scopes[scope].all, true) {
            return;
        }
        let r = self.scopes[scope].resources.clone();
        for dict in categories(&r) {
            self.entries(dict, depth, true, scope, &[]);
        }
    }

    fn names(&mut self, names: &[Vec<u8>], scope: usize, depth: usize) -> Option<()> {
        for name in names {
            self.name(scope, name, depth)?;
        }
        Some(())
    }

    /// Reads what decoding `stream` looks up.
    fn filters(&self, stream: &Stream<'a>) {
        for key in [b"Filter".as_slice(), b"DecodeParms"] {
            if let Some(value) = stream.dict().get::<Object<'a>>(key) {
                resolve(&value, 0, &mut { MAX_OBJECTS });
            }
        }
    }

    /// The names of the page's own content.
    fn page_content(&mut self, page: &Page<'a>, number: u32) -> Option<()> {
        let key = Content::Page(number);
        if let Some(names) = self.cache.get(&key).cloned() {
            return self.names(&names, 0, 1);
        }
        // Nothing is decoded before all it takes is there.
        self.drain();
        let contents = page.raw().get::<Object<'a>>(b"Contents");
        match &contents {
            Some(Object::Stream(s)) => self.filters(s),
            Some(Object::Array(a)) => {
                for part in a.filter_iter::<Object<'a>>() {
                    if let Object::Stream(s) = part {
                        self.filters(&s);
                    }
                }
            }
            _ => {}
        }
        if self.drain() {
            return Some(());
        }
        if !page.raw().contains_key(b"Contents") {
            return Some(());
        }
        let content = page.content();
        if content.is_cut {
            self.everything(0, 1);
            return Some(());
        }
        let names = names_in(&content.data);
        self.cache.insert(key, names.clone());
        self.names(&names, 0, 1)
    }

    /// The names of a form, pattern or glyph, looked up in `scope`.
    fn content(&mut self, stream: &Stream<'a>, scope: usize, depth: usize) -> Option<()> {
        let key = Content::Stream(stream.obj_id());
        if let Some(names) = self.cache.get(&key).cloned() {
            return self.names(&names, scope, depth);
        }
        self.drain();
        self.filters(stream);
        if self.drain() {
            return Some(());
        }
        let Ok(data) = stream.decoded_data() else {
            self.everything(scope, depth);
            return Some(());
        };
        let names = names_in(&data);
        self.cache.insert(key, names.clone());
        self.names(&names, scope, depth)
    }

    fn stream(&mut self, s: &Stream<'a>, next: At) -> Option<()> {
        let dict = s.dict();
        let depth = next.depth + 1;
        let form = dict.contains_key(b"BBox") && !dict.contains_key(b"ShadingType");
        if !form && !next.glyph {
            // A color space an image names is one of the resources.
            if dict.get::<Name<'_>>(b"Subtype").as_deref() == Some(b"Image")
                && let Some(space) = dict.get::<Object<'a>>(b"ColorSpace")
            {
                let mut names = HashSet::new();
                collect(&space, 0, &mut names);
                for name in names {
                    self.name(next.scope, &name, depth)?;
                }
            }
            self.entries(dict, depth, next.kids, next.scope, &[]);
            return Some(());
        }
        self.entries(dict, depth, next.kids, next.scope, &[b"Resources"]);
        let scope = if let Some(own) = dict.get::<Dict<'a>>(b"Resources") {
            self.scope(Resources::new(own), depth)?
        } else if dict.contains_key(b"PatternType") {
            // A pattern takes no other resources.
            return self.content(s, next.scope, depth);
        } else {
            let id = s.obj_id();
            self.scoped.insert(id);
            self.read_for.insert((id, next.scope));
            next.scope
        };
        self.content(s, scope, depth)
    }

    fn type3(&mut self, font: &Dict<'a>, next: At) -> Option<()> {
        let depth = next.depth + 1;
        let scope = match font.get::<Dict<'a>>(b"Resources") {
            Some(own) => self.scope(Resources::new(own), depth)?,
            None => next.scope,
        };
        self.entries(
            font,
            depth,
            next.kids,
            next.scope,
            &[b"Resources", b"CharProcs"],
        );
        if let Some(procs) = font.get::<Dict<'a>>(b"CharProcs") {
            for (_, value) in procs.entries() {
                let at = At {
                    depth,
                    kids: next.kids,
                    scope,
                    glyph: true,
                };
                self.stack.push((value, at));
            }
        }
        Some(())
    }

    /// `None` when a bound is reached.
    fn run(&mut self) -> Option<()> {
        while let Some((value, next)) = self.stack.pop() {
            if next.depth > MAX_DEPTH {
                return None;
            }
            let object = match value {
                MaybeRef::NotRef(object) => object,
                MaybeRef::Ref(r) => {
                    let id = ObjectIdentifier::from(r);
                    if !self.seen.insert(id)
                        && !(self.scoped.contains(&id) && self.read_for.insert((id, next.scope)))
                    {
                        continue;
                    }
                    if self.seen.len() + self.read_for.len() > MAX_OBJECTS {
                        return None;
                    }
                    let Some(object) = self.pdf.xref().get::<Object<'a>>(id) else {
                        continue;
                    };
                    // Another page, which a link or an annotation leads to.
                    if let Object::Dict(d) = &object
                        && d.get::<Name<'_>>(b"Type")
                            .is_some_and(|t| matches!(&*t, b"Page" | b"Pages"))
                    {
                        continue;
                    }
                    object
                }
            };
            match object {
                Object::Dict(d) if d.get::<Name<'_>>(b"Subtype").as_deref() == Some(b"Type3") => {
                    self.type3(&d, next)?;
                }
                Object::Dict(d) => {
                    self.entries(&d, next.depth + 1, next.kids, next.scope, &[]);
                }
                Object::Stream(s) => self.stream(&s, next)?,
                Object::Array(a) => {
                    for value in a.raw_iter() {
                        self.push(value, next.depth + 1, next.kids, next.scope);
                    }
                }
                _ => {}
            }
        }
        Some(())
    }
}

fn categories<'r, 'a>(r: &'r Resources<'a>) -> [&'r Dict<'a>; 7] {
    [
        &r.ext_g_states,
        &r.fonts,
        &r.properties,
        &r.color_spaces,
        &r.x_objects,
        &r.patterns,
        &r.shadings,
    ]
}

/// Reads the objects `value` refers to, `left` at most.
fn resolve(value: &Object<'_>, depth: usize, left: &mut usize) {
    if depth > 3 {
        return;
    }
    let mut inner = |value: &Object<'_>| {
        *left = left.saturating_sub(1);
        if *left > 0 {
            resolve(value, depth + 1, left);
        }
        *left > 0
    };
    match value {
        Object::Array(a) => {
            a.filter_iter::<Object<'_>>().all(|value| inner(&value));
        }
        Object::Dict(d) => {
            d.keys()
                .filter_map(|key| d.get::<Object<'_>>(&*key))
                .all(|value| inner(&value));
        }
        _ => {}
    }
}

fn collect(object: &Object<'_>, depth: usize, out: &mut HashSet<Vec<u8>>) {
    if depth > MAX_DEPTH {
        return;
    }
    let mut inner = |value: MaybeRef<Object<'_>>| {
        if let MaybeRef::NotRef(value) = value {
            collect(&value, depth + 1, out);
        }
    };
    match object {
        Object::Name(name) => {
            out.insert(name.to_vec());
        }
        Object::Array(a) => a.raw_iter().for_each(inner),
        Object::Dict(d) => d.entries().for_each(|(_, value)| inner(value)),
        // An inline image.
        Object::Stream(s) => s.dict().entries().for_each(|(_, value)| inner(value)),
        _ => {}
    }
}

/// Every name among the operands of `content`.
fn names_in(content: &[u8]) -> Rc<[Vec<u8>]> {
    let mut names = HashSet::new();
    let mut instructions = UntypedIter::new(content);
    while let Some(instruction) = instructions.next() {
        for operand in instruction.operands() {
            collect(operand, 0, &mut names);
        }
    }
    names.into_iter().collect()
}

/// Looks up what `page` (from 0) is drawn with, and returns what is not
/// there, in order. `None` when that is more than the walk goes through.
pub(super) fn walk<'a>(
    pdf: &'a Pdf<'a>,
    sparse: &Sparse,
    cache: &mut Names,
    number: u32,
) -> Option<Vec<Range<u64>>> {
    let pages = pdf.pages();
    let Some(page) = pages.shown(number as usize) else {
        return Some(Vec::new());
    };
    let mut walk = Walk {
        pdf,
        sparse,
        cache,
        missing: Vec::new(),
        seen: page.raw().obj_id().into_iter().collect(),
        scoped: HashSet::new(),
        read_for: HashSet::new(),
        scopes: Vec::new(),
        named: 0,
        stack: Vec::new(),
    };
    walk.scope(page.resources(), 1)?;
    walk.entries(page.raw(), 0, true, 0, &NOT_DRAWN);
    walk.page_content(page, number)?;
    walk.run()?;
    form_fields(&mut walk, page.raw())?;
    walk.drain();
    Some(Sparse::in_order(walk.missing))
}

/// A widget takes values from the fields above it, and drawing one reads the
/// whole form.
fn form_fields<'a>(walk: &mut Walk<'a, '_>, page: &Dict<'a>) -> Option<()> {
    use exav_unpack::hayro::syntax::object::Array;

    let Some(annots) = page.get::<Array<'a>>(b"Annots") else {
        return Some(());
    };
    let mut widgets = false;
    let mut climbed = HashSet::new();
    for annot in annots.filter_iter::<Dict<'a>>() {
        if annot.get::<Name<'_>>(b"Subtype").as_deref() != Some(b"Widget") {
            continue;
        }
        widgets = true;
        let mut at = annot;
        let mut up = 0;
        while let Some(parent) = at.get::<Dict<'a>>(b"Parent") {
            // The widgets of a form have the same fields above them.
            if parent.obj_id().is_some_and(|id| !climbed.insert(id)) {
                break;
            }
            up += 1;
            if up > MAX_DEPTH {
                return None;
            }
            // Not to the widgets of other pages.
            walk.entries(&parent, 0, false, 0, &[]);
            at = parent;
        }
    }
    if !widgets {
        return Some(());
    }
    let xref = walk.pdf.xref();
    let form = xref
        .get::<Dict<'a>>(xref.root_id())
        .and_then(|root| root.get::<Dict<'a>>(b"AcroForm"));
    if let Some(form) = form {
        // The fields' objects may have been passed over without their kids.
        walk.seen.clear();
        walk.read_for.clear();
        walk.entries(&form, 0, true, 0, &[]);
        // A widget that names no page is looked for in every page's list.
        let pages = walk.pdf.pages();
        for n in 0..pages.count() {
            if let Some(page) = pages.shown(n) {
                page.raw().get::<Array<'a>>(b"Annots");
            }
        }
    }
    walk.run()
}

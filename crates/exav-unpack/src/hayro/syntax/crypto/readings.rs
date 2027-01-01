//! Which encryption a file has, and the key that opens it, for a reader that
//! finds the objects by their headers. The cross-reference data is not
//! relied on: a damaged file is read as pdf.js's recovery reads it.
// Without `decrypt` a file is only told to be encrypted or not.
#![cfg_attr(not(feature = "decrypt"), allow(dead_code, unused_imports))]

use crate::hayro::syntax::byte_reader::StreamEnding;
use crate::hayro::syntax::crypto::Decryptor;
use crate::hayro::syntax::object::dict::keys::{ENCRYPT, ID, O, P, R, TYPE, U, V, XREF};
use crate::hayro::syntax::object::stream::forward_keyword;
use crate::hayro::syntax::object::{
    Array, Dict, MaybeRef, Name, Object, ObjectIdentifier, ObjectLike, String as PdfString,
};
use crate::hayro::syntax::reader::{Reader, ReaderContext, ReaderExt};
use crate::hayro::syntax::startxref::{newest_trailer, past_strays};
use crate::hayro::syntax::util::find_needle;
use crate::hayro::syntax::walk::{Again, Header, every_header};
use crate::hayro::syntax::xref::XRef;
use alloc::string::String;
use alloc::vec::Vec;

/// How the strings and streams of a file are encrypted, as far as this reader
/// can tell.
pub enum Cipher {
    /// No encryption dictionary.
    Plain,
    /// Opens with the empty password or one of the passwords given, or needs
    /// none for all but its attached files.
    #[cfg_attr(not(feature = "decrypt"), allow(dead_code))]
    Keyed(Decryptor),
    /// Encrypted, and not opened: no password fits, or this build has no
    /// cipher stack.
    Locked,
}

impl Cipher {
    /// The key a reader decrypts with: none for a plain file.
    pub fn decryptor(&self) -> Option<Decryptor> {
        match self {
            Self::Keyed(decryptor) => Some(decryptor.clone()),
            Self::Plain | Self::Locked => None,
        }
    }

    /// Whether the file is decrypted.
    #[cfg(test)]
    pub(crate) fn is_keyed(&self) -> bool {
        matches!(self, Self::Keyed(_))
    }
}

/// A [`Cipher`], and whether the file is read as a plain one too. That is so
/// when only the walk by headers finds its encryption dictionary and a password
/// opens it; when none does, the file is a plain one only.
pub struct Opening {
    /// How the file is encrypted.
    pub cipher: Cipher,
    pub(crate) plain_too: bool,
    /// Why a search that could have changed `cipher` was given up, if one was:
    /// the file is not read as its encryption asks, whatever `cipher` is.
    pub(crate) cut: Option<String>,
    /// A trailer held a value nested too deep to read. The trailer is no
    /// object of the scan, which would say so.
    pub(crate) trailer_cut: bool,
}

impl Opening {
    fn new(cipher: Cipher, plain_too: bool, cut: Option<String>) -> Self {
        Self {
            cipher,
            plain_too,
            cut,
            trailer_cut: false,
        }
    }
}

/// One pass over the values of a file for a search, held to what [`Again`]
/// allows: only the bytes that an earlier value of the pass took in count.
struct Pass {
    again: Again,
    reached: usize,
}

impl Pass {
    fn new(xref: &XRef, max_extracted_bytes: u64) -> Self {
        Self {
            again: Again::new(xref.bytes().len(), max_extracted_bytes),
            reached: 0,
        }
    }

    /// Counts the value read from `from` to `to`. False: the search ends.
    fn read(&mut self, from: usize, to: usize) -> bool {
        let twice = self.reached.min(to).saturating_sub(from);
        self.reached = self.reached.max(to);
        self.again.take(twice)
    }
}

/// The `/Encrypt` entry of a trailer or a cross-reference stream.
enum Entry<'a> {
    Direct(Dict<'a>),
    Ref(u32),
}

/// The `/Encrypt` entries of a file's trailers and cross-reference streams.
struct Named<'a> {
    /// A trailer or a cross-reference stream dictionary was read: see
    /// [`detect`].
    readable: bool,
    /// Each `/Encrypt` entry, with the first string of the `/ID` of the
    /// dictionary that has it.
    entries: Vec<(Entry<'a>, Option<Vec<u8>>)>,
    /// What the trailers were read with.
    pass: Pass,
}

/// What one walk over the objects of a file finds for [`detect`].
struct Walked<'a> {
    named: Named<'a>,
    /// Objects that have the keys of an encryption dictionary, and the end of
    /// the bytes each was read from, by number.
    keyed: crate::hayro::syntax::sync::FxHashMap<u32, Vec<(Header, usize)>>,
    /// The old search's answer, see [`detect`], and whether an `/Encrypt`
    /// entry holds it.
    searched: Option<(Dict<'a>, bool)>,
    /// Whether the last definition of each object number is a dictionary (a
    /// stream is not one).
    dictionaries: crate::hayro::syntax::sync::FxHashMap<u32, bool>,
}

/// What an `/Encrypt` entry names.
enum Names<'a> {
    /// No dictionary: a missing object, or a value that is not a dictionary.
    Nothing,
    /// A dictionary that does not read as an encryption dictionary.
    Unreadable,
    Dict(Dict<'a>),
}

/// How the encryption of a file reads, see [`detect`].
enum Detected<'a> {
    Plain,
    /// The file names an encryption dictionary that does not read: it is
    /// encrypted, and not opened.
    Unreadable,
    /// The dictionary, and the first string of the `/ID` of its trailer.
    Dict(Dict<'a>, Option<Vec<u8>>),
    /// An object with the keys of an encryption dictionary, in a file with no
    /// readable trailer: no `/Encrypt` names it.
    Alike(Dict<'a>),
    /// A dictionary that the first walk did not see and no stream holds, with
    /// its `/ID` as above: the file's own, unless damage says otherwise, so
    /// the file is read both ways when it opens and is encrypted when not.
    Missed(Dict<'a>, Option<Vec<u8>>),
    /// A dictionary that only the walk by every header found, with its `/ID`
    /// as above. It may be the file's own or that of a PDF held in one of its
    /// streams, so the file is read both ways.
    Hidden(Dict<'a>, Option<Vec<u8>>),
}

/// The value of `key` as pdf.js reads it: the last, when it is written twice.
fn last<'a, T: ObjectLike<'a>>(dict: &Dict<'a>, key: &[u8]) -> Option<T> {
    dict.get_raw_last::<T>(key)?.resolve(dict.ctx())
}

/// The first string of the `/ID` of a trailer or of a cross-reference stream's
/// dictionary.
fn first_id(dict: &Dict<'_>) -> Option<Vec<u8>> {
    last::<Array<'_>>(dict, ID)?
        .flex_iter()
        .next::<PdfString<'_>>()
        .map(|id| id.to_vec())
}

/// Whether `dict` reads as an encryption dictionary: it has the entries of one,
/// of the types they have.
fn reads(dict: &Dict<'_>) -> bool {
    dict.get::<PdfString<'_>>(O).is_some()
        && dict.get::<PdfString<'_>>(U).is_some()
        && dict.get::<i64>(R).is_some()
        && dict.get::<i64>(V).is_some()
        && dict.get::<i64>(P).is_some()
}

/// The `/Encrypt` entry of `dict` when it is a dictionary written in it that
/// reads as an encryption dictionary: a reference is not followed.
fn direct_encrypt<'a>(dict: &Dict<'a>) -> Option<Dict<'a>> {
    match dict.get_raw_last::<Object<'a>>(ENCRYPT) {
        Some(MaybeRef::NotRef(Object::Dict(enc))) if reads(&enc) => Some(enc),
        _ => None,
    }
}

/// Whether `dict` has the keys of an encryption dictionary.
fn is_encrypt_dict(dict: &Dict<'_>) -> bool {
    [V, R, O, U].iter().all(|key| dict.contains_key(key))
}

/// The dictionary that begins at `at` in the first `end` bytes of the file,
/// and where it ends and whether `stream` follows it.
fn dict_at<'a>(
    xref: &'a XRef,
    at: usize,
    end: usize,
    id: ObjectIdentifier,
) -> Option<(Dict<'a>, usize, bool)> {
    let bytes = xref.bytes();
    let mut r = Reader::new(&bytes[..end.min(bytes.len())]);
    r.jump(at);
    r.skip_white_spaces_and_comments();
    let mut ctx = ReaderContext::new(xref, false);
    ctx.set_obj_number(id);
    let dict = r.read_with_context::<Dict<'_>>(&ctx)?;
    let ends = r.offset();
    r.skip_white_spaces_and_comments();
    let stream = forward_keyword(&mut r).is_some();
    Some((dict, ends, stream))
}

/// The dictionary after a keyword `trailer` that ends at `after`, read in the
/// first `end` bytes of the file, where it ends, and how far the readers got.
fn trailer_at<'a>(xref: &'a XRef, after: usize, end: usize) -> (Option<Dict<'a>>, usize, usize) {
    let data = &xref.bytes()[..end];
    let mut r = Reader::new(data);
    r.jump(past_strays(data, after));
    r.skip_white_spaces_and_comments();
    let dict = r.read_with_context::<Dict<'_>>(&ReaderContext::new(xref, false));
    // No walk over the objects reads a trailer.
    if dict.is_some() && r.depth_cut {
        xref.counters().note_trailer_cut();
    }
    (dict, r.offset(), r.offset().max(r.reach_in(data)))
}

impl<'a> Named<'a> {
    fn new(pass: Pass) -> Self {
        Self {
            readable: false,
            entries: Vec::new(),
            pass,
        }
    }

    fn add(&mut self, dict: &Dict<'a>) {
        self.readable = true;
        match dict.get_raw_last::<Object<'a>>(ENCRYPT) {
            Some(MaybeRef::Ref(r)) => self
                .entries
                .push((Entry::Ref(r.obj_number), first_id(dict))),
            Some(MaybeRef::NotRef(Object::Dict(d))) => {
                self.entries.push((Entry::Direct(d), first_id(dict)));
            }
            _ => {}
        }
    }

    /// The trailers in `data[from..to]`, the bytes between two objects. One is
    /// read as far as `to` at most, so that a trailer left open in each of many
    /// gaps does not read the rest of the file each time. The search ends where
    /// `pass` does not allow more.
    fn trailers_in(&mut self, xref: &'a XRef, from: usize, to: usize) {
        let data = xref.bytes();
        let to = to.min(data.len());
        let mut at = from;
        while at < to
            && self.pass.again.refusal().is_none()
            && let Some(i) = find_needle(&data[at..to], b"trailer")
        {
            let after = at + i + b"trailer".len();
            let (dict, end, reach) = trailer_at(xref, after, to);
            self.pass.read(after, reach);
            at = match dict {
                Some(dict) => {
                    self.add(&dict);
                    // The next search starts where the reading ended: a trailer
                    // that is cut short does not make each later one read the
                    // same bytes again.
                    end.max(after)
                }
                None => after,
            };
        }
    }
}

/// How far a walk over the objects reads each one.
#[derive(Clone, Copy, PartialEq)]
enum Step {
    /// To where it ends, and the walk goes on after that, so what a damaged
    /// object takes (a string left open runs to the end of the file) is not
    /// seen as objects.
    Whole,
    /// Up to the next header, which a damaged object cannot take. The data of
    /// a stream that ends where its `/Length` says is still passed over.
    ToHeader,
    /// Up to the next header, wherever it stands, the text of a stream too: a
    /// reader that finds the objects by their headers, as pdf.js does when it
    /// cannot use the cross-reference data, sees them all.
    EveryHeader,
}

/// One walk over the objects of the file. `headers` are those of the objects
/// outside the text of streams, or with [`Step::EveryHeader`] every one.
/// `trailers` holds the search for the trailers between them.
fn walk<'a>(
    xref: &'a XRef,
    headers: impl Iterator<Item = Header>,
    step: Step,
    trailers: Pass,
) -> Walked<'a> {
    let data = xref.bytes();
    let mut named = Named::new(trailers);
    let mut keyed = crate::hayro::syntax::sync::FxHashMap::<_, Vec<_>>::default();
    let mut searched: Option<(Dict<'a>, bool)> = None;
    let mut dictionaries = crate::hayro::syntax::sync::FxHashMap::default();
    let mut between = 0;
    // Where the last object read ended: a header inside it is not an object.
    let mut reached = 0;
    let mut headers = headers.peekable();
    while let Some(header) = headers.next() {
        if step != Step::EveryHeader && header.start < reached {
            continue;
        }
        named.trailers_in(xref, between, header.start);
        let limit = if step == Step::Whole {
            data.len()
        } else {
            headers.peek().map_or(data.len(), |h| h.start)
        };
        let Some((dict, dict_end, stream)) = dict_at(xref, header.body, limit, header.id) else {
            // Not a dictionary: where it ends is where the object ends.
            dictionaries.insert(header.id.obj_number, false);
            let end = if step == Step::Whole {
                xref.read_at(&header).1.max(header.body)
            } else {
                header.body
            };
            between = end;
            reached = end;
            continue;
        };
        let end = if !stream || step == Step::EveryHeader {
            dict_end
        } else {
            let (_, end, _, ending) = xref.read_at(&header);
            if step == Step::Whole || ending == StreamEnding::Declared {
                end.max(dict_end)
            } else {
                dict_end
            }
        };
        between = end;
        reached = end;
        dictionaries.insert(header.id.obj_number, !stream);
        let is_xref = dict.get::<Name<'_>>(TYPE).as_deref() == Some(XREF);
        if is_xref && stream {
            named.add(&dict);
        }
        let keys = is_encrypt_dict(&dict);
        if keys {
            keyed
                .entry(header.id.obj_number)
                .or_default()
                .push((header, limit));
        }
        if searched.is_none() {
            searched = direct_encrypt(&dict)
                .map(|enc| (enc, true))
                .or_else(|| (keys && reads(&dict)).then(|| (dict.clone(), false)));
        }
    }
    named.trailers_in(xref, between, data.len());
    Walked {
        named,
        keyed,
        searched,
        dictionaries,
    }
}

/// [`walk`] over `headers`, or over every header of the file, which the text
/// of a stream does not hide.
fn walked<'a>(xref: &'a XRef, headers: &[Header], step: Step, trailers: Pass) -> Walked<'a> {
    if step == Step::EveryHeader {
        walk(xref, every_header(xref.bytes()), step, trailers)
    } else {
        walk(xref, headers.iter().copied(), step, trailers)
    }
}

/// What an `/Encrypt` entry names: a direct dictionary, or by a reference the
/// last object of that number that has the keys of an encryption dictionary
/// (`/V`, `/R`, `/O`, `/U`) and reads as one, else the last object of that
/// number if it is a dictionary. `walked` is the walk over the objects, which
/// a reference needs.
fn names_of<'a>(xref: &'a XRef, walked: Option<&Walked<'a>>, entry: &Entry<'a>) -> Names<'a> {
    match entry {
        Entry::Direct(dict) => {
            if reads(dict) {
                Names::Dict(dict.clone())
            } else {
                Names::Unreadable
            }
        }
        Entry::Ref(number) => {
            let Some(walked) = walked else {
                return Names::Nothing;
            };
            let read = walked
                .keyed
                .get(number)
                .into_iter()
                .flatten()
                .rev()
                .find_map(|(h, limit)| {
                    let (dict, ..) = dict_at(xref, h.body, *limit, h.id)?;
                    reads(&dict).then_some(dict)
                });
            match read {
                Some(dict) => Names::Dict(dict),
                None if walked.dictionaries.get(number) == Some(&true) => Names::Unreadable,
                None => Names::Nothing,
            }
        }
    }
}

/// The first trailer of the file, with the keyword `trailer` as pdf.js finds a
/// trailer by looking for it.
fn first_trailer<'a>(xref: &'a XRef) -> Option<Dict<'a>> {
    let data = xref.bytes();
    let at = find_needle(data, b"trailer")? + b"trailer".len();
    trailer_at(xref, at, data.len()).0
}

/// The document's encryption dictionary: the one the trailer names by its
/// `/Encrypt` entry, or the cross-reference stream's dictionary does,
/// directly or by a reference (ISO 32000-1, 7.5.5 and 7.5.8), and the first
/// string of the `/ID` of that trailer when it has one. A file that has such a
/// dictionary is encrypted by what it names and by nothing else: an object
/// that only looks like an encryption dictionary is not one.
///
/// The trailer is the newest one, as pdf.js finds it ([`newest_trailer`]): a
/// trailer text appended after the last `%%EOF` is not one. A file whose
/// newest trailer cannot be read (damaged) is read as pdf.js's recovery does:
/// every trailer between the objects that parses (the walk over the objects
/// passes over the xref table and the trailer; the text of a stream or of a
/// string is not searched) and the dictionary of every stream object whose
/// `/Type` is `/XRef` count, and the file is encrypted when any of them names
/// an encryption dictionary.
///
/// An `/Encrypt` that names a missing object or a value that is not a
/// dictionary leaves the file plain, as in pdf.js (`trailer.get("Encrypt")` is
/// not a `Dict`). One that names a dictionary that does not read as an
/// encryption dictionary does not: pdf.js refuses to open the file
/// (`CipherTransformFactory` throws), so it is [`Detected::Unreadable`].
///
/// A file with no readable trailer at all is searched as it always was: the
/// first object whose dictionary holds a direct `/Encrypt` dictionary or has
/// the keys of an encryption dictionary, else the direct `/Encrypt`
/// dictionary of the first `trailer` keyword found anywhere.
///
/// The objects are walked to find the dictionary a reference names, and when
/// there is no readable trailer. An object that takes more than its own bytes
/// (a string or a stream left open by damage) hides the ones after it from that
/// walk, while pdf.js finds them by the offsets of the cross-reference data or
/// by their headers. So when the walk finds the file plain, it is made again
/// reading each object up to the next header, and once more taking a header
/// wherever it stands, in the text of a stream too, as pdf.js's recovery does.
/// Neither searches for an object that only looks like an encryption
/// dictionary.
///
/// What the second walk finds is the file's own ([`Detected::Missed`], or
/// [`Detected::Unreadable`]). What only the third finds is
/// [`Detected::Hidden`]: the dictionary may be the one of a PDF held in a
/// stream of the file, so the file is read as it was found, plain, and
/// decrypted too. A dictionary the third walk finds that does not read as an
/// encryption dictionary leaves the file plain.
///
/// `cut` is set when a search for the trailers was given up: see [`Pass`].
fn detect<'a>(
    xref: &'a XRef,
    headers: &[Header],
    max_extracted_bytes: u64,
    cut: &mut Option<String>,
) -> Detected<'a> {
    let mut detect_by = |step| {
        let trailers = Pass::new(xref, max_extracted_bytes);
        detect_walking(xref, headers, step, trailers, cut)
    };
    let (found, walked) = detect_by(Step::Whole);
    if walked && matches!(found, Detected::Plain) {
        match detect_by(Step::ToHeader).0 {
            Detected::Dict(dict, id) => return Detected::Missed(dict, id),
            Detected::Unreadable => return Detected::Unreadable,
            _ => {}
        }
        return match detect_by(Step::EveryHeader).0 {
            Detected::Dict(dict, id) => Detected::Hidden(dict, id),
            _ => Detected::Plain,
        };
    }
    found
}

/// [`detect`] with one kind of walk over the objects, and whether the objects
/// were walked.
fn detect_walking<'a>(
    xref: &'a XRef,
    headers: &[Header],
    step: Step,
    trailers: Pass,
    cut: &mut Option<String>,
) -> (Detected<'a>, bool) {
    let ctx = ReaderContext::new(xref, false);
    let trailer = newest_trailer(xref.bytes(), &ctx).and_then(|at| {
        let mut r = Reader::new(xref.bytes());
        r.jump(at);
        let dict = r.read_with_context::<Dict<'_>>(&ctx);
        if r.depth_cut {
            xref.counters().note_trailer_cut();
        }
        dict
    });
    if let Some(trailer) = trailer {
        let entry = match trailer.get_raw_last::<Object<'_>>(ENCRYPT) {
            Some(MaybeRef::Ref(r)) => Entry::Ref(r.obj_number),
            Some(MaybeRef::NotRef(Object::Dict(d))) => Entry::Direct(d),
            _ => return (Detected::Plain, false),
        };
        // The objects are walked to find the one a reference names only.
        // What it finds of other trailers does not count.
        let walked = matches!(entry, Entry::Ref(_)).then(|| walked(xref, headers, step, trailers));
        let found = match names_of(xref, walked.as_ref(), &entry) {
            Names::Nothing => Detected::Plain,
            Names::Unreadable => Detected::Unreadable,
            Names::Dict(dict) => Detected::Dict(dict, first_id(&trailer)),
        };
        return (found, walked.is_some());
    }
    let walked = walked(xref, headers, step, trailers);
    if let Some(why) = walked.named.pass.again.refusal() {
        *cut = Some(why);
    }
    if walked.named.readable {
        let mut unreadable = false;
        // A number named again finds nothing new.
        let mut looked_up = crate::hayro::syntax::sync::FxHashSet::default();
        for (entry, id) in &walked.named.entries {
            if let Entry::Ref(number) = entry
                && !looked_up.insert(*number)
            {
                continue;
            }
            match names_of(xref, Some(&walked), entry) {
                Names::Dict(dict) => return (Detected::Dict(dict, id.clone()), true),
                Names::Unreadable => unreadable = true,
                Names::Nothing => {}
            }
        }
        let found = if unreadable {
            Detected::Unreadable
        } else {
            Detected::Plain
        };
        return (found, true);
    }
    // An object that only looks like an encryption dictionary encrypts a file
    // that has no trailer at all in the first walk only: the others are for
    // what a trailer or a cross-reference stream names.
    if step != Step::Whole {
        return (Detected::Plain, true);
    }
    let found = walked
        .searched
        .or_else(|| Some((direct_encrypt(&first_trailer(xref)?)?, true)));
    let found = match found {
        Some((dict, true)) => Detected::Dict(dict, None),
        Some((dict, false)) => Detected::Alike(dict),
        None => Detected::Plain,
    };
    (found, true)
}

/// The first `/ID` string found in any dictionary, objects first, then the
/// trailer. Objects are read as far as `pass` allows.
fn find_doc_id(xref: &XRef, headers: &[Header], pass: &mut Pass) -> Option<Vec<u8>> {
    for header in headers {
        let (object, end, ..) = xref.read_at(header);
        if !pass.read(header.body, end) {
            break;
        }
        let id = match object {
            Some(Object::Dict(d)) => first_id(&d),
            Some(Object::Stream(s)) => first_id(s.dict()),
            _ => None,
        };
        if id.is_some() {
            return id;
        }
    }
    first_id(&first_trailer(xref)?)
}

/// Objects left open, each read to the end of the file, end the search for the
/// `/ID` when they are thousands, not when they are a few.
#[cfg(all(test, feature = "decrypt"))]
#[test]
fn the_search_for_the_id_is_bounded() {
    use crate::formats::pdf::Doc;
    use crate::hayro::syntax::walk::index;
    for (n, found) in [(20, true), (4000, false)] {
        let mut pdf: String = (1..=n)
            .map(|i| alloc::format!("{i} 0 obj (\nendobj\n"))
            .collect();
        pdf.push_str("9999 0 obj << /ID [(abc) (abc)] >> endobj\n");
        let headers = index(pdf.as_bytes(), None, usize::MAX).headers;
        let xref = Doc::new(pdf.as_bytes(), &crate::Limits::default()).reading(&Cipher::Plain);
        let mut pass = Pass::new(&xref, crate::Limits::default().max_extracted_bytes);
        let id = find_doc_id(&xref, &headers, &mut pass);
        assert_eq!(id.is_some(), found, "{n}");
        assert_eq!(pass.again.refusal().is_none(), found, "{n}");
    }
}

/// When the search for the `/ID` is given up, that is said, and only a file
/// with an `/Encrypt` is said to be encrypted: one with an object that only
/// looks like an encryption dictionary is read as a plain file.
#[cfg(all(test, feature = "decrypt"))]
#[test]
fn a_file_is_not_encrypted_because_the_search_for_the_id_is_given_up() {
    use crate::formats::pdf::Doc;
    let keys = "/Filter /Standard /V 1 /R 2 /P -4 /O (o) /U (u)";
    let named = alloc::format!("/Encrypt << {keys} >>");
    for (entries, n, locked, cut) in [
        (keys, 20, true, false),
        (keys, 4000, false, true),
        (&named, 20, true, false),
        (&named, 4000, true, true),
    ] {
        let mut pdf = alloc::format!("%PDF-1.4\n1 0 obj << {entries} >> endobj\n");
        for i in 2..n {
            pdf.push_str(&alloc::format!("{i} 0 obj (\nendobj\n"));
        }
        let limits = crate::Limits::default();
        let opening = Doc::new(pdf.as_bytes(), &limits).open(&[], &limits);
        let is_locked = matches!(opening.cipher, Cipher::Locked);
        assert_eq!(
            (is_locked, opening.cut.is_some()),
            (locked, cut),
            "{n} {entries}"
        );
    }
}

/// Whether the file has an `/Encrypt` entry, for a build that cannot decrypt:
/// the bytes `/Encrypt` anywhere, or an object's or a trailer's dictionary with
/// that key as the reader reads it, which a name spelled with `#` escapes is
/// too. Each of the two passes reads as far as [`Pass`] allows. `Err` says why
/// when no entry was found and not all was looked at.
#[cfg(not(feature = "decrypt"))]
fn has_encrypt(xref: &XRef, headers: &[Header], max_extracted_bytes: u64) -> Result<bool, String> {
    let data = xref.bytes();
    if find_needle(data, b"/Encrypt").is_some() {
        return Ok(true);
    }
    let mut objects = Pass::new(xref, max_extracted_bytes);
    for header in headers {
        let (object, end, ..) = xref.read_at(header);
        let has = match object {
            Some(Object::Dict(d)) => d.contains_key(ENCRYPT),
            Some(Object::Stream(s)) => s.dict().contains_key(ENCRYPT),
            _ => false,
        };
        if has {
            return Ok(true);
        }
        if !objects.read(header.body, end) {
            break;
        }
    }
    let mut trailers = Pass::new(xref, max_extracted_bytes);
    let mut from = 0;
    while let Some(at) = find_needle(&data[from..], b"trailer") {
        from += at + b"trailer".len();
        let (dict, _, reach) = trailer_at(xref, from, data.len());
        if dict.is_some_and(|dict| dict.contains_key(ENCRYPT)) {
            return Ok(true);
        }
        if !trailers.read(from, reach) {
            break;
        }
    }
    match objects.again.refusal().or(trailers.again.refusal()) {
        Some(why) => Err(why),
        None => Ok(false),
    }
}

/// Trailers left open, each read to the end of the file, end the search for an
/// `/Encrypt` when they are thousands. The objects are read as those of a plain
/// file, and that the search was given up is said.
#[cfg(test)]
#[test]
fn a_file_is_not_encrypted_because_the_search_for_it_is_given_up() {
    use crate::formats::pdf::extract_pdf;
    for (n, cut) in [(20, false), (4000, true)] {
        let pdf = alloc::format!(
            "%PDF-1.4\n1 0 obj << /S /URI /URI (http://a.example/) >> endobj\n{}",
            "trailer << /A (\n".repeat(n)
        );
        let mut budget = crate::Budget::new(crate::Limits::default());
        let mut names = Vec::new();
        let end = extract_pdf(pdf.as_bytes(), &mut budget, &mut |e, _| {
            names.push(e.name);
            None
        });
        assert!(end.is_ok(), "{n}");
        assert_eq!(names, ["pdf-uris"], "{n}");
        let why = budget.skipped.map(|hit| hit.reason).unwrap_or_default();
        assert_eq!(why.contains("--max-extracted-bytes"), cut, "{n}: {why}");
    }
}

/// The [`Opening`] of the file whose objects `xref` finds at `headers`: the
/// empty password is tried first, then each of `passwords`. The searches it
/// takes are bounded by a share of `max_extracted_bytes`.
#[cfg_attr(not(feature = "decrypt"), allow(unused_variables))]
pub(crate) fn open(
    xref: &XRef,
    headers: &[Header],
    passwords: &[String],
    max_extracted_bytes: u64,
) -> Opening {
    #[cfg(not(feature = "decrypt"))]
    {
        let (cipher, cut) = match has_encrypt(xref, headers, max_extracted_bytes) {
            Ok(true) => (Cipher::Locked, None),
            Ok(false) => (Cipher::Plain, None),
            Err(why) => (Cipher::Plain, Some(why)),
        };
        Opening::new(cipher, false, cut)
    }
    #[cfg(feature = "decrypt")]
    {
        let mut pass = Pass::new(xref, max_extracted_bytes);
        let mut cut = None;
        // `both`: the file is read plain too. `own`: the file is encrypted if
        // the dictionary does not open.
        let (dict, id, both, own) = match detect(xref, headers, max_extracted_bytes, &mut cut) {
            Detected::Plain => return Opening::new(Cipher::Plain, false, cut),
            Detected::Unreadable => return Opening::new(Cipher::Locked, false, None),
            Detected::Dict(dict, id) => (dict, id, false, true),
            Detected::Alike(dict) => {
                let id = find_doc_id(xref, headers, &mut pass);
                // Not told by an `/Encrypt`, nor by all that was to be read.
                let own = cut.is_none() && pass.again.refusal().is_none();
                (dict, Some(id.unwrap_or_default()), false, own)
            }
            Detected::Missed(dict, id) => (dict, id, true, true),
            Detected::Hidden(dict, id) => (dict, id, true, false),
        };
        let doc_id = id
            .or_else(|| find_doc_id(xref, headers, &mut pass))
            .unwrap_or_default();
        let cut = cut.or(pass.again.refusal());
        let opened = core::iter::once(&b""[..])
            .chain(passwords.iter().map(|pw| pw.as_bytes()))
            .find_map(|pw| Decryptor::new(&dict, &doc_id, pw).ok());
        match opened {
            // It opens with what was found: nothing was cut.
            Some(decryptor) => Opening::new(Cipher::Keyed(decryptor), both, None),
            None if !own => Opening::new(Cipher::Plain, false, cut),
            None => {
                let cipher = Decryptor::keyless(&dict).map_or(Cipher::Locked, Cipher::Keyed);
                Opening::new(cipher, false, cut)
            }
        }
    }
}

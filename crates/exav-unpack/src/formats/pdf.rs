#![cfg_attr(
    not(feature = "decrypt"),
    allow(dead_code, unused_mut, unused_imports, unreachable_code)
)]
use super::pdf_raster::{self, Globals};
use crate::hayro::syntax::PdfData;
use crate::hayro::syntax::byte_reader::StreamEnding;
pub use crate::hayro::syntax::crypto::readings::{Cipher, Opening};
use crate::hayro::syntax::crypto::{Decryptor, readings};
use crate::hayro::syntax::object::dict::keys::{EF, FIRST, IMAGE, N, SUBTYPE, THUMB};
use crate::hayro::syntax::object::stream::Decoded;
use crate::hayro::syntax::object::{
    Dict, MAX_OBJECT_NESTING_DEPTH, MaybeRef, Name, ObjRef, Object, ObjectIdentifier, Stream,
    String as PdfString,
};
use crate::hayro::syntax::sync::FxHashSet;
use crate::hayro::syntax::walk::{self, Again, Header, Headers, resume_after_object};
use crate::hayro::syntax::xref::{ObjectStream, XRef, is_object_stream, may_be_object_stream};
use crate::*;

/// ClamAV `Heuristics.PDF.ObfuscatedNameObject`: a PDF **name object** (`/Name`)
/// that hex-escapes (`#XX`) a character that never requires escaping (an ASCII
/// letter or digit) *and* whose de-escaped form is one of the sensitive
/// action/feature keywords malware hides this way (`/J#61vaScript` → `JavaScript`,
/// `/Ope#6eAction` → `OpenAction`). The PDF spec only needs `#`-escaping for
/// whitespace, the delimiters `()<>[]{}/%#`, and bytes outside `0x21..=0x7E`, so
/// escaping a plain alphanumeric is gratuitous.
///
/// Requiring the de-escaped name to be a *sensitive keyword* is deliberate: a lone
/// incidental escape in an ordinary name (e.g. `/C#31` → `C1`) is common in benign
/// PDFs and must not fire: stock ClamAV likewise flags the systematic
/// keyword-hiding case, not any single gratuitous escape. This keeps the heuristic
/// FP-safe enough to run by default.
pub fn has_obfuscated_name_object(data: &[u8]) -> bool {
    // Action/feature name objects abused to launch code or fetch remote content;
    // obfuscating one of these is the evasion signal (PDF spec keywords).
    const SENSITIVE: &[&[u8]] = &[
        b"JavaScript",
        b"JS",
        b"OpenAction",
        b"AA",
        b"Launch",
        b"URI",
        b"SubmitForm",
        b"ImportData",
        b"GoToR",
        b"GoToE",
        b"RichMediaExecute",
        b"EmbeddedFile",
        b"EmbeddedFiles",
        b"XFA",
    ];
    // Name-object terminators: PDF whitespace and delimiters.
    const TERM: &[u8] = b" \t\r\n\0()<>[]{}/%";
    let mut i = 0;
    while i < data.len() {
        if data[i] != b'/' {
            i += 1;
            continue;
        }
        // Scan the name token following `/`, decoding `#XX` escapes into `decoded`
        // and noting whether any escaped a gratuitous alphanumeric.
        let mut j = i + 1;
        let mut decoded: Vec<u8> = Vec::new();
        let mut gratuitous = false;
        while j < data.len() && !TERM.contains(&data[j]) {
            if data[j] == b'#'
                && j + 2 < data.len()
                && let Ok(b) =
                    u8::from_str_radix(std::str::from_utf8(&data[j + 1..j + 3]).unwrap_or("x"), 16)
            {
                if b.is_ascii_alphanumeric() {
                    gratuitous = true;
                }
                decoded.push(b);
                j += 3;
                continue;
            }
            decoded.push(data[j]);
            j += 1;
        }
        // Flag only an obfuscated *sensitive* name, not any incidental escape.
        if gratuitous && SENSITIVE.contains(&decoded.as_slice()) {
            return true;
        }
        i = j.max(i + 1);
    }
    false
}

/// A PDF read by the objects it holds: the headers found in its bytes, and the
/// reader that follows references through them. The cross-reference data is not
/// relied on, so that a damaged file, common in malicious PDFs, does not stop
/// extraction. The bytes are borrowed, not copied.
pub struct Doc<'d> {
    headers: Vec<Header>,
    /// More headers than were kept: the object count is past its limit.
    capped: bool,
    /// Why some streams may end elsewhere than their `/Length` says, if a
    /// limit ended the search for it.
    cut: Option<String>,
    bytes: PdfData<'d>,
}

impl<'d> Doc<'d> {
    /// The document of `data`, keeping the headers of `limits.max_members`
    /// objects, and one more, at most.
    pub fn new(data: &'d [u8], limits: &Limits) -> Self {
        let bytes = PdfData::from(data);
        let max = usize::try_from(limits.max_members.saturating_add(1)).unwrap_or(usize::MAX);
        let mut found = walk::index(data, None, max);
        let mut cut = None;
        // A stream whose `/Length` is a reference ends where that object says,
        // which only the objects themselves tell.
        if found.indirect_lengths {
            let xref = keyless(bytes.clone(), &found.headers, limits);
            found = walk::index(data, Some(&xref), max);
            cut = followed_out(&xref);
        }
        Self {
            headers: found.headers,
            capped: found.capped,
            cut,
            bytes,
        }
    }

    /// How the file is encrypted and whether `passwords` open it: the empty
    /// password is tried first.
    pub fn open(&self, passwords: &[String], limits: &Limits) -> Opening {
        let xref = keyless(self.bytes.clone(), &self.headers, limits);
        let max = limits.max_extracted_bytes;
        let mut opening = readings::open(&xref, &self.headers, passwords, max);
        if !matches!(opening.cipher, Cipher::Keyed(_)) {
            opening.cut = opening.cut.or_else(|| followed_out(&xref));
        }
        opening.cut = opening.cut.or_else(|| self.cut.clone());
        opening.trailer_cut = xref.counters().take_trailer_cut();
        opening
    }

    /// The objects read as `cipher` decrypts them, with counters of their own.
    /// The reader is a new one: one that has read an object has the object
    /// streams as they are with no key.
    pub fn reading(&self, cipher: &Cipher) -> XRef<'d> {
        XRef::for_walk(self.bytes.clone(), &self.headers).with_decryptor(cipher.decryptor())
    }
}

/// The objects at `headers` read with no key, before how the file is encrypted
/// is known, within `limits`.
fn keyless<'d>(bytes: PdfData<'d>, headers: &[Header], limits: &Limits) -> XRef<'d> {
    let xref = XRef::for_walk(bytes, headers);
    let max = Again::most(xref.bytes().len(), limits.max_extracted_bytes);
    let counters = xref.counters();
    counters.set_max_decoded(limits.max_buffer_bytes);
    counters.set_room(limits.max_extracted_bytes);
    counters.set_entries(limits.max_members);
    counters.set_max_followed(max);
    xref
}

/// Why `xref` no longer follows references, if it does not.
fn followed_out(xref: &XRef) -> Option<String> {
    xref.counters().is_followed_out().then(|| {
        "PDF objects that many references name: more bytes to read again than \
         a share of --max-extracted-bytes"
            .to_string()
    })
}

/// PDF: emit each stream object's content, decoded through its `/Filter` chain
/// by the bounded readers (so a Flate bomb trips the budget), and the active
/// content of every object as the members `pdf-javascript` and `pdf-uris`.
///
/// The objects are found by their `N G obj` headers, so a broken xref, common
/// in malicious PDFs, does not stop extraction. The objects inside object
/// streams are read from the decoded streams. A value nested past
/// `MAX_OBJECT_NESTING_DEPTH` is not read and the scan ends unscannable.
///
/// The active content is emitted after the scan, whatever ended it: a limit is
/// reported once the content found before it has been seen.
///
/// A file whose encryption only the walk by headers finds is scanned twice,
/// decrypted first and then plain, with the same names and one budget. In the
/// second reading a stream that decryption leaves as it is is not emitted
/// again, nor is a script or target list the first one had. The same goes for
/// a file whose attached files have a cipher of their own.
pub(crate) fn extract_pdf(data: &[u8], budget: &mut Budget, visit: Sink) -> crate::Extracted {
    // --- Phase 1: encryption ---
    // A PDF that does not open is reported unsupported (never parsed as
    // garbage, never silently clean).
    let doc = Doc::new(data, budget.limits());
    let opening = doc.open(&budget.passwords, budget.limits());
    if let Some(why) = &opening.cut {
        budget.skip(format_args!("{why}"));
    }
    if matches!(opening.cipher, Cipher::Locked) {
        budget.count_entry()?;
        let e = Entry::unsupported(
            "pdf-encrypted".to_string(),
            data.len() as u64,
            true,
            "encrypted PDF",
        );
        return Ok(visit(e, budget));
    }
    let key = opening.cipher.decryptor();
    if key.as_ref().is_some_and(Decryptor::leaves_files_closed) {
        budget.count_entry()?;
        let e = Entry::unsupported(
            "pdf-encrypted".to_string(),
            data.len() as u64,
            true,
            "encrypted files attached to a PDF",
        );
        if let Some(r) = visit(e, budget) {
            return Ok(Some(r));
        }
    }

    // --- Phase 2: linear scan for objects ---
    // The strings of JavaScript actions and the URI/launch targets met on the
    // way are emitted as synthetic members after the scan, so signatures keyed
    // on `app.alert(`, `http://…`, launched commands, etc. match even when the
    // value is a direct string (indirect streams are already surfaced by the
    // stream path). ClamAV surfaces the same content.
    let mut xrefs = vec![doc.reading(&opening.cipher)];
    if opening.plain_too {
        xrefs.push(doc.reading(&Cipher::Plain));
    }
    let mut harvests: Vec<Harvest> = Vec::new();
    let mut end = Ok(None);
    // For all the readings.
    let mut again = Again::new(data.len(), budget.limits().max_extracted_bytes);
    let mut i = 0;
    while i < xrefs.len() {
        let xref = &xrefs[i];
        let mut harvest = Harvest::default();
        let after = (i > 0).then(|| &xrefs[0]);
        let walked = walk_objects(&doc, xref, after, budget, visit, &mut harvest, &mut again);
        let files = std::mem::take(&mut harvest.files);
        harvests.push(harvest);
        if matches!(walked, Ok(Some(_))) {
            return walked;
        }
        // A limit that ended the scan does not take the content found before
        // it away: the members are seen first and the limit is reported after
        // them. The other reading is not read.
        end = walked;
        if end.is_err() {
            break;
        }
        // A literal string with a line end that is not an LF reads as other
        // bytes in a reader that keeps them as written (pdf.js): the strings
        // of the first reading are read again so, and only the scripts and
        // targets that differ are emitted.
        if i == 0 && xref.counters().take_eol_changed() {
            let written = doc.reading(&opening.cipher);
            written.counters().set_eol_as_written(true);
            xrefs.push(written);
        }
        // Attached files with a cipher of their own: a stream need not say
        // that it is one, and what names it may come after it.
        if i == 0
            && !files.is_empty()
            && let Some(key) = &key
            && key.reads_files_apart()
        {
            let key = key.clone().with_files(files);
            xrefs.push(doc.reading(&Cipher::Keyed(key)));
        }
        i += 1;
    }
    if let Some(why) = again.refusal() {
        budget.skip(format_args!("{why}"));
    }
    // A value passed over for its depth is not a clean read: reported once the
    // members are seen, unless a limit ended the scan first.
    let trailer = opening.trailer_cut.then(|| {
        format!("PDF trailer: a value nested past {MAX_OBJECT_NESTING_DEPTH} levels is not read")
    });
    // A page's thumbnail is a picture by being named as one, which may come
    // after its stream.
    let odd = harvests
        .iter()
        .flat_map(|h| &h.packed_as_picture)
        .find(|n| !harvests.iter().any(|h| h.thumbs.contains(n)))
        .map(|n| format!("PDF object {n}: {NOT_A_PICTURE}"));
    let passed_over = trailer
        .into_iter()
        .chain(odd)
        .chain(harvests.iter().find_map(Harvest::passed_over))
        .reduce(|a, b| format!("{a}; {b}"));
    // What an earlier reading gave is not emitted again.
    let (mut seen_js, mut seen_uri): (Vec<Vec<u8>>, Vec<Vec<u8>>) = (Vec::new(), Vec::new());
    for harvest in harvests {
        for (name, acc, seen) in [
            ("pdf-javascript", harvest.js, &mut seen_js),
            ("pdf-uris", harvest.uri, &mut seen_uri),
        ] {
            if acc.is_empty() || seen.contains(&acc) {
                continue;
            }
            seen.push(acc.clone());
            if let Err(hit) = budget.count_entry() {
                end = end.and(Err(hit));
            }
            if let Some(r) = visit(Entry::new(name.to_string(), acc), budget) {
                return Ok(Some(r));
            }
        }
    }
    match (end, passed_over) {
        (Ok(None), Some(text)) => Err(LimitHit::corrupt(text)),
        (Err(hit), Some(text)) => Err(hit.beside(Some(LimitHit::corrupt(text)))),
        (end, _) => end,
    }
}

/// The scan of [`extract_pdf`]: hands each stream object, decoded, to `visit`
/// and the strings of the actions of every object to `harvest`. It ends with
/// the first limit of the whole scan; `harvest` keeps what it took until then.
/// A stream past the object limit, or a string the harvest has no room for,
/// is left out and the scan goes on ([`Budget::skip`]). With `after` the file
/// was scanned with that reader before: a stream it leaves as it is has the
/// same member in that scan, and is left out. A reader that keeps the line ends
/// of strings as written only gathers strings: no member, no entry counted.
/// Where `again` refuses to have bytes read again, the scan goes on after them.
fn walk_objects(
    doc: &Doc,
    xref: &XRef,
    after: Option<&XRef>,
    budget: &mut Budget,
    visit: Sink,
    harvest: &mut Harvest,
    again: &mut Again,
) -> crate::Extracted {
    let data = xref.bytes();
    let counters = xref.counters();
    counters.set_max_decoded(budget.limits().max_buffer_bytes);
    // The reading that keeps line ends as written only gathers strings.
    let strings_only = counters.eol_as_written();
    // The JBIG2 globals of the images, found by number when an image names one.
    let mut globals = Globals::new();
    // Where the last object read ended: a header inside it is not an object.
    let mut reached = 0;
    // What lies between the data of the last stream object and of the next.
    let mut gap = Gap::default();
    let mut search = Headers::new(data);
    while let Some(header) = search.find(reached) {
        let (parsed, end, depth_cut, ending) = xref.read_at(&header);
        if depth_cut {
            harvest.unparsed.get_or_insert(header.id.obj_number);
        }
        let Some(obj) = parsed else {
            // An object that does not parse (an unterminated string in it runs
            // to the end of the file) is not the end of the document: the scan
            // goes on from its start, as a reader going by the cross-reference
            // table reaches every object after it.
            budget.charge_reparsed(end.saturating_sub(header.start) as u64)?;
            reached = if again.take(end.saturating_sub(header.body)) {
                header.body
            } else {
                end
            };
            // The scripts and targets before the damage are still found.
            if let Some(partial) = xref.salvage_at(&header) {
                counters.set_room(budget.left());
                harvest_actions(
                    &Object::Dict(partial),
                    header.id.obj_number,
                    xref,
                    budget,
                    harvest,
                    again,
                );
                budget.charge_reparsed(counters.take_parsed())?;
            }
            continue;
        };
        reached = resume_after_object(data, &header, &obj, end, ending, again);
        budget.charge_reparsed((end - reached) as u64)?;
        if !strings_only {
            budget.count_entry()?;
        }
        if !strings_only && after.is_none() {
            // Up to the `>>` before the object's own `stream`, if it has one.
            gap.to = match &obj {
                Object::Stream(s) => {
                    let dict = s.dict().data();
                    (dict.as_ptr() as usize + dict.len())
                        .saturating_sub(data.as_ptr() as usize + 2)
                        .min(data.len())
                }
                _ => reached,
            };
            let found =
                written_streams(xref, data, gap, "pdf", &mut globals, budget, visit, again)?;
            if found.is_some() {
                return Ok(found);
            }
            gap = Gap {
                floor: header.start,
                from: reached,
                to: reached,
            };
        }

        // Harvest JS / URI / launch strings from this object's dictionary(s).
        // The strings are decrypted with the object key when the document is
        // encrypted, so the recovered plaintext matches (same key schedule as
        // streams). The strings that references name are found with the room
        // the budget has left.
        counters.set_room(budget.left());
        counters.set_entries(budget.limits().max_members.saturating_sub(budget.files));
        harvest_actions(&obj, header.id.obj_number, xref, budget, harvest, again);

        let Object::Stream(stream) = &obj else {
            // The objects the harvest followed were parsed again.
            budget.charge_reparsed(counters.take_parsed())?;
            continue;
        };
        // The strings inside an object stream are the only ones a stream holds.
        if strings_only && !may_be_object_stream(stream.dict()) {
            budget.charge_reparsed(counters.take_parsed())?;
            continue;
        }
        let (obj_id, r#gen) = (header.id.obj_number, header.id.gen_number);
        let cap = budget.reserve()?;
        counters.set_room(budget.left());
        if !strings_only
            && let Some(first) = after
            && let (Some(Object::Stream(read)), ..) = first.read_at(&header)
            && read.raw_data() == stream.raw_data()
        {
            budget.charge_reparsed(counters.take_parsed())?;
            continue;
        }
        if packed_as_picture_unsaid(stream) {
            harvest.packed_as_picture.push(obj_id);
        }
        let outcome = stream.decode_bounded(cap, false);
        let name = format!("pdf-obj-{obj_id}-{gen}");
        let label = format!("pdf stream {obj_id} {gen}");
        if !fits(&outcome, cap, &label, budget)? {
            budget.charge_reparsed(counters.take_parsed())?;
            continue;
        }
        let buf = &outcome.data;
        budget.commit(buf.len() as u64);
        // The objects inside an object stream are harvested as the ones of the
        // file are. A limit reached doing so is reported after the member is
        // seen, as for the objects its references named.
        let is_objstm = may_be_object_stream(stream.dict())
            && !outcome.failed
            && !outcome.unknown_filter
            && match (stream.dict().get::<i64>(N), stream.dict().get::<i64>(FIRST)) {
                (Some(count), Some(first)) => is_object_stream(stream.dict(), count, first, buf),
                _ => false,
            };
        let mut contained = is_objstm.then(|| {
            let count = !strings_only;
            harvest_object_stream(xref, buf, stream.dict(), budget, harvest, count, again)
        });
        if strings_only {
            budget.charge_reparsed(counters.take_parsed())?;
            if let Some(contained) = contained {
                contained?;
            }
            continue;
        }
        if let Some(Ok(())) = contained
            && after.is_none()
        {
            let all = Gap {
                floor: 0,
                from: 0,
                to: buf.len(),
            };
            match written_streams(xref, buf, all, &name, &mut globals, budget, visit, again) {
                Ok(None) => {}
                Ok(stop) => return Ok(stop),
                Err(hit) => contained = Some(Err(hit)),
            }
        }
        let Some(mut entry) = entry_of(stream, name, &label, outcome, &mut globals, budget)? else {
            budget.charge_reparsed(counters.take_parsed())?;
            continue;
        };
        entry.object_stream = is_objstm;
        // The stream was cut at the next object, which may be short of its
        // data: what a filter gives of it is then not all of it.
        if ending == StreamEnding::Cut && !stream.chain().is_empty() {
            entry.unsupported.get_or_insert(CUT_STREAM);
        }
        // The objects its references named were parsed again: charged after
        // the member is seen, so that a limit reached here does not take its
        // bytes out of the scan.
        let reparsed = counters.take_parsed();
        if let Some(r) = visit(entry, budget) {
            return Ok(Some(r));
        }
        budget.charge_reparsed(reparsed)?;
        if let Some(contained) = contained {
            contained?;
        }
    }
    // More headers than the object limit allows: the rest was not read.
    if doc.capped {
        budget.entries_fit(u64::MAX)?;
    }
    if !strings_only && after.is_none() {
        gap.to = data.len();
        let found = written_streams(xref, data, gap, "pdf", &mut globals, budget, visit, again)?;
        if found.is_some() {
            return Ok(found);
        }
    }
    // A string of the actions did not fit: the harvest stopped there, and the
    // objects after it were still scanned.
    if harvest.full {
        budget.skip(format_args!("pdf actions exceed budget"));
    }
    // The references into the object streams that were not read found
    // nothing: the rest of the scan went on without them.
    if counters.unread() {
        return Err(LimitHit::new(
            "pdf object streams exceed budget".to_string(),
        ));
    }
    Ok(None)
}

const NOT_A_PICTURE: &str = "a stream packed as a picture does not say it is one; it was \
                             scanned as packed only";

/// Whether the filters of `stream` end in an image codec, whose output is not
/// scanned, and its dictionary does not say that it is an image.
fn packed_as_picture_unsaid(stream: &Stream<'_>) -> bool {
    stream
        .chain()
        .last()
        .is_some_and(|(f, _)| f.is_some_and(|f| f.is_image_codec()))
        && !matches!(stream.dict().get::<Name<'_>>(SUBTYPE), Some(n) if &*n == IMAGE)
}

const CUT_STREAM: &str = "PDF stream has no end and its /Length does not fit; it was read as \
                          far as the next object";

/// Whether the data of the stream `label` names fits in `cap`, the room it was
/// decoded with. Past the object limit it is left out and the scan goes on
/// with the next object, its ratio the reason when that is past the limit too.
fn fits(outcome: &Decoded, cap: u64, label: &str, budget: &mut Budget) -> Result<bool, LimitHit> {
    if !outcome.truncated {
        return Ok(true);
    }
    let spent = outcome.data.len() as u64;
    match ratio_guard(outcome.raw_len, cap.saturating_add(1), budget) {
        Err(hit) if cap == budget.limits().max_buffer_bytes => {
            budget.commit(spent);
            budget.skip(format_args!("{}", hit.reason));
        }
        _ => budget.over_cap(cap, spent, format_args!("{label}"))?,
    }
    Ok(false)
}

/// The member `stream` is, decoded as `outcome` says. `None`: past a limit, and
/// left out.
///
/// A stream whose bytes an implemented filter failed to decode is content that
/// was not produced, not an empty object: its raw bytes are scanned in its
/// place, as ClamAV scans them, and it is said. One that decoded to nothing is
/// an empty member. An image codec stops the chain, and the bytes it was given
/// are the member.
fn entry_of(
    stream: &Stream<'_>,
    name: String,
    label: &str,
    outcome: Decoded,
    globals: &mut Globals,
    budget: &mut Budget,
) -> Result<Option<Entry>, LimitHit> {
    let raw_len = outcome.raw_len;
    if outcome.data.is_empty() && raw_len > 0 && outcome.failed {
        let cap = budget.reserve()?;
        if raw_len > cap {
            budget.over_cap(cap, 0, format_args!("{label}"))?;
            return Ok(None);
        }
        budget.commit(raw_len);
        let mut e = Entry::new(name, stream.raw_data().into_owned());
        e.unsupported = Some("PDF stream could not be decoded; its raw bytes were scanned");
        return Ok(Some(e));
    }
    let mut e = Entry::new(name, outcome.data);
    if outcome.unknown_filter {
        e.unsupported = Some(
            "PDF stream uses a filter that is not decoded; its bytes were \
             scanned as far as the filters before it decode them",
        );
    } else if outcome.part_way {
        e.unsupported = Some(
            "PDF stream failed to decode part way; the bytes before the \
             failure were scanned",
        );
    }
    // An image whose bytes are samples says how to read them, for a consumer
    // that asked (`Budget::set_rasters`).
    if budget.rasters && !outcome.unknown_filter {
        let room = budget.reserve().unwrap_or(0);
        stream
            .dict()
            .ctx()
            .xref()
            .counters()
            .set_room(budget.left());
        e.raster = pdf_raster::raster_of(stream, globals, room);
        // A picture drawn inline in a content stream is no member: said, until
        // it is read.
        if e.raster.is_none()
            && e.unsupported.is_none()
            && !budget.inline_images_read
            && pdf_raster::holds_inline_image(stream.dict(), &e.data)
        {
            e.unsupported = Some(pdf_raster::INLINE_IMAGE);
            e.reason_kind = Some(crate::tree::ReasonKind::Unsupported);
        }
    }
    Ok(Some(e))
}

/// The bytes `from..to`, in which a stream that is no object of its own is
/// looked for. Its dictionary may start before, at `floor` at the earliest.
#[derive(Clone, Copy, Default)]
struct Gap {
    floor: usize,
    from: usize,
    to: usize,
}

/// Emits the streams written directly in a dictionary, an array or the trailer,
/// which the format does not allow and readers draw. The object around one
/// parses without it, so they are found by the `stream` after a `>>`. The tries
/// at the start of a dictionary, and the data of a stream that does not end
/// where it says, are counted in `again`; the search ends where it refuses.
#[allow(clippy::too_many_arguments)]
fn written_streams(
    xref: &XRef,
    data: &[u8],
    gap: Gap,
    name: &str,
    globals: &mut Globals,
    budget: &mut Budget,
    visit: Sink,
    again: &mut Again,
) -> crate::Extracted {
    let counters = xref.counters();
    let mut from = gap.from;
    while again.refusal().is_none()
        && let Some(part) = data.get(from..gap.to)
        && let Some(at) = memchr::memmem::find(part, b">>")
    {
        let close = from + at;
        from = close + 1;
        // `None`: refused.
        let mut charge = |n: usize| {
            if !again.take(n) {
                return Err(None);
            }
            budget.charge_reparsed(n as u64).map_err(Some)
        };
        let (stream, start, next, end) = match xref.written_at(data, gap.floor, close, &mut charge)
        {
            Ok(Some(found)) => found,
            Ok(None) | Err(None) => continue,
            Err(Some(hit)) => return Err(hit),
        };
        from = if again.take(end.saturating_sub(next)) {
            next.max(from)
        } else {
            end
        };
        budget.count_entry()?;
        let cap = budget.reserve()?;
        counters.set_room(budget.left());
        let outcome = stream.decode_bounded(cap, false);
        let name = format!("{name}-stream-{start}");
        let label = format!("pdf stream at {start}");
        let entry = if fits(&outcome, cap, &label, budget)? {
            budget.commit(outcome.data.len() as u64);
            entry_of(&stream, name, &label, outcome, globals, budget)?
        } else {
            None
        };
        let reparsed = counters.take_parsed();
        if let Some(mut entry) = entry {
            // Such a stream is not decrypted: readers differ on its key.
            if xref.is_encrypted() {
                entry
                    .unsupported
                    .get_or_insert("PDF stream inside an object of an encrypted file");
            }
            if packed_as_picture_unsaid(&stream) {
                entry.unsupported.get_or_insert(NOT_A_PICTURE);
            }
            if let Some(stop) = visit(entry, budget) {
                return Ok(Some(stop));
            }
        }
        budget.charge_reparsed(reparsed)?;
    }
    Ok(None)
}

/// How deep the harvest looks into an object for active content: as deep as
/// the parser reads, so whatever is parsed is searched.
const HARVEST_DEPTH: u32 = MAX_OBJECT_NESTING_DEPTH as u32;
/// How deep it looks at no charge: deeper than the values of sound files go.
const HARVEST_FREE_DEPTH: u32 = 8;

/// PDF dictionary keys whose values carry executable/active content.
const JS_KEYS: &[&str] = &["JS", "JavaScript"];
/// Keys whose values carry a URI / launch target / submitted URL.
const URI_KEYS: &[&str] = &["URI", "URL", "Launch", "F", "Win", "SubmitForm"];

/// The strings of the active content of a document: the scripts, and the
/// URI/launch targets. Each string is followed by a line end.
#[derive(Default)]
struct Harvest {
    js: Vec<u8>,
    uri: Vec<u8>,
    /// A string did not fit in the room the budget has left, so nothing more
    /// is taken and the scan reports a limit.
    full: bool,
    /// The first object with a value the parser passed over for its depth
    /// ([`MAX_OBJECT_NESTING_DEPTH`]); a script or link in it is not harvested.
    unparsed: Option<u32>,
    /// The first object with a value the harvest passed over for its depth
    /// ([`HARVEST_DEPTH`]).
    unharvested: Option<u32>,
    /// The numbers of the streams that file specifications name (`/EF`).
    files: FxHashSet<u32>,
    /// The streams for which [`packed_as_picture_unsaid`] holds.
    packed_as_picture: Vec<u32>,
    /// The objects that pages name as their thumbnails (`/Thumb`).
    thumbs: FxHashSet<u32>,
}

impl Harvest {
    /// What the scan did not read of the document for the depth of values, if
    /// anything: one text for the parser's bound and one for the harvest's,
    /// the latter left out when it is the object the former names.
    fn passed_over(&self) -> Option<String> {
        let mut texts = Vec::new();
        if let Some(n) = self.unparsed {
            texts.push(format!(
                "PDF object {n}: a value nested past {MAX_OBJECT_NESTING_DEPTH} levels is not read"
            ));
        }
        if let Some(n) = self.unharvested
            && self.unparsed != Some(n)
        {
            texts.push(format!(
                "PDF object {n}: a value nested past {HARVEST_DEPTH} levels is not \
                 searched for scripts and links"
            ));
        }
        (!texts.is_empty()).then(|| texts.join("; "))
    }

    /// Adds `string` to the targets (`uri`) or to the scripts, and charges it
    /// to the budget. A string that the budget has no room for, or that would
    /// take a member past `max_buffer_bytes`, is not added: the harvest is
    /// `full`.
    fn add(&mut self, uri: bool, string: &[u8], budget: &mut Budget) {
        let held = if uri { &mut self.uri } else { &mut self.js };
        let n = string.len() as u64 + 1;
        if n > budget.reserve().unwrap_or(0)
            || held.len() as u64 + n > budget.limits().max_buffer_bytes
        {
            self.full = true;
            return;
        }
        budget.commit(n);
        held.extend_from_slice(string);
        held.push(b'\n');
    }
}

/// Walks a parsed object, collecting the strings of the keys of active content
/// (`/JS`, `/JavaScript`) and of URI/launch targets into `out`. `number` is the
/// number of the object. Depth-bounded ([`HARVEST_DEPTH`]) to bound crafted
/// nesting; the first object with a container past it is kept in `out`.
fn harvest_actions(
    obj: &Object<'_>,
    number: u32,
    xref: &XRef,
    budget: &mut Budget,
    out: &mut Harvest,
    again: &mut Again,
) {
    if harvest_inner(obj, xref, budget, out, again, 0) {
        out.unharvested.get_or_insert(number);
    }
}

/// Returns whether a container past [`HARVEST_DEPTH`] was passed over. Each
/// level is parsed for itself, the levels inside it with it: past
/// [`HARVEST_FREE_DEPTH`] this is counted in `again`, and a container it
/// refuses is not searched.
fn harvest_inner(
    obj: &Object<'_>,
    xref: &XRef,
    budget: &mut Budget,
    out: &mut Harvest,
    again: &mut Again,
    depth: u32,
) -> bool {
    if out.full {
        return false;
    }
    if depth > HARVEST_DEPTH {
        return matches!(obj, Object::Dict(_) | Object::Stream(_) | Object::Array(_));
    }
    let len = match obj {
        Object::Dict(d) => d.data().len(),
        Object::Array(items) => items.data().len(),
        _ => 0,
    };
    if depth > HARVEST_FREE_DEPTH && !again.take(len) {
        return false;
    }
    let mut passed_over = false;
    match obj {
        Object::Dict(d) => passed_over |= harvest_dict(d, xref, budget, out, again, depth),
        Object::Stream(s) => {
            passed_over |= harvest_dict(s.dict(), xref, budget, out, again, depth);
        }
        Object::Array(items) => {
            for item in items.raw_iter() {
                if let MaybeRef::NotRef(it) = item {
                    passed_over |= harvest_inner(&it, xref, budget, out, again, depth + 1);
                }
            }
        }
        _ => {}
    }
    passed_over
}

/// [`harvest_inner`] for the entries of a dictionary, each one written, so
/// that a key written twice is searched for both its values.
fn harvest_dict(
    dict: &Dict<'_>,
    xref: &XRef,
    budget: &mut Budget,
    out: &mut Harvest,
    again: &mut Again,
    depth: u32,
) -> bool {
    let mut passed_over = false;
    for (key, value) in dict.all_entries() {
        let key = key.as_str();
        if JS_KEYS.contains(&key) {
            harvest_value(&value, false, xref, budget, out);
        } else if URI_KEYS.contains(&key) {
            harvest_value(&value, true, xref, budget, out);
        } else if key.as_bytes() == EF {
            harvest_files(&value, xref, budget, out);
        } else if key.as_bytes() == THUMB
            && let MaybeRef::Ref(target) = &value
        {
            out.thumbs
                .insert(ObjectIdentifier::from(*target).obj_number);
        }
        if let MaybeRef::NotRef(inner) = &value {
            passed_over |= harvest_inner(inner, xref, budget, out, again, depth + 1);
        }
    }
    passed_over
}

/// Adds the string that the value of a key of active content is, or names, to
/// `out`. An object that a reference names is read only if it is a string: a
/// stream is a member of its own (a script, or an embedded file under `/F`),
/// and a dictionary is harvested as the object it is. A reference to a
/// reference is followed, a loop of them not forever.
fn harvest_value(
    value: &MaybeRef<Object<'_>>,
    uri: bool,
    xref: &XRef,
    budget: &mut Budget,
    out: &mut Harvest,
) {
    let string: Vec<u8> = match value {
        MaybeRef::Ref(target) => {
            // Following a reference parses the object it names, and the bytes
            // are charged once the object being harvested is done. Stop at
            // the room one member has: an array of links to one large object
            // would parse it for each.
            if xref.counters().parsed() >= budget.reserve().unwrap_or(0) {
                out.full = true;
                return;
            }
            let Some(found) = follow_string(xref, *target) else {
                return;
            };
            found
        }
        MaybeRef::NotRef(Object::String(s)) => s.as_bytes().to_vec(),
        MaybeRef::NotRef(_) => return,
    };
    out.add(uri, &string, budget);
}

/// Adds the streams that the `/EF` dictionary `value` names to `out`.
fn harvest_files(
    value: &MaybeRef<Object<'_>>,
    xref: &XRef,
    budget: &mut Budget,
    out: &mut Harvest,
) {
    let named;
    let files = match value {
        MaybeRef::NotRef(Object::Dict(files)) => files,
        // Charged and stopped as in [`harvest_value`].
        MaybeRef::Ref(target) if xref.counters().parsed() < budget.reserve().unwrap_or(0) => {
            named = xref.get::<Dict<'_>>((*target).into());
            let Some(files) = &named else { return };
            files
        }
        MaybeRef::Ref(_) => {
            out.full = true;
            return;
        }
        MaybeRef::NotRef(_) => return,
    };
    for (_, file) in files.all_entries() {
        let mut next = match file {
            MaybeRef::Ref(target) => Some(target),
            MaybeRef::NotRef(_) => None,
        };
        for _ in 0..8 {
            let Some(target) = next else { break };
            let id: ObjectIdentifier = target.into();
            if !out.files.insert(id.obj_number) {
                break;
            }
            next = xref.indirect_target(id);
        }
    }
}

/// The string the object `target` is, through at most eight references.
fn follow_string(xref: &XRef, mut target: ObjRef) -> Option<Vec<u8>> {
    for _ in 0..8 {
        if let Some(string) = xref.get::<PdfString<'_>>(target.into()) {
            return Some(string.as_bytes().to_vec());
        }
        target = xref.indirect_target(target.into())?;
    }
    None
}

/// Gives each object inside the object stream `decoded`, whose dictionary is
/// `dict`, to the harvest, as an object of the file is given. The stream was
/// decrypted as a whole, so the strings inside are plain. Each object counts as
/// an entry, unless `count` is off (a second reading of the strings).
fn harvest_object_stream(
    xref: &XRef,
    decoded: &[u8],
    dict: &Dict<'_>,
    budget: &mut Budget,
    out: &mut Harvest,
    count: bool,
    again: &mut Again,
) -> Result<(), LimitHit> {
    let left = budget.limits().max_members.saturating_sub(budget.files);
    let limit = usize::try_from(left.saturating_add(1)).unwrap_or(usize::MAX);
    for (number, range) in ObjectStream::members_of(dict, decoded, limit) {
        if out.full {
            break;
        }
        if count {
            budget.count_entry()?;
        }
        let (object, depth_cut) = ObjectStream::object_in(xref, decoded, number, range);
        if depth_cut {
            out.unparsed.get_or_insert(number);
        }
        if let Some(object) = object {
            harvest_actions(&object, number, xref, budget, out, again);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;

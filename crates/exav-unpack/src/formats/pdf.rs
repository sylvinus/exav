#![cfg_attr(
    not(feature = "decrypt"),
    allow(dead_code, unused_mut, unused_imports, unreachable_code)
)]
use crate::*;
use std::collections::HashMap;
use std::io::Cursor;

use super::pdf_objstm::{self, ObjStm};
#[cfg(feature = "decrypt")]
use super::pdf_parse::crypt::{CryptDict, Decoder, password_for_reader};
use super::pdf_parse::filters;
use super::pdf_parse::lex::{Lexer, Token};
use super::pdf_parse::parse::{
    MAX_DEPTH, parse_indirect_object_body, parse_indirect_object_with, parse_object,
    parse_stream_head, skip_stream_data,
};
use super::pdf_parse::predictor::{self, Undone};
#[cfg(feature = "decrypt")]
use super::pdf_parse::startxref::newest_trailer;
use super::pdf_parse::types::Primitive;
use super::pdf_raster::{self, Content, Decrypt};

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

/// PDF: emit each stream object's content, decoded through its `/Filter` chain
/// by the bounded readers (so a Flate bomb trips the budget), and the active
/// content of every object as the members `pdf-javascript` and `pdf-uris`.
///
/// The objects are found by scanning for `N G obj`, so a broken xref, common in
/// malicious PDFs, does not stop extraction. The objects inside object streams
/// are read from the decoded streams. The parser is depth-bounded
/// (`MAX_DEPTH`), avoiding nested-object stack overflow. A value past that
/// bound, or past the depth of the harvest, is not read and the scan ends
/// unscannable.
///
/// The active content is emitted after the scan, whatever ended it: a limit is
/// reported once the content found before it has been seen.
///
/// A file whose encryption only the walk by headers finds ([`Detected::Hidden`])
/// is scanned twice, decrypted first and then plain, with the same names and
/// one budget. In the second reading a stream that decryption leaves as it is
/// is not emitted again, nor is a script or target list the first one had.
pub(crate) fn extract_pdf(data: &[u8], budget: &mut Budget, visit: Sink) -> crate::Extracted {
    // --- Phase 1: encryption ---
    // A PDF that does not open is reported unsupported (never parsed as
    // garbage, never silently clean).
    let (cipher, plain_too) = readings_of(data, &budget.passwords);
    if matches!(cipher, Cipher::Locked) {
        budget.count_entry()?;
        let e = Entry::unsupported(
            "pdf-encrypted".to_string(),
            data.len() as u64,
            true,
            "encrypted PDF",
        );
        return Ok(visit(e, budget));
    }

    // --- Phase 2: linear scan for objects ---
    // The strings of JavaScript actions and the URI/launch targets met on the
    // way are emitted as synthetic members after the scan, so signatures keyed
    // on `app.alert(`, `http://…`, launched commands, etc. match even when the
    // value is a direct string (indirect streams are already surfaced by the
    // stream path). ClamAV surfaces the same content.
    let plain = Cipher::Plain;
    let readings = if plain_too {
        vec![(&cipher, None), (&plain, Some(&cipher))]
    } else {
        vec![(&cipher, None)]
    };
    let mut harvests = Vec::new();
    let mut end = Ok(None);
    for (reading, after) in readings {
        let mut harvest = Harvest::default();
        let walked = walk_objects(data, budget, visit, &mut harvest, reading, after);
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
    }
    // A value the walk passed over for its depth is not a clean read: reported
    // once the members are seen, unless a limit ended the scan first.
    let passed_over = harvests.iter().find_map(Harvest::passed_over);
    let both = harvests.len() == 2;
    let same_js = both && harvests[0].js == harvests[1].js;
    let same_uri = both && harvests[0].uri == harvests[1].uri;
    for (reading, harvest) in harvests.into_iter().enumerate() {
        for (name, acc, again) in [
            ("pdf-javascript", harvest.js, reading == 1 && same_js),
            ("pdf-uris", harvest.uri, reading == 1 && same_uri),
        ] {
            if acc.is_empty() || again {
                continue;
            }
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
        (end, _) => end,
    }
}

/// The scan of [`extract_pdf`]: hands each stream object, decoded, to `visit`
/// and the strings of the actions of every object to `harvest`. It ends with
/// the first limit of the whole scan; `harvest` keeps what it took until then.
/// A stream past the object limit, or a string the harvest has no room for,
/// is left out and the scan goes on ([`Budget::skip`]). With `after` the file
/// was scanned with that cipher just before: a stream it leaves as it is has
/// the same member in that scan, and is left out.
fn walk_objects(
    data: &[u8],
    budget: &mut Budget,
    visit: Sink,
    harvest: &mut Harvest,
    cipher: &Cipher,
    after: Option<&Cipher>,
) -> crate::Extracted {
    let mut lex = Lexer::new(data);
    // Decrypts the strings and streams an image's color space names, and the
    // object streams that hold objects it names.
    let decrypt = |what: Content, id: u32, r#gen: u32, bytes: &mut Vec<u8>| {
        cipher.decrypt(what, id, r#gen, bytes);
    };
    // Found by number when a stream's `/Filter`, `/DecodeParms` or, for an
    // image, `/ColorSpace` is a reference to one.
    let mut objects = Objects::new(data, &decrypt, budget.limits().max_buffer_bytes);
    while let Some((obj_id, r#gen, obj_start)) = lex.find_next_obj() {
        lex.set_pos(obj_start);
        let parsed = parse_indirect_object_with(&mut lex, &mut |id| objects.length_of(id));
        if lex.take_passed_over() {
            harvest.unparsed.get_or_insert(obj_id);
        }
        let Some((obj, end)) = parsed else {
            // An object that does not parse (an unterminated string in it runs
            // to the end of the file) is not the end of the document: the scan
            // goes on from its start, as a reader going by the cross-reference
            // table reaches every object after it. Every object of a crafted
            // file can claim the rest of it, so the bytes parsed again are
            // charged to the extraction budget.
            budget.charge_reparsed(lex.pos().saturating_sub(obj_start) as u64)?;
            lex.set_pos(obj_start);
            continue;
        };
        // An object that does not end where it says (a string left open takes
        // the rest of the file for itself, and the dictionary round it still
        // parses) must not take the objects after it. Parsing resumes after the
        // first `endobj`, as a reader that goes by the cross-reference table
        // finds each of them. The bytes parsed again are charged as above.
        if let Some(p) = memchr::memmem::find(
            &data[obj_start.min(data.len())..end.min(data.len())],
            b"endobj",
        ) {
            let stop = obj_start + p + b"endobj".len();
            if end > stop {
                budget.charge_reparsed((end - stop) as u64)?;
                lex.set_pos(stop);
            }
        }
        budget.count_entry()?;

        // Harvest JS / URI / launch strings from this object's dictionary(s).
        // Strings are decrypted with the object key when the doc is encrypted,
        // so the recovered plaintext matches (same key schedule as streams).
        // The strings that references name are found with the room the budget
        // has left.
        objects.room = budget.left();
        objects.entries = budget.limits().max_members.saturating_sub(budget.files);
        harvest_actions(
            &obj,
            obj_id,
            Source::Object(obj_id, r#gen),
            &mut objects,
            budget,
            harvest,
        );

        if let Primitive::Stream {
            info,
            data: mut stream_data,
        } = obj
        {
            let cap = budget.reserve()?;
            objects.room = budget.left();
            let info = resolve_filter_references(info, &mut objects);
            if let Some(first) = after {
                let mut read = stream_data.clone();
                first.decrypt_stream(&info, obj_id, r#gen, &mut read);
                if read == stream_data {
                    budget.charge_reparsed(objects.take_parsed())?;
                    continue;
                }
            }
            cipher.decrypt_stream(&info, obj_id, r#gen, &mut stream_data);
            let raw_len = stream_data.len() as u64;
            let outcome = apply_filters(&stream_data, &info, cap)?;
            if outcome.truncated {
                // The stream decoded past the cap, up to which it is held. Past
                // the object limit it is left out and the scan goes on with the
                // next object, its ratio the reason when that is past the limit
                // too.
                let spent = outcome.buf.len() as u64;
                match ratio_guard(raw_len, cap.saturating_add(1), budget) {
                    Err(hit) if cap == budget.limits().max_buffer_bytes => {
                        budget.commit(spent);
                        budget.skip(format_args!("{}", hit.reason));
                    }
                    _ => budget.over_cap(cap, spent, format_args!("pdf stream {obj_id} {gen}"))?,
                }
                budget.charge_reparsed(objects.take_parsed())?;
                continue;
            }
            let buf = outcome.buf;
            budget.commit(buf.len() as u64);
            // The objects inside an object stream are harvested as the ones
            // of the file are. A limit reached doing so is reported after the
            // member is seen, as for the objects its references named.
            let header = (pdf_objstm::may_be_object_stream(&info)
                && !outcome.decode_error
                && !outcome.unknown_filter)
                .then(|| object_stream_header(&buf, &info, &mut objects))
                .flatten();
            let contained = header.map(|(count, first)| {
                harvest_object_stream(&buf, count, first, &mut objects, budget, harvest)
            });
            // A stream whose bytes an implemented filter failed to decode is
            // content we failed to produce, not an empty object. Emitting it
            // as a zero-byte member says "scanned, nothing there" about bytes
            // nobody read, the silent skip this scanner exists to avoid. Say
            // so instead. But a stream that DECODED to empty (legal: an
            // empty page-content stream carries no bytes to hide) is a
            // scanned empty member, not an undecodable one.
            //
            // Image codecs (`apply_filters` stops at DCTDecode, JPXDecode,
            // CCITTFaxDecode) pass the raw bytes through, so those streams
            // are scanned as their raw content: the signatures match the
            // bytes either way.
            //
            // An undecodable stream's raw bytes are scanned in its place, as
            // ClamAV scans them: a filter that names Flate over data that is
            // not (a ZIP, say) hides nothing from that scan.
            let entry = if buf.is_empty() && raw_len > 0 && outcome.decode_error {
                let cap = budget.reserve()?;
                if raw_len > cap {
                    budget.over_cap(cap, 0, format_args!("pdf stream {obj_id} {gen}"))?;
                    budget.charge_reparsed(objects.take_parsed())?;
                    continue;
                }
                budget.commit(raw_len);
                let mut e = Entry::new(format!("pdf-obj-{obj_id}-{gen}"), stream_data);
                e.unsupported = Some("PDF stream could not be decoded; its raw bytes were scanned");
                e
            } else {
                let mut e = Entry::new(format!("pdf-obj-{obj_id}-{gen}"), buf);
                e.object_stream = header.is_some();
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
                // An image whose bytes are samples says how to read them, for
                // a consumer that asked (`Budget::set_rasters`).
                if budget.rasters && !outcome.unknown_filter {
                    let room = budget.reserve().unwrap_or(0);
                    objects.room = budget.left();
                    e.raster =
                        pdf_raster::raster_of(&info, &mut objects, (obj_id, r#gen), &decrypt, room);
                    // A picture drawn inline in a content stream is no member:
                    // said, until it is read.
                    if e.raster.is_none()
                        && e.unsupported.is_none()
                        && !budget.inline_images_read
                        && pdf_raster::holds_inline_image(&info, &e.data)
                    {
                        e.unsupported = Some(pdf_raster::INLINE_IMAGE);
                        e.reason_kind = Some(crate::tree::ReasonKind::Unsupported);
                    }
                }
                e
            };
            // The objects its references named were parsed again: charged
            // after the member is seen, so that a limit reached here does not
            // take its bytes out of the scan.
            let reparsed = objects.take_parsed();
            if let Some(r) = visit(entry, budget) {
                return Ok(Some(r));
            }
            budget.charge_reparsed(reparsed)?;
            if let Some(contained) = contained {
                contained?;
            }
        } else {
            // The objects the harvest followed were parsed again.
            budget.charge_reparsed(objects.take_parsed())?;
        }
    }
    // A string of the actions did not fit: the harvest stopped there, and the
    // objects after it were still scanned.
    if harvest.full {
        budget.skip(format_args!("pdf actions exceed budget"));
    }
    // The references into the object streams that were not read found
    // nothing: the rest of the scan went on without them.
    if objects.unread {
        return Err(LimitHit::new(
            "pdf object streams exceed budget".to_string(),
        ));
    }
    Ok(None)
}

/// How deep the harvest looks into an object for active content: as deep as
/// the parser reads, so whatever is parsed is searched.
const HARVEST_DEPTH: u32 = MAX_DEPTH as u32;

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
    /// ([`MAX_DEPTH`]); a script or link in it is not harvested.
    unparsed: Option<u32>,
    /// The first object with a value the harvest passed over for its depth
    /// ([`HARVEST_DEPTH`]).
    unharvested: Option<u32>,
}

impl Harvest {
    /// What the scan did not read of the document for the depth of values, if
    /// anything: one text for the parser's bound and one for the harvest's,
    /// the latter left out when it is the object the former names.
    fn passed_over(&self) -> Option<String> {
        let mut texts = Vec::new();
        if let Some(n) = self.unparsed {
            texts.push(format!(
                "PDF object {n}: a value nested past {MAX_DEPTH} levels is not read"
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

/// Recursively walk a parsed object, collecting the strings of the keys of
/// active content (`/JS`, `/JavaScript`) and of URI/launch targets into `out`.
/// `held` says how the strings of `obj` are encrypted; `number` is the number of
/// the object. Depth-bounded ([`HARVEST_DEPTH`]) to bound crafted nesting; the
/// first object with a container past it is kept in `out`.
fn harvest_actions(
    obj: &Primitive,
    number: u32,
    held: Source,
    objects: &mut Objects<'_>,
    budget: &mut Budget,
    out: &mut Harvest,
) {
    if harvest_inner(obj, held, objects, budget, out, 0) {
        out.unharvested.get_or_insert(number);
    }
}

/// Returns whether a container past [`HARVEST_DEPTH`] was passed over.
fn harvest_inner(
    obj: &Primitive,
    held: Source,
    objects: &mut Objects<'_>,
    budget: &mut Budget,
    out: &mut Harvest,
    depth: u32,
) -> bool {
    if out.full {
        return false;
    }
    if depth > HARVEST_DEPTH {
        return matches!(
            obj,
            Primitive::Dictionary(_) | Primitive::Stream { .. } | Primitive::Array(_)
        );
    }
    let mut passed_over = false;
    match obj {
        Primitive::Dictionary(d) | Primitive::Stream { info: d, .. } => {
            for (key, val) in d {
                if JS_KEYS.contains(&key.as_str()) {
                    harvest_value(val, false, held, objects, budget, out);
                } else if URI_KEYS.contains(&key.as_str()) {
                    harvest_value(val, true, held, objects, budget, out);
                }
                passed_over |= harvest_inner(val, held, objects, budget, out, depth + 1);
            }
        }
        Primitive::Array(items) => {
            for it in items {
                passed_over |= harvest_inner(it, held, objects, budget, out, depth + 1);
            }
        }
        _ => {}
    }
    passed_over
}

/// Adds the string that the value of a key of active content is, or names, to
/// `out`. An object that a reference names is read only if it is a string: a
/// stream is a member of its own (a script, or an embedded file under `/F`),
/// and a dictionary is harvested as the object it is.
fn harvest_value(
    value: &Primitive,
    uri: bool,
    held: Source,
    objects: &mut Objects<'_>,
    budget: &mut Budget,
    out: &mut Harvest,
) {
    let (mut string, source) = match value {
        Primitive::Reference(_) => {
            // Following a reference parses the object it names, and the bytes
            // are charged once the object being harvested is done. Stop at
            // the room one member has: an array of links to one large object
            // would parse it for each.
            if objects.parsed >= budget.reserve().unwrap_or(0) {
                out.full = true;
                return;
            }
            let Some(found) = objects.follow_string(value) else {
                return;
            };
            found
        }
        _ => match value.as_str() {
            Some(s) => (s.to_vec(), Source::Held),
            None => return,
        },
    };
    source
        .or(held)
        .decrypt(objects.decrypt, Content::String, &mut string);
    out.add(uri, &string, budget);
}

/// The `/N` and `/First` of the stream with dictionary `info`, decoded to
/// `decoded`, if it is an object stream.
fn object_stream_header(
    decoded: &[u8],
    info: &HashMap<String, Primitive>,
    objects: &mut Objects<'_>,
) -> Option<(i64, i64)> {
    let mut number = |key: &str| {
        info.get(key)
            .and_then(|p| objects.follow(p))
            .and_then(|(value, _)| value.as_i64())
    };
    let (count, first) = (number("N")?, number("First")?);
    pdf_objstm::is_object_stream(info, count, first, decoded).then_some((count, first))
}

/// Gives each object inside the object stream `decoded`, of `count` objects
/// from `first`, to the harvest, as an object of the file is given. The stream
/// was decrypted as a whole, so the strings inside are plain. Each object
/// counts as an entry, and the bytes that more than one object parses are
/// charged as the objects of the file are when they are parsed again.
fn harvest_object_stream(
    decoded: &[u8],
    count: i64,
    first: i64,
    objects: &mut Objects<'_>,
    budget: &mut Budget,
    out: &mut Harvest,
) -> Result<(), LimitHit> {
    let left = budget.limits().max_members.saturating_sub(budget.files);
    let mut table = pdf_objstm::table(decoded, count, first, left.saturating_add(1));
    table.sort_by_key(|&(_, offset)| offset);
    let mut parsed_to = 0;
    for (number, offset) in table {
        if out.full {
            break;
        }
        budget.count_entry()?;
        let (object, end, passed_over) = pdf_objstm::object_at(decoded, offset);
        if passed_over {
            out.unparsed.get_or_insert(number);
        }
        budget.charge_reparsed(parsed_to.min(end).saturating_sub(offset) as u64)?;
        parsed_to = parsed_to.max(end);
        if let Some(object) = object {
            harvest_actions(&object, number, Source::Compressed, objects, budget, out);
        }
    }
    Ok(())
}

/// How the strings of an object that [`Objects::follow`] returned are
/// encrypted.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Source {
    /// Not reached through a reference: part of the object that held it.
    Held,
    /// An object of the file, with this number and generation: its strings
    /// are encrypted with the key of that object.
    Object(u32, u32),
    /// An object inside an object stream. The stream is decrypted as a whole,
    /// so the strings inside it are plain.
    Compressed,
}

impl Source {
    /// `self`, or `held` when the object was not reached through a reference.
    pub(crate) fn or(self, held: Source) -> Source {
        match self {
            Source::Held => held,
            found => found,
        }
    }

    /// Decrypts `bytes`, a string or a stream of the object, unless the object
    /// is inside an object stream.
    pub(super) fn decrypt(self, decrypt: Decrypt<'_>, what: Content, bytes: &mut Vec<u8>) {
        if let Source::Object(number, generation) = self {
            decrypt(what, number, generation, bytes);
        }
    }
}

/// The objects of a file: the last definition of each number, and its object
/// streams in file order.
struct Index {
    /// Number to `(generation, offset)`. The last definition wins, as in an
    /// incremental update.
    objects: HashMap<u32, (u32, usize)>,
    streams: Vec<ObjStm>,
}

impl Index {
    fn build(data: &[u8]) -> Self {
        let mut objects = HashMap::new();
        let mut streams = Vec::new();
        let mut lex = Lexer::new(data);
        let mut next = lex.find_next_obj();
        while let Some((number, generation, start)) = next {
            objects.insert(number, (generation, start));
            // An object's dictionary ends before the next definition starts,
            // so that the bytes read for each are the ones it owns.
            let following = lex.find_next_obj();
            let end = following.map_or(data.len(), |(_, _, at)| at);
            let mut head = Lexer::new(&data[..end]);
            head.set_pos(start);
            let Some(info) = parse_stream_head(&mut head) else {
                next = following;
                continue;
            };
            if pdf_objstm::may_be_object_stream(&info) {
                streams.push(ObjStm {
                    number,
                    generation,
                    start,
                    decoded: Vec::new(),
                });
            }
            // The data of a stream is not searched for definitions: text in
            // it is not an object of the file.
            lex.set_pos(head.pos());
            skip_stream_data(&mut lex);
            next = match following {
                Some((_, _, at)) if at > lex.pos() => {
                    lex.set_pos(at);
                    following
                }
                _ => lex.find_next_obj(),
            };
        }
        Index { objects, streams }
    }
}

/// An object inside an object stream.
#[derive(Clone, Copy)]
struct Member {
    /// Its object stream, as numbered in [`Index::streams`].
    stream: usize,
    /// Where it starts in what the stream decodes to.
    offset: usize,
    /// Where the object stream starts in the file, to compare with a
    /// definition outside it: the last in the file wins.
    at: usize,
}

/// The objects of a document, found by number when a stream names one.
pub(crate) struct Objects<'a> {
    data: &'a [u8],
    decrypt: Decrypt<'a>,
    /// The objects of the file, built on the first use.
    index: Option<Index>,
    /// The objects inside the object streams, by number, built on the first
    /// use. Each object stream is decoded once for it.
    members: Option<HashMap<u32, Member>>,
    /// Set while the object streams are read: a reference met then is looked
    /// up in the file only, so that no stream is read while another is.
    reading: bool,
    /// Bytes parsed or decoded to follow references since
    /// [`Self::take_parsed`]. Every stream of a crafted file can name the same
    /// large object, so the caller charges them to its budget.
    parsed: u64,
    /// The most the object streams may decode to, in all, until the caller sets
    /// it again: what the budget has left of the total. A decode takes its
    /// bytes out of it.
    pub(crate) room: u64,
    /// The most one object stream may decode to.
    each: u64,
    /// The most entries the object streams may hold in all.
    pub(crate) entries: u64,
    /// An object stream was not read, for lack of room: what it holds may be
    /// named by references that found nothing.
    unread: bool,
    /// The JBIG2 globals streams read so far, by object number: `None` for
    /// one that could not be read. Several images name the same stream.
    pub(super) globals: HashMap<u32, Option<std::sync::Arc<[u8]>>>,
}

impl<'a> Objects<'a> {
    pub(crate) fn new(data: &'a [u8], decrypt: Decrypt<'a>, each: u64) -> Self {
        Objects {
            data,
            decrypt,
            index: None,
            members: None,
            reading: false,
            parsed: 0,
            room: 0,
            each,
            entries: 0,
            unread: false,
            globals: HashMap::new(),
        }
    }

    /// The bytes parsed to follow references since the last call, and the ones
    /// [`Self::add_parsed`] counted.
    pub(crate) fn take_parsed(&mut self) -> u64 {
        std::mem::take(&mut self.parsed)
    }

    /// Counts `n` bytes made from an object that was followed, to be charged
    /// with the ones parsed.
    pub(crate) fn add_parsed(&mut self, n: u64) {
        self.parsed = self.parsed.saturating_add(n);
    }

    /// The object `p` names, and where it was found when it was reached
    /// through a reference; `p` itself when it is not one. A reference to a
    /// reference is followed, a loop of them not forever. `None`: it names
    /// nothing.
    pub(crate) fn follow(&mut self, p: &Primitive) -> Option<(Primitive, Source)> {
        self.follow_as(p, false)
    }

    /// [`Self::follow`] for a caller that wants a string: the string `p` names,
    /// and where it was found. An object of the file that does not begin as a
    /// string or a reference is not parsed, so naming a stream costs nothing.
    pub(crate) fn follow_string(&mut self, p: &Primitive) -> Option<(Vec<u8>, Source)> {
        match self.follow_as(p, true)? {
            (Primitive::String(s), from) => Some((s, from)),
            _ => None,
        }
    }

    fn follow_as(&mut self, p: &Primitive, string: bool) -> Option<(Primitive, Source)> {
        let mut at = p.clone();
        let mut from = Source::Held;
        for _ in 0..8 {
            let Primitive::Reference(id) = at else {
                return Some((at, from));
            };
            (at, from) = self.object(id, string)?;
        }
        None
    }

    /// The object numbered `id`: the last definition in the file, wherever it
    /// is, in the body of the file or inside an object stream. `string`: the
    /// caller wants a string, so an object of the file that does not begin as a
    /// string or a reference (a number) is not parsed.
    fn object(&mut self, id: u32, string: bool) -> Option<(Primitive, Source)> {
        let data = self.data;
        let index = self.index.get_or_insert_with(|| Index::build(data));
        let top = index.objects.get(&id).copied();
        let packed = self.member(id);
        if let Some(m) = packed
            && top.is_none_or(|(_, start)| start < m.at)
        {
            let decoded = &self.index.as_ref()?.streams[m.stream].decoded;
            let (object, end, _) = pdf_objstm::object_at(decoded, m.offset);
            self.parsed = self
                .parsed
                .saturating_add(end.saturating_sub(m.offset) as u64);
            return Some((object?, Source::Compressed));
        }
        let (r#gen, start) = top?;
        let mut lex = Lexer::new(data);
        lex.set_pos(start);
        if string && !matches!(lex.next_token(), Token::String(_) | Token::Integer(_)) {
            return None;
        }
        lex.set_pos(start);
        let parsed = parse_indirect_object_with(&mut lex, &mut |id| self.length_of(id));
        // An object that does not parse can have run to the end of the file.
        self.parsed = self
            .parsed
            .saturating_add(lex.pos().saturating_sub(start) as u64);
        Some((parsed?.0, Source::Object(id, r#gen)))
    }

    /// The integer that the object `id` of the file is, for the `/Length` of a
    /// stream that names it: the last definition, read as a number only, so
    /// that no stream is parsed to find it.
    fn length_of(&mut self, id: u32) -> Option<u64> {
        let data = self.data;
        let index = self.index.get_or_insert_with(|| Index::build(data));
        let (_, start) = *index.objects.get(&id)?;
        let mut lex = Lexer::new(data);
        lex.set_pos(start);
        let Token::Integer(n) = lex.next_token() else {
            return None;
        };
        // `n g R` is a reference to another object, not a number.
        if let Token::Integer(_) = lex.next_token()
            && lex.next_token() == Token::R
        {
            return None;
        }
        u64::try_from(n).ok()
    }

    /// Where the object `id` is inside an object stream, if it is in one. The
    /// object streams are decoded the first time this is asked.
    fn member(&mut self, id: u32) -> Option<Member> {
        if self.reading || self.index.as_ref()?.streams.is_empty() {
            return None;
        }
        if self.members.is_none() {
            self.read_streams();
        }
        self.members.as_ref()?.get(&id).copied()
    }

    /// Decodes each object stream of the file once and lists the objects
    /// inside. Of several definitions of a number, the last in the file wins.
    fn read_streams(&mut self) {
        self.reading = true;
        let mut members: HashMap<u32, Member> = HashMap::new();
        let streams = self.index.as_ref().map_or(0, |i| i.streams.len());
        // Every object stream of a crafted file can run to the end of it, so
        // the reading stops once it has parsed as much as it may decode. The
        // caller charges what was parsed, and the scan reports the streams
        // left unread.
        let (before, allowed) = (self.parsed, self.room);
        for stream in 0..streams {
            if self.parsed.saturating_sub(before) >= allowed {
                self.unread = true;
                break;
            }
            let Some((at, table)) = self.read_stream(stream) else {
                continue;
            };
            for (number, offset) in table {
                if members.len() as u64 >= self.entries && !members.contains_key(&number) {
                    break;
                }
                members.insert(number, Member { stream, offset, at });
            }
        }
        self.reading = false;
        self.members = Some(members);
    }

    /// Decodes the object stream `i`, keeps what it decodes to, and returns
    /// where it starts in the file and where the objects inside it do. `None`:
    /// it cannot be read or is not an object stream, so no object is found in
    /// it.
    fn read_stream(&mut self, i: usize) -> Option<(usize, Vec<(u32, usize)>)> {
        let stream = self.index.as_ref()?.streams.get(i)?;
        let (number, generation, start) = (stream.number, stream.generation, stream.start);
        let mut lex = Lexer::new(self.data);
        lex.set_pos(start);
        let parsed = parse_indirect_object_with(&mut lex, &mut |id| self.length_of(id));
        self.parsed = self
            .parsed
            .saturating_add(lex.pos().saturating_sub(start) as u64);
        let (Primitive::Stream { info, mut data }, _) = parsed? else {
            return None;
        };
        (self.decrypt)(Content::Stream, number, generation, &mut data);
        let info = resolve_filter_references(info, self);
        let cap = self.room.min(self.each);
        let outcome = apply_filters(&data, &info, cap).ok()?;
        if outcome.truncated {
            // What was decoded before the cut was work done: charged.
            self.add_parsed(cap);
            self.unread = true;
            return None;
        }
        if outcome.decode_error || outcome.unknown_filter {
            return None;
        }
        let decoded = outcome.buf;
        self.room = self.room.saturating_sub(decoded.len() as u64);
        self.add_parsed(decoded.len() as u64);
        let count = self.follow(info.get("N")?)?.0.as_i64()?;
        let first = self.follow(info.get("First")?)?.0.as_i64()?;
        if !pdf_objstm::is_object_stream(&info, count, first, &decoded) {
            return None;
        }
        let table = pdf_objstm::table(&decoded, count, first, self.entries);
        self.index.as_mut()?.streams[i].decoded = decoded;
        Some((start, table))
    }
}

/// `info` with the references in `/Filter` and `/DecodeParms` replaced by the
/// objects they name, which a PDF may use for either. The scan is object by
/// object, so a filter written as `7 0 R` was no filter at all, and the stream
/// was scanned compressed.
pub(crate) fn resolve_filter_references(
    mut info: HashMap<String, Primitive>,
    objects: &mut Objects<'_>,
) -> HashMap<String, Primitive> {
    let mut resolve = |p: &Primitive| -> Option<Primitive> {
        match objects.follow(p)?.0 {
            Primitive::Stream { .. } => None,
            other => Some(other),
        }
    };
    for key in ["Filter", "DecodeParms", "DP"] {
        let Some(value) = info.get(key) else {
            continue;
        };
        let resolved = match value {
            Primitive::Reference(_) => resolve(value),
            Primitive::Array(items)
                if items.iter().any(|i| matches!(i, Primitive::Reference(_))) =>
            {
                Some(Primitive::Array(
                    items
                        .iter()
                        .map(|i| resolve(i).unwrap_or(Primitive::Null))
                        .collect(),
                ))
            }
            _ => continue,
        };
        match resolved {
            Some(v) => {
                info.insert(key.to_string(), v);
            }
            // A reference to nothing: the stream names a filter it does not
            // give. Left as a name no decoder has, so the stream is reported.
            None if key == "Filter" => {
                info.insert(
                    key.to_string(),
                    Primitive::Name("<unresolved filter reference>".to_string()),
                );
            }
            None => {
                info.remove(key);
            }
        }
    }
    info
}

/// What decoding a stream's `/Filter` chain produced.
pub(crate) struct FilterOutcome {
    pub(crate) buf: Vec<u8>,
    /// An output cap was hit: the caller should treat the stream as over budget.
    pub(crate) truncated: bool,
    /// An implemented filter failed and nothing was recovered: the caller
    /// should report the stream undecodable rather than scan an empty buffer
    /// as though its bytes were examined. Distinct from "decoded to empty",
    /// which is a successful decode of an empty stream (legal, e.g. an empty
    /// page-content stream) and must NOT be reported undecodable.
    pub(crate) decode_error: bool,
    /// A filter decoded part of its input and failed on the rest: `buf` holds
    /// what came before the failure.
    pub(crate) part_way: bool,
    /// The chain names a filter that is neither decoded here nor an image
    /// codec: what follows it was not decoded, and `buf` is not the content.
    pub(crate) unknown_filter: bool,
}

/// A zlib stream decoded up to any damage, without its Adler-32 check.
fn salvage_zlib(data: &[u8], cap: u64) -> Salvaged {
    let failed = Salvaged {
        data: Vec::new(),
        over_cap: false,
        undecoded: true,
        cut_short: false,
    };
    match crate::inflate::zlib_body(data) {
        Some(body) => bounded_read_salvage(body, cap, true).unwrap_or(failed),
        None => failed,
    }
}

/// Decode a stream's raw bytes by applying its `/Filter` chain left to right,
/// honouring `/DecodeParms` (a single dict or an array aligned with the
/// filters). FlateDecode runs on the bounded `flate2` reader; the other PDF
/// filters use the pure decoders in [`filters`]. An unknown/unsupported filter
/// (e.g. an image codec like DCTDecode) stops the chain and passes through
/// whatever was decoded so far.
pub(crate) fn apply_filters(
    stream_data: &[u8],
    info: &HashMap<String, Primitive>,
    cap: u64,
) -> Result<FilterOutcome, LimitHit> {
    let names = filter_names(info);
    if names.is_empty() {
        let take = (stream_data.len() as u64).min(cap) as usize;
        return Ok(FilterOutcome {
            buf: stream_data[..take].to_vec(),
            truncated: stream_data.len() as u64 > cap,
            // No decoding involved: raw bytes pass through, nothing to fail.
            decode_error: false,
            part_way: false,
            unknown_filter: false,
        });
    }
    let parms = decode_parms_list(info, names.len());
    let image = matches!(info.get("Subtype"), Some(Primitive::Name(n)) if n == "Image");
    let mut buf = stream_data.to_vec();
    let mut part_way = false;
    let mut unknown_filter = false;
    // Whether an implemented filter failed with nothing recovered. Sticky
    // across the chain: only a successful decode producing content clears the
    // question, and the caller reports `unsupported` solely on
    // empty-output-with-error: a valid empty decode is a scanned empty member,
    // not an undecodable stream.
    let mut decode_error = false;
    for (idx, name) in names.iter().enumerate() {
        let parm = parms.get(idx).copied().flatten();
        let (out, truncated, err) = match name.as_str() {
            "FlateDecode" | "Fl" => {
                // Strict first: a valid-but-empty stream must succeed (the
                // caller emits it as a scanned empty member). Only on strict
                // failure fall back to salvage, and only if salvage ALSO
                // recovers nothing is the stream genuinely unreadable.
                // Salvage still matters: malware content is often in the
                // recoverable prefix, and PDF streams are commonly truncated
                // or patched. A leading-junk retry handles streams whose zlib
                // header is preceded by stray bytes.
                match bounded_read(flate2::read::ZlibDecoder::new(Cursor::new(&buf)), cap) {
                    Ok((out, truncated)) => (out, truncated, false),
                    Err(_) => {
                        let mut s = salvage_zlib(&buf, cap);
                        if s.data.is_empty()
                            && let Some(z) = buf.iter().position(|&b| b == 0x78)
                        {
                            s = salvage_zlib(&buf[z..], cap);
                        }
                        // Empty input decodes vacuously (nothing to fail on);
                        // only non-empty input decoding to nothing is an error.
                        let err = s.data.is_empty() && !buf.is_empty();
                        part_way |= s.undecoded && !s.data.is_empty();
                        (s.data, s.over_cap, err)
                    }
                }
            }
            // The pure decoders report no error channel, so an empty output
            // conservatively counts as a failure, today's behaviour,
            // unchanged. (A valid-but-empty LZW/ASCII85 stream is legal but
            // vanishingly rare in the wild, unlike empty Flate streams.)
            "LZWDecode" | "LZW" => {
                let (out, truncated) = filters::lzw_decode(&buf, early_change(parm), cap);
                let err = out.is_empty() && !buf.is_empty();
                (out, truncated, err)
            }
            "ASCII85Decode" | "A85" => {
                let (out, truncated) = filters::ascii85_decode(&buf, cap);
                let err = out.is_empty() && !buf.is_empty();
                (out, truncated, err)
            }
            "ASCIIHexDecode" | "AHx" => {
                let (out, truncated) = filters::ascii_hex_decode(&buf, cap);
                let err = out.is_empty() && !buf.is_empty();
                (out, truncated, err)
            }
            "RunLengthDecode" | "RL" => {
                let (out, truncated) = filters::run_length_decode(&buf, cap);
                let err = out.is_empty() && !buf.is_empty();
                (out, truncated, err)
            }
            // Unknown/unsupported filter: stop and emit what we have so far
            // (an image codec over raw bytes reads as the raw bytes, same as
            // ClamAV, which matches signatures against the stream content
            // without decoding image codecs either).
            // The identity crypt filter, which every reader passes over:
            // what a `/Crypt` before `/FlateDecode` leaves is still to be
            // inflated. (A named crypt filter is applied with the document's
            // key, in the pass that decrypts streams.)
            "Crypt" => continue,
            // An image codec ends the chain. Any other name is a filter no
            // decoder here has, and what follows it cannot be reached.
            "DCTDecode" | "DCT" | "JPXDecode" | "CCITTFaxDecode" | "CCF" | "JBIG2Decode" => break,
            _ => {
                unknown_filter = true;
                break;
            }
        };
        decode_error |= err;
        if truncated {
            return Ok(FilterOutcome {
                buf: out,
                truncated: true,
                decode_error,
                part_way,
                unknown_filter,
            });
        }
        buf = out;
        // The samples of an image are left predicted for its decoder, which
        // undoes the predictor; any other stream is read as it is written.
        if !image
            && matches!(name.as_str(), "FlateDecode" | "Fl" | "LZWDecode" | "LZW")
            && predictor::undo(&mut buf, parm) == Undone::Unreadable
        {
            unknown_filter = true;
            break;
        }
    }
    let truncated = buf.len() as u64 > cap;
    Ok(FilterOutcome {
        buf,
        truncated,
        decode_error,
        part_way,
        unknown_filter,
    })
}

/// Collect the ordered list of filter names from `/Filter` (a single name or an
/// array of names).
pub(crate) fn filter_names(info: &HashMap<String, Primitive>) -> Vec<String> {
    match info.get("Filter") {
        Some(Primitive::Name(n)) => vec![n.clone()],
        Some(Primitive::Array(arr)) => arr
            .iter()
            .filter_map(|p| match p {
                Primitive::Name(n) => Some(n.clone()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// Map `/DecodeParms` to one optional dict per filter. A single dict applies to
/// the first filter; an array is aligned positionally with the filters (null /
/// non-dict entries yield `None`).
pub(crate) fn decode_parms_list(
    info: &HashMap<String, Primitive>,
    n: usize,
) -> Vec<Option<&HashMap<String, Primitive>>> {
    match info.get("DecodeParms").or_else(|| info.get("DP")) {
        Some(Primitive::Dictionary(d)) => {
            let mut v = vec![None; n];
            if n > 0 {
                v[0] = Some(d);
            }
            v
        }
        Some(Primitive::Array(arr)) => (0..n)
            .map(|i| match arr.get(i) {
                Some(Primitive::Dictionary(d)) => Some(d),
                _ => None,
            })
            .collect(),
        _ => vec![None; n],
    }
}

/// LZW `/EarlyChange`: 0 disables the one-code-early width bump; anything else
/// (including absent) is the PDF default of 1 → true.
fn early_change(parm: Option<&HashMap<String, Primitive>>) -> bool {
    !matches!(
        parm.and_then(|d| d.get("EarlyChange")),
        Some(Primitive::Integer(0))
    )
}

/// Parse the trailer dictionary (after the `trailer` keyword).
#[cfg(feature = "decrypt")]
fn parse_trailer_dict(data: &[u8]) -> Option<HashMap<String, Primitive>> {
    let trailer_pos = data.windows(7).position(|w| w == b"trailer")?;
    let mut lex = Lexer::new(data);
    lex.set_pos(trailer_pos + 7);
    if let Some(Primitive::Dictionary(dict)) = parse_object(&mut lex) {
        Some(dict)
    } else {
        None
    }
}

/// How the streams of a PDF are encrypted, as this crate reads them.
pub(crate) enum Cipher {
    /// No encryption dictionary.
    Plain,
    /// Opens with the empty password or one of the passwords given. The
    /// string is [`Cipher::password`].
    #[cfg(feature = "decrypt")]
    #[cfg_attr(not(feature = "text-pdf"), allow(dead_code))]
    Keyed(Decoder, Box<CryptDict>, String),
    /// Encrypted, and not opened: no password fits, or this build has no
    /// cipher stack.
    Locked,
}

// A build without `decrypt` leaves the buffers alone, so `&mut Vec` reads as
// needless there only.
impl Cipher {
    /// Decrypts a string or a stream of the object `id` as the document's
    /// default filters say; a plain file's are left as they are.
    #[cfg_attr(not(feature = "decrypt"), allow(unused_variables, clippy::ptr_arg))]
    pub(crate) fn decrypt(&self, what: Content, id: u32, r#gen: u32, bytes: &mut Vec<u8>) {
        #[cfg(feature = "decrypt")]
        if let Self::Keyed(dec, ..) = self {
            match what {
                Content::Stream => dec.decrypt_stream(id, r#gen, bytes),
                Content::String => dec.decrypt_string(id, r#gen, bytes),
            }
        }
    }

    /// Decrypts the stream `data` of object `id` as [`decrypt_stream_of`]
    /// does; a plain file's streams are left as they are.
    #[cfg_attr(not(feature = "decrypt"), allow(unused_variables, clippy::ptr_arg))]
    pub(crate) fn decrypt_stream(
        &self,
        info: &HashMap<String, Primitive>,
        id: u32,
        r#gen: u32,
        data: &mut Vec<u8>,
    ) {
        #[cfg(feature = "decrypt")]
        if let Self::Keyed(dec, crypt, _) = self {
            decrypt_stream_of(dec, crypt, info, id, r#gen, data);
        }
    }

    /// The password a reader that tries one password opens the file with: the
    /// one this crate opened it with (empty for a plain file), or, when that
    /// was the owner password of a file of revision 2 to 4, the user password
    /// the file holds, which such a reader does not recover.
    #[cfg_attr(not(feature = "text-pdf"), allow(dead_code))]
    pub(crate) fn password(&self) -> &str {
        #[cfg(feature = "decrypt")]
        if let Self::Keyed(.., password) = self {
            return password;
        }
        ""
    }

    /// Whether the file is encrypted and this crate opened it.
    #[cfg_attr(not(feature = "text-pdf"), allow(dead_code))]
    pub(crate) fn is_keyed(&self) -> bool {
        #[cfg(feature = "decrypt")]
        return matches!(self, Self::Keyed(..));
        #[cfg(not(feature = "decrypt"))]
        false
    }
}

/// The [`Cipher`] of `data`: the empty password is tried first, then each of
/// `passwords`. For a file that reads both ways ([`readings_of`]) it is the
/// decrypted reading's.
#[cfg_attr(not(feature = "text-pdf"), allow(dead_code))]
pub(crate) fn cipher_of(data: &[u8], passwords: &[String]) -> Cipher {
    readings_of(data, passwords).0
}

/// The [`Cipher`] of `data` as [`cipher_of`] says, and whether the file is
/// read as a plain one too. That is so when only the walk by headers finds its
/// encryption dictionary ([`Detected::Hidden`]) and a password opens it; when
/// none does, the file is a plain one only.
#[cfg_attr(not(feature = "decrypt"), allow(unused_variables))]
pub(crate) fn readings_of(data: &[u8], passwords: &[String]) -> (Cipher, bool) {
    #[cfg(not(feature = "decrypt"))]
    return if pdf_has_encrypt(data) {
        (Cipher::Locked, false)
    } else {
        (Cipher::Plain, false)
    };
    #[cfg(feature = "decrypt")]
    {
        let (encrypt_dict, id, hidden) = match detect_encryption(data) {
            Detected::Plain => return (Cipher::Plain, false),
            Detected::Unreadable => return (Cipher::Locked, false),
            Detected::Dict(dict, id) => (dict, id, false),
            Detected::Hidden(dict, id) => (dict, id, true),
        };
        let doc_id = id.or_else(|| find_doc_id(data)).unwrap_or_default();
        let opened = std::iter::once(&b""[..])
            .chain(passwords.iter().map(|pw| pw.as_bytes()))
            .find_map(|pw| {
                let dec = Decoder::from_password(&encrypt_dict, &doc_id, pw).ok()?;
                let reader = password_for_reader(&encrypt_dict, &doc_id, pw);
                // A password that is not text cannot be given to a reader.
                Some((dec, String::from_utf8(reader).unwrap_or_default()))
            });
        match opened {
            Some((dec, password)) => (Cipher::Keyed(dec, encrypt_dict, password), hidden),
            None if hidden => (Cipher::Plain, false),
            None => (Cipher::Locked, false),
        }
    }
}

/// Decrypts the stream `data` of object `id`, whose dictionary is `info`, as
/// the document says that stream is encrypted (ISO 32000-1, the standard
/// security handler and the Crypt filter): a cross-reference stream is not,
/// nor the metadata when `/EncryptMetadata` is false; a stream whose
/// `/Filter` starts with `/Crypt` is as the crypt filter its `/DecodeParms`
/// names says (`/Identity`, the default, is not at all); any other is as the
/// document's `/StmF` says.
#[cfg(feature = "decrypt")]
fn decrypt_stream_of(
    dec: &Decoder,
    crypt: &CryptDict,
    info: &HashMap<String, Primitive>,
    id: u32,
    r#gen: u32,
    data: &mut Vec<u8>,
) {
    let is_type = |t: &str| matches!(info.get("Type"), Some(Primitive::Name(n)) if n == t);
    if is_type("XRef") || (is_type("Metadata") && !crypt.encrypt_metadata) {
        return;
    }
    if filter_names(info).first().is_some_and(|n| n == "Crypt") {
        let named = decode_parms_list(info, 1)
            .first()
            .copied()
            .flatten()
            .and_then(|parms| match parms.get("Name") {
                Some(Primitive::Name(n)) => Some(n.as_str()),
                _ => None,
            })
            .unwrap_or("Identity");
        if named == "Identity" {
            return;
        }
        // A name the document has no filter for is read with its own.
        let method = crypt
            .crypt_filters
            .get(named)
            .map_or(dec.method, |f| f.method);
        dec.decrypt_as(method, id, r#gen, data);
        return;
    }
    dec.decrypt_stream(id, r#gen, data);
}

/// Check if a dictionary looks like a PDF encryption dictionary.
#[cfg(feature = "decrypt")]
fn is_encrypt_dict(dict: &HashMap<String, Primitive>) -> bool {
    dict.get("V").is_some()
        && dict.get("R").is_some()
        && dict.get("O").is_some()
        && dict.get("U").is_some()
}

/// Whether the PDF has an `/Encrypt` entry (no crypto), for the no-`decrypt`
/// build: the bytes `/Encrypt` anywhere, or an object's or a trailer's
/// dictionary with that key as the parser reads it, which a name spelled with
/// `#` escapes is too.
#[cfg(not(feature = "decrypt"))]
fn pdf_has_encrypt(data: &[u8]) -> bool {
    if data.windows(8).any(|w| w == b"/Encrypt") {
        return true;
    }
    let mut lex = Lexer::new(data);
    while let Some((_obj_id, _gen, obj_start)) = lex.find_next_obj() {
        lex.set_pos(obj_start);
        if let Some((Primitive::Dictionary(dict) | Primitive::Stream { info: dict, .. }, _end)) =
            parse_indirect_object_body(&mut lex)
            && dict.contains_key("Encrypt")
        {
            return true;
        }
    }
    let mut from = 0;
    while let Some(at) = memchr::memmem::find(&data[from..], b"trailer") {
        from += at + b"trailer".len();
        let mut lex = Lexer::new(data);
        lex.set_pos(from);
        if let Some(Primitive::Dictionary(dict)) = parse_object(&mut lex)
            && dict.contains_key("Encrypt")
        {
            return true;
        }
    }
    false
}

/// The `/Encrypt` entries of a file's trailers and cross-reference streams.
#[cfg(feature = "decrypt")]
#[derive(Default)]
struct Named {
    /// A trailer or a cross-reference stream dictionary was read: see
    /// [`detect_encryption`].
    readable: bool,
    /// Each `/Encrypt` entry, with the first string of the `/ID` of the
    /// dictionary that has it.
    entries: Vec<(Primitive, Option<Vec<u8>>)>,
}

/// The first string of the `/ID` of a trailer or of a cross-reference stream's
/// dictionary.
#[cfg(feature = "decrypt")]
fn first_id(dict: &HashMap<String, Primitive>) -> Option<Vec<u8>> {
    match dict.get("ID") {
        Some(Primitive::Array(ids)) => match ids.first() {
            Some(Primitive::String(id)) => Some(id.clone()),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(feature = "decrypt")]
impl Named {
    fn add(&mut self, dict: &HashMap<String, Primitive>) {
        self.readable = true;
        if let Some(entry) = dict.get("Encrypt") {
            self.entries.push((entry.clone(), first_id(dict)));
        }
    }

    /// The trailers in `data[from..to]`, the bytes between two objects. One is
    /// read as far as `to` at most, so that a trailer left open in each of many
    /// gaps does not read the rest of the file each time.
    fn trailers_in(&mut self, data: &[u8], from: usize, to: usize) {
        let mut at = from;
        while at < to
            && let Some(i) = memchr::memmem::find(&data[at..to], b"trailer")
        {
            let after = at + i + b"trailer".len();
            let mut lex = Lexer::new(&data[..to]);
            lex.set_pos(after);
            if let Some(Primitive::Dictionary(dict)) = parse_object(&mut lex) {
                self.add(&dict);
            }
            // The next search starts where the reading ended: a trailer
            // that is cut short does not make each later one read the same
            // bytes again.
            at = lex.pos().max(after);
        }
    }
}

/// What one walk over the objects of a file finds for [`detect_encryption`].
#[cfg(feature = "decrypt")]
struct Walked {
    named: Named,
    /// Objects that have the keys of an encryption dictionary: number, start,
    /// and the end of the bytes the object was read from.
    keyed: Vec<(u32, usize, usize)>,
    /// The old search's answer, see [`detect_encryption`].
    searched: Option<CryptDict>,
    /// Whether the last definition of each object number is a dictionary (a
    /// stream is not one).
    dictionaries: HashMap<u32, bool>,
}

/// One walk over the objects of `data`. Each object is read to where it ends,
/// and the walk goes on after that, so what a damaged object takes (a string
/// left open runs to the end of the file) is not seen as objects. With
/// `by_headers` an object is read only up to the next header, which a damaged
/// object cannot take: a reader that finds the objects by their headers, as
/// pdf.js does when it cannot use the cross-reference data, sees them all.
#[cfg(feature = "decrypt")]
fn walk_for_encryption(data: &[u8], by_headers: bool) -> Walked {
    let mut lex = Lexer::new(data);
    let mut named = Named::default();
    let mut keyed = Vec::new();
    let mut searched = None;
    let mut dictionaries = HashMap::new();
    let mut between = 0;
    let mut next = lex.find_next_obj();
    while let Some((number, _gen, start)) = next {
        named.trailers_in(data, between, start);
        let mut limit = data.len();
        let parsed = if by_headers {
            let mut ahead = Lexer::new(data);
            ahead.set_pos(start);
            next = ahead.find_next_obj();
            limit = next.map_or(data.len(), |(_, _, at)| at);
            let mut own = Lexer::new(&data[..limit]);
            own.set_pos(start);
            let parsed = parse_indirect_object_body(&mut own);
            between = own.pos();
            parsed
        } else {
            lex.set_pos(start);
            let parsed = parse_indirect_object_body(&mut lex);
            between = lex.pos();
            next = lex.find_next_obj();
            parsed
        };
        dictionaries.insert(
            number,
            matches!(parsed, Some((Primitive::Dictionary(_), _))),
        );
        let Some((object, _end)) = parsed else {
            continue;
        };
        let (Primitive::Dictionary(dict) | Primitive::Stream { info: dict, .. }) = &object else {
            continue;
        };
        let is_xref = matches!(dict.get("Type"), Some(Primitive::Name(n)) if n == "XRef");
        if is_xref && matches!(object, Primitive::Stream { .. }) {
            named.add(dict);
        }
        let keys = is_encrypt_dict(dict);
        if keys {
            keyed.push((number, start, limit));
        }
        if searched.is_none() {
            searched = match dict.get("Encrypt") {
                Some(Primitive::Dictionary(enc)) => CryptDict::from_primitive(enc),
                _ => None,
            }
            .or_else(|| keys.then(|| CryptDict::from_primitive(dict)).flatten());
        }
    }
    named.trailers_in(data, between, data.len());
    Walked {
        named,
        keyed,
        searched,
        dictionaries,
    }
}

/// What an `/Encrypt` entry names.
#[cfg(feature = "decrypt")]
enum Names {
    /// No dictionary: a missing object, or a value that is not a dictionary.
    Nothing,
    /// A dictionary that does not read as an encryption dictionary.
    Unreadable,
    Dict(Box<CryptDict>),
}

/// What an `/Encrypt` entry names: a direct dictionary, or by a reference the
/// last object of that number that has the keys of an encryption dictionary
/// (`/V`, `/R`, `/O`, `/U`) and reads as one, else the last object of that
/// number if it is a dictionary. `walked` is the walk over the objects, which
/// a reference needs.
#[cfg(feature = "decrypt")]
fn names_of(data: &[u8], walked: Option<&Walked>, entry: &Primitive) -> Names {
    match entry {
        Primitive::Dictionary(dict) => {
            CryptDict::from_primitive(dict).map_or(Names::Unreadable, |d| Names::Dict(Box::new(d)))
        }
        Primitive::Reference(number) => {
            let Some(walked) = walked else {
                return Names::Nothing;
            };
            let read = walked
                .keyed
                .iter()
                .rev()
                .filter(|(n, ..)| n == number)
                .find_map(|&(_, start, limit)| {
                    let mut lex = Lexer::new(&data[..limit]);
                    lex.set_pos(start);
                    match parse_indirect_object_body(&mut lex) {
                        Some((Primitive::Dictionary(d) | Primitive::Stream { info: d, .. }, _)) => {
                            CryptDict::from_primitive(&d)
                        }
                        _ => None,
                    }
                });
            match read {
                Some(dict) => Names::Dict(Box::new(dict)),
                None if walked.dictionaries.get(number) == Some(&true) => Names::Unreadable,
                None => Names::Nothing,
            }
        }
        _ => Names::Nothing,
    }
}

/// How the encryption of a file reads, see [`detect_encryption`].
#[cfg(feature = "decrypt")]
enum Detected {
    Plain,
    /// The file names an encryption dictionary that does not read: it is
    /// encrypted, and not opened.
    Unreadable,
    /// The dictionary, and the first string of the `/ID` of its trailer.
    Dict(Box<CryptDict>, Option<Vec<u8>>),
    /// A dictionary that only the walk by headers found, with its `/ID` as
    /// above. It may be the file's own or that of a PDF held in one of its
    /// streams, so the file is read both ways.
    Hidden(Box<CryptDict>, Option<Vec<u8>>),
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
/// by their headers. When the walk finds the file plain, it is made again
/// reading each object up to the next header ([`walk_for_encryption`]), so a
/// file that has an encryption dictionary the first walk could not see is not
/// read as a plain one only. That walk takes a header wherever it stands, in
/// the text of a stream too, as pdf.js's recovery does, and it does not search
/// for an object that only looks like an encryption dictionary.
///
/// What only that second walk finds is [`Detected::Hidden`], not
/// [`Detected::Dict`]: the dictionary may be the one of a PDF held in a stream
/// of the file, so the file is read as it was found, plain, and decrypted too.
/// A dictionary it finds that does not read as an encryption dictionary leaves
/// the file plain.
#[cfg(feature = "decrypt")]
fn detect_encryption(data: &[u8]) -> Detected {
    let (found, walked) = detect_walking(data, false);
    if walked && matches!(found, Detected::Plain) {
        return match detect_walking(data, true).0 {
            Detected::Dict(dict, id) => Detected::Hidden(dict, id),
            _ => Detected::Plain,
        };
    }
    found
}

/// [`detect_encryption`] with one kind of walk over the objects, and whether
/// the objects were walked.
#[cfg(feature = "decrypt")]
fn detect_walking(data: &[u8], by_headers: bool) -> (Detected, bool) {
    if let Some(trailer) = newest_trailer(data) {
        let Some(entry) = trailer.get("Encrypt") else {
            return (Detected::Plain, false);
        };
        // The objects are walked to find the one a reference names only.
        let walked =
            matches!(entry, Primitive::Reference(_)).then(|| walk_for_encryption(data, by_headers));
        let found = match names_of(data, walked.as_ref(), entry) {
            Names::Nothing => Detected::Plain,
            Names::Unreadable => Detected::Unreadable,
            Names::Dict(dict) => Detected::Dict(dict, first_id(&trailer)),
        };
        return (found, walked.is_some());
    }
    let walked = walk_for_encryption(data, by_headers);
    if walked.named.readable {
        let mut unreadable = false;
        for (entry, id) in &walked.named.entries {
            match names_of(data, Some(&walked), entry) {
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
    // that has no trailer at all in the first walk only: the second one is for
    // what a trailer or a cross-reference stream names.
    if by_headers {
        return (Detected::Plain, true);
    }
    let found = walked.searched.or_else(|| {
        let trailer = parse_trailer_dict(data)?;
        match trailer.get("Encrypt") {
            Some(Primitive::Dictionary(enc)) => CryptDict::from_primitive(enc),
            _ => None,
        }
    });
    let found = found.map_or(Detected::Plain, |dict| Detected::Dict(Box::new(dict), None));
    (found, true)
}

/// Find the document ID from the first /ID array found in any dictionary (objects or trailer).
#[cfg(feature = "decrypt")]
fn find_doc_id(data: &[u8]) -> Option<Vec<u8>> {
    // Check indirect objects
    let mut lex = Lexer::new(data);
    while let Some((_obj_id, _gen, obj_start)) = lex.find_next_obj() {
        lex.set_pos(obj_start);
        if let Some((Primitive::Dictionary(dict) | Primitive::Stream { info: dict, .. }, _end)) =
            parse_indirect_object_body(&mut lex)
            && let Some(Primitive::Array(arr)) = dict.get("ID")
            && let Some(Primitive::String(s)) = arr.first()
        {
            return Some(s.clone());
        }
    }
    // Check the trailer
    if let Some(trailer) = parse_trailer_dict(data)
        && let Some(Primitive::Array(arr)) = trailer.get("ID")
        && let Some(Primitive::String(s)) = arr.first()
    {
        return Some(s.clone());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn obfuscated_name_object_detection() {
        // Gratuitous escapes that spell a *sensitive* keyword → flagged.
        assert!(has_obfuscated_name_object(b"<</#4f#70enAction 2 0 R>>")); // /OpenAction
        assert!(has_obfuscated_name_object(b"/J#61vaScript")); // → JavaScript
        assert!(has_obfuscated_name_object(b"/La#75nch")); // → Launch
        // An incidental escape in an *ordinary* name is benign and must NOT fire
        // (this is the false positive that made it unsafe to run by default).
        assert!(!has_obfuscated_name_object(b"/Ty#70e")); // → Type (not sensitive)
        assert!(!has_obfuscated_name_object(b"/C#31")); // → C1 (a real benign-PDF FP)
        // No escapes, or only legitimate ones → not flagged.
        assert!(!has_obfuscated_name_object(b"/Type/Catalog/OpenAction"));
        assert!(!has_obfuscated_name_object(b"/JavaScript")); // unobfuscated → not flagged
        assert!(!has_obfuscated_name_object(b"/Weird#20Name")); // #20 = space, needs escaping
        assert!(!has_obfuscated_name_object(b"/Paren#28Name")); // #28 = '(', a delimiter
        assert!(!has_obfuscated_name_object(
            b"plain text with # but no name"
        ));
        // A trailing bare `#` must not panic or match.
        assert!(!has_obfuscated_name_object(b"/Name#"));
    }

    /// Minimal ASCII85 encoder (no `z` shorthand) for building chain fixtures.
    fn ascii85_encode(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in data.chunks(4) {
            let mut buf = [0u8; 4];
            buf[..chunk.len()].copy_from_slice(chunk);
            let val = u32::from_be_bytes(buf);
            let mut digits = [0u8; 5];
            let mut v = val;
            for d in digits.iter_mut().rev() {
                *d = (v % 85) as u8;
                v /= 85;
            }
            for &d in digits.iter().take(chunk.len() + 1) {
                out.push(b'!' + d);
            }
        }
        out.extend_from_slice(b"~>");
        out
    }

    fn zlib_compress(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    /// `/Filter [/ASCII85Decode /FlateDecode]` applied left to right recovers the
    /// original: raw = ascii85(flate(original)); ASCII85Decode then FlateDecode.
    #[test]
    fn chained_ascii85_then_flate() {
        let original = b"MALWARETEST chained filter payload \x00\x01\x02 the quick brown fox";
        let raw = ascii85_encode(&zlib_compress(original));

        let mut info: HashMap<String, Primitive> = HashMap::new();
        info.insert(
            "Filter".to_string(),
            Primitive::Array(vec![
                Primitive::Name("ASCII85Decode".to_string()),
                Primitive::Name("FlateDecode".to_string()),
            ]),
        );

        let outcome = apply_filters(&raw, &info, 1 << 20).unwrap();
        assert!(!outcome.truncated);
        assert!(!outcome.decode_error);
        assert_eq!(outcome.buf, original);
    }

    /// A valid-but-empty Flate stream (8 bytes of zlib wrapping zero content
    /// bytes, common as empty page-content) decodes successfully to nothing.
    /// It must surface as a scanned empty member, never as undecodable: the
    /// old emptiness check reported whole benign PDFs `UNSCANNABLE` for this.
    #[test]
    fn empty_flate_stream_is_clean_not_undecodable() {
        let raw = zlib_compress(b"");
        assert!(!raw.is_empty(), "the fixture itself must carry bytes");
        let mut info: HashMap<String, Primitive> = HashMap::new();
        info.insert(
            "Filter".to_string(),
            Primitive::Name("FlateDecode".to_string()),
        );
        let outcome = apply_filters(&raw, &info, 1 << 20).unwrap();
        assert!(!outcome.truncated);
        assert!(!outcome.decode_error);
        assert!(outcome.buf.is_empty());

        // End to end: no `unsupported` member may come out of it.
        let mut pdf = format!(
            "%PDF-1.5\n1 0 obj\n<< /Length {} /Filter /FlateDecode >>\nstream\n",
            raw.len()
        )
        .into_bytes();
        pdf.extend_from_slice(&raw);
        pdf.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF");
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Pdf, &pdf, &mut budget).unwrap();
        assert!(
            entries.iter().all(|e| e.unsupported.is_none()),
            "a valid empty stream must not poison the verdict: {:?}",
            entries.iter().map(|e| &e.name).collect::<Vec<_>>()
        );
    }

    /// A `/Length 0` stream holds only the end of line before `endstream`,
    /// which is not data: an empty stream, not an undecodable one.
    #[test]
    fn the_line_end_before_endstream_is_not_data() {
        let pdf = b"%PDF-1.5\n12 0 obj\r\n<</Filter/FlateDecode/Length 0>>stream\r\n\r\nendstream\r\nendobj\ntrailer\n<< /Root 12 0 R >>\n%%EOF";
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Pdf, pdf, &mut budget).unwrap();
        assert!(
            entries.iter().all(|e| e.unsupported.is_none()),
            "{:?}",
            entries
                .iter()
                .map(|e| (&e.name, e.unsupported))
                .collect::<Vec<_>>()
        );
    }

    /// Garbage behind `/FlateDecode` (no zlib header anywhere for the
    /// leading-junk retry to find) recovers nothing: still `unsupported`, so a
    /// file whose bytes are present but unread never scans as clean.
    #[test]
    fn corrupt_flate_stream_stays_undecodable() {
        // No zlib header anywhere (deliberately no 0x78 byte, so even the
        // leading-junk retry finds nothing to decode).
        let raw = b"\x00\x01\x02\x03not zlib, nothing usable here....";
        let mut info: HashMap<String, Primitive> = HashMap::new();
        info.insert(
            "Filter".to_string(),
            Primitive::Name("FlateDecode".to_string()),
        );
        let outcome = apply_filters(raw, &info, 1 << 20).unwrap();
        assert!(!outcome.truncated);
        assert!(outcome.decode_error);
        assert!(outcome.buf.is_empty());

        let mut pdf = format!(
            "%PDF-1.5\n1 0 obj\n<< /Length {} /Filter /FlateDecode >>\nstream\n",
            raw.len()
        )
        .into_bytes();
        pdf.extend_from_slice(raw);
        pdf.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF");
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Pdf, &pdf, &mut budget).unwrap();
        assert!(
            entries.iter().any(|e| e.unsupported
                == Some("PDF stream could not be decoded; its raw bytes were scanned")
                && e.data == raw),
            "a corrupt stream must stay surfaced, its raw bytes scanned: {:?}",
            entries
                .iter()
                .map(|e| (&e.name, e.unsupported))
                .collect::<Vec<_>>()
        );
    }

    /// A `stream` keyword followed by spaces before its line end, as some
    /// writers emit: the data starts after the line end, and decodes.
    #[test]
    fn spaces_after_the_stream_keyword_are_not_data() {
        let body = b"BT /F1 12 Tf (hidden payload) Tj ET";
        // A zlib stream with an 8 KiB window, header 58 09 as the writer
        // that does this emits: with no 0x78 to restart from, the stream
        // decodes only if its first byte is found.
        let mut enc =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(body).unwrap();
        let mut z = vec![0x58, 0x09];
        z.extend(enc.finish().unwrap());
        let (mut a, mut b) = (1u32, 0u32);
        for &x in body.iter() {
            a = (a + u32::from(x)) % 65521;
            b = (b + a) % 65521;
        }
        z.extend_from_slice(&((b << 16) | a).to_be_bytes());
        assert!(
            !z.contains(&0x78),
            "the test needs a stream with no 0x78 byte"
        );
        let mut pdf = format!(
            "%PDF-1.3\n5 0 obj\r\n<< /Length {} /Filter /FlateDecode >> stream \r\n",
            z.len()
        )
        .into_bytes();
        pdf.extend_from_slice(&z);
        pdf.extend_from_slice(b"\r\nendstream\r\nendobj\r\ntrailer\n<< /Root 5 0 R >>\n%%EOF");
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Pdf, &pdf, &mut budget).unwrap();
        let obj = entries
            .iter()
            .find(|e| e.name == "pdf-obj-5-0")
            .expect("the stream object");
        assert_eq!(obj.unsupported, None);
        assert_eq!(obj.data, body);
    }

    /// A solid-white page image (1 MB of one byte, ratio ~1000:1) is ordinary
    /// scanner content, not a bomb: it must extract as a clean member, not
    /// trip the compression-ratio bomb guard into `LIMITS-EXCEEDED`.
    #[test]
    fn blank_page_image_is_not_a_ratio_bomb() {
        let white = vec![0xffu8; 1_030_656]; // 768x1342 grayscale, all white
        let raw = zlib_compress(&white);
        assert!(
            raw.len() as u64 * 1000 < white.len() as u64,
            "fixture must actually exceed the 1000:1 ratio"
        );
        let mut pdf = format!(
            "%PDF-1.5\n1 0 obj\n<< /Type /XObject /Subtype /Image /Width 768 /Height 1342 /BitsPerComponent 8 /ColorSpace /DeviceGray /Length {} /Filter /FlateDecode >>\nstream\n",
            raw.len()
        )
        .into_bytes();
        pdf.extend_from_slice(&raw);
        pdf.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF");
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Pdf, &pdf, &mut budget).unwrap();
        let img = entries
            .iter()
            .find(|e| e.unsupported.is_none() && e.data == white)
            .expect("the white image must come back as scanned content");
        assert_eq!(img.data.len(), white.len());
    }

    /// `/DecodeParms << /EarlyChange 0 >>` is threaded to the LZW decoder.
    #[test]
    fn early_change_parm_parsed() {
        let mut off: HashMap<String, Primitive> = HashMap::new();
        off.insert("EarlyChange".to_string(), Primitive::Integer(0));
        assert!(!early_change(Some(&off)));

        let mut on: HashMap<String, Primitive> = HashMap::new();
        on.insert("EarlyChange".to_string(), Primitive::Integer(1));
        assert!(early_change(Some(&on)));
        assert!(early_change(None));
    }

    /// An OpenAction JavaScript literal and a URI are harvested into their
    /// synthetic members so signatures match the active content directly.
    #[test]
    fn harvests_javascript_and_uri() {
        let pdf = b"%PDF-1.5\n\
1 0 obj\n<< /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert\\('EICAR-JS'\\)) >> >>\nendobj\n\
2 0 obj\n<< /Type /Annot /Subtype /Link /A << /S /URI /URI (http://evil.example/x) >> >>\nendobj\n\
trailer\n<< /Root 1 0 R >>\n%%EOF";
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Pdf, pdf, &mut budget).unwrap();
        let js = entries
            .iter()
            .find(|e| e.name == "pdf-javascript")
            .expect("js member");
        assert!(
            js.data.windows(9).any(|w| w == b"app.alert"),
            "JS literal harvested: {:?}",
            String::from_utf8_lossy(&js.data)
        );
        let uris = entries
            .iter()
            .find(|e| e.name == "pdf-uris")
            .expect("uri member");
        assert!(
            uris.data.windows(4).any(|w| w == b"http"),
            "URI harvested: {:?}",
            String::from_utf8_lossy(&uris.data)
        );
    }

    /// Deeply nested `/JS` arrays must not blow the harvest recursion (bounded at
    /// depth 32) and a huge harvested value must stay budget-bounded, no panic.
    /// What is past the bound is reported.
    #[test]
    fn deeply_nested_and_large_harvest_no_panic() {
        let mut body = String::from("%PDF-1.5\n1 0 obj\n<< /JS ");
        for _ in 0..500 {
            body.push('[');
        }
        body.push_str("(app.alert)");
        for _ in 0..500 {
            body.push(']');
        }
        body.push_str(" >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF");
        let mut budget = Budget::new(Limits::default());
        let hit = extract(Format::Pdf, &body.as_bytes(), &mut budget).unwrap_err();
        assert!(
            hit.is_corrupt() && hit.reason.contains("PDF object 1"),
            "{hit}"
        );
    }

    /// An object stream is decrypted as a whole, so the strings of the objects
    /// inside it are plain: the harvest and the color space reader must not
    /// decrypt them again.
    #[cfg(feature = "decrypt")]
    #[test]
    fn objects_in_an_object_stream_are_not_decrypted_twice() {
        // RC4, 40 bits, the user password is "test".
        let path = format!(
            "{}/test_data/pdf/rc4_40bit_encrypted.pdf",
            env!("CARGO_MANIFEST_DIR")
        );
        let mut pdf = crate::read_fixture(&path).unwrap();
        let Detected::Dict(encrypt, _) = detect_encryption(&pdf) else {
            panic!("not encrypted");
        };
        let id = find_doc_id(&pdf).unwrap();
        let dec = Decoder::from_password(&encrypt, &id, b"test").unwrap();

        let action = "<< /S /JavaScript /JS (app.alert\\(1\\)) >>\n";
        let space = "[/Indexed /DeviceRGB 0 <ff0000>]\n";
        let header = format!("7 0 8 {} ", action.len());
        let mut stream = zlib_compress(format!("{header}{action}{space}").as_bytes());
        // RC4 is its own inverse.
        dec.decrypt_stream(90, 0, &mut stream);
        pdf.extend_from_slice(
            format!(
                "\n90 0 obj\n<< /Type /ObjStm /N 2 /First {} /Filter /FlateDecode \
                 /Length {} >>\nstream\n",
                header.len(),
                stream.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(&stream);
        pdf.extend_from_slice(
            b"\nendstream\nendobj\n91 0 obj\n<< /Subtype /Image /Width 1 /Height 1 \
              /BitsPerComponent 8 /ColorSpace 8 0 R /Length 1 >>\nstream\n\0\nendstream\nendobj\n",
        );

        let mut budget = Budget::with_passwords(Limits::default(), vec!["test".to_string()]);
        budget.set_rasters(true);
        let entries = extract(Format::Pdf, &pdf, &mut budget).unwrap();
        let js = entries.iter().find(|e| e.name == "pdf-javascript").unwrap();
        assert_eq!(js.data, b"app.alert(1)\n");
        let image = entries.iter().find(|e| e.name == "pdf-obj-91-0").unwrap();
        assert_eq!(
            image.raster.as_ref().map(|r| &r.space),
            Some(&RasterSpace::Indexed {
                base: Box::new(RasterSpace::Rgb),
                hival: 0,
                palette: vec![255, 0, 0],
            })
        );
    }

    /// A string object that a link names is decrypted with its own key, not with
    /// the key of the dictionary that names it.
    #[cfg(feature = "decrypt")]
    #[test]
    fn a_string_object_named_by_an_action_is_decrypted_with_its_own_key() {
        // RC4, 40 bits, the user password is "test".
        let path = format!(
            "{}/test_data/pdf/rc4_40bit_encrypted.pdf",
            env!("CARGO_MANIFEST_DIR")
        );
        let mut pdf = crate::read_fixture(&path).unwrap();
        let Detected::Dict(encrypt, _) = detect_encryption(&pdf) else {
            panic!("not encrypted");
        };
        let id = find_doc_id(&pdf).unwrap();
        let dec = Decoder::from_password(&encrypt, &id, b"test").unwrap();

        let mut link = b"http://evil.example/x".to_vec();
        // RC4 is its own inverse.
        dec.decrypt_stream(92, 0, &mut link);
        let hex: String = link.iter().map(|b| format!("{b:02x}")).collect();
        pdf.extend_from_slice(
            format!("\n92 0 obj\n<{hex}>\nendobj\n93 0 obj\n<< /S /URI /URI 92 0 R >>\nendobj\n")
                .as_bytes(),
        );

        let mut budget = Budget::with_passwords(Limits::default(), vec!["test".to_string()]);
        let entries = extract(Format::Pdf, &pdf, &mut budget).unwrap();
        let uris = entries.iter().find(|e| e.name == "pdf-uris").unwrap();
        assert_eq!(uris.data, b"http://evil.example/x\n");
    }

    /// A document whose streams are AES and whose strings are plain
    /// (`/StrF /Identity`) has its strings read as they are, not decrypted with
    /// the method of `/StmF`.
    #[cfg(feature = "decrypt")]
    #[test]
    fn strings_are_decrypted_with_the_method_of_strf() {
        // The `/Encrypt` dictionary of an AES-128 file that opens with the
        // empty password, but for its `/StrF`.
        let mut pdf = b"%PDF-1.6\n5 0 obj\n<</Filter/Standard/O (".to_vec();
        pdf.extend_from_slice(
            b"\xe4\xa5`\xed\xd7\\b\x9c\xd0\x85\x0fB\x8c\xba\\)\x18\\(\xdc\\\\\xd8[\x1d\\)\xefFm\xb4\x96\xe2O\xf3<\xb0",
        );
        pdf.extend_from_slice(b")/U (");
        pdf.extend_from_slice(b"\xb7c\x87\xea/\xb6\\n\xa9\x0b\xe5O\x81\xc7\xcf\x80I");
        pdf.extend_from_slice(&[0; 16]);
        pdf.extend_from_slice(
            b")/P -300/R 4/EncryptMetadata false/V 4/Length 128/StrF/Identity/StmF/StdCF\
              /CF<</StdCF<</Length 16/AuthEvent/DocOpen/CFM/AESV2>>>>>>\nendobj\n",
        );
        let hex: String = b"http://evil.example/x"
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        pdf.extend_from_slice(
            format!(
                "92 0 obj\n<{hex}>\nendobj\n93 0 obj\n<< /S /URI /URI 92 0 R >>\nendobj\n\
                 trailer\n<< /Root 1 0 R /Encrypt 5 0 R \
                 /ID [<4db41f9bda1583e5463f724dd715f4ee> <4db41f9bda1583e5463f724dd715f4ee>] >>\n\
                 %%EOF\n"
            )
            .as_bytes(),
        );
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Pdf, &pdf, &mut budget).unwrap();
        let uris = entries.iter().find(|e| e.name == "pdf-uris").unwrap();
        assert_eq!(uris.data, b"http://evil.example/x\n");
    }

    /// An object that has the keys of an encryption dictionary.
    #[cfg(feature = "decrypt")]
    const DECOY: &str = "40 0 obj\n<</Filter/Standard/V 1/R 2/O (oooooooooooooooooooooooooooooooo)\
                         /U (uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu)/P -4>>\nendobj\n";

    /// The `/ID` of `rc4_40bit_encrypted.pdf`.
    #[cfg(feature = "decrypt")]
    const RC4_ID: &str = "/ID [ <3561313262376437383561366435353735363962623730643234323261373039> \
                          <3561313262376437383561366435353735363962623730643234323261373039> ]";

    /// The members of `pdf`, read with the empty password.
    #[cfg(feature = "decrypt")]
    fn members_of(pdf: &[u8]) -> Vec<Entry> {
        extract(Format::Pdf, &pdf, &mut Budget::new(Limits::default())).unwrap()
    }

    /// `rc4_40bit_encrypted.pdf` (the user password is "test", its encryption
    /// dictionary is object 5) with a link to a URI added, whose string is
    /// encrypted: the URI the members give, which is cipher text when the file
    /// is not decrypted. `before` goes in after the header line, `end` closes
    /// the file, and without `trailer` the fixture's own trailer is no
    /// trailer.
    #[cfg(feature = "decrypt")]
    fn uri_of_rc4_pdf(before: &str, trailer: bool, end: &str) -> Option<Vec<u8>> {
        let path = format!(
            "{}/test_data/pdf/rc4_40bit_encrypted.pdf",
            env!("CARGO_MANIFEST_DIR")
        );
        let mut pdf = crate::read_fixture(&path).unwrap();
        // `http://evil.example/x` as object 92 of that file encrypts it.
        let hex = "a00bf4562aafe6a2dcfc94241740707f7f310605c0";
        let at = pdf.iter().position(|&b| b == b'\n').unwrap() + 1;
        pdf.splice(at..at, before.bytes());
        if !trailer {
            let at = pdf.windows(7).position(|w| w == b"trailer").unwrap();
            pdf[at..at + 7].copy_from_slice(b"trailXX");
        }
        pdf.extend_from_slice(
            format!(
                "\n92 0 obj\n<{hex}>\nendobj\n93 0 obj\n<< /S /URI /URI 92 0 R >>\nendobj\n{end}"
            )
            .as_bytes(),
        );
        let mut budget = Budget::with_passwords(Limits::default(), vec!["test".to_string()]);
        let entries = extract(Format::Pdf, &pdf, &mut budget).unwrap();
        entries
            .into_iter()
            .find(|e| e.name == "pdf-uris")
            .map(|e| e.data)
    }

    /// A trailer that names no `/Encrypt` makes the file a plain one, whatever
    /// objects it holds: viewers open it, so its members are read.
    #[cfg(feature = "decrypt")]
    #[test]
    fn an_object_that_only_looks_like_an_encryption_dictionary_does_not_encrypt_the_file() {
        let pdf = format!(
            "%PDF-1.5\n1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R >>\nendobj\n\
             2 0 obj\n<< /S /JavaScript /JS (app.alert\\(1\\)) >>\nendobj\n{DECOY}\
             trailer\n<< /Root 1 0 R >>\n%%EOF\n"
        );
        let entries = members_of(pdf.as_bytes());
        assert!(
            entries.iter().all(|e| e.name != "pdf-encrypted"),
            "{entries:?}"
        );
        let js = entries.iter().find(|e| e.name == "pdf-javascript").unwrap();
        assert_eq!(js.data, b"app.alert(1)\n");
    }

    /// The dictionary the trailer names by a reference is the one used, though
    /// an object that looks like one comes first in the file.
    #[cfg(feature = "decrypt")]
    #[test]
    fn the_encryption_dictionary_a_trailer_names_is_the_one_used() {
        let uri = uri_of_rc4_pdf(DECOY, true, "");
        assert_eq!(uri.as_deref(), Some(&b"http://evil.example/x\n"[..]));
    }

    /// The same when the cross-reference stream's dictionary names it.
    #[cfg(feature = "decrypt")]
    #[test]
    fn the_encryption_dictionary_a_cross_reference_stream_names_is_the_one_used() {
        let xref = format!(
            "94 0 obj\n<< /Type /XRef /Size 95 /W [1 1 1] /Root 1 0 R /Encrypt 5 0 R \
             {RC4_ID} /Length 3 >>\nstream\n\0\0\0\nendstream\nendobj\n"
        );
        let uri = uri_of_rc4_pdf(DECOY, false, &xref);
        assert_eq!(uri.as_deref(), Some(&b"http://evil.example/x\n"[..]));
    }

    /// A file with no trailer and no cross-reference stream is searched for
    /// its encryption dictionary, as it was before a trailer was looked for.
    #[cfg(feature = "decrypt")]
    #[test]
    fn a_file_with_no_readable_trailer_is_searched_for_its_encryption_dictionary() {
        let id = format!("94 0 obj\n<< {RC4_ID} >>\nendobj\n");
        let uri = uri_of_rc4_pdf("", false, &id);
        assert_eq!(uri.as_deref(), Some(&b"http://evil.example/x\n"[..]));
    }

    /// The text of a stream is no trailer: a PDF stored in one does not
    /// encrypt the file that holds it.
    #[cfg(feature = "decrypt")]
    #[test]
    fn a_trailer_in_the_text_of_a_stream_does_not_encrypt_the_file() {
        let inner = "trailer\n<< /Encrypt << /Filter /Standard /V 1 /R 2 \
                     /O (oooooooooooooooooooooooooooooooo) \
                     /U (uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu) /P -4 >> >>\n";
        let pdf = format!(
            "%PDF-1.5\n1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R >>\nendobj\n\
             2 0 obj\n<< /S /JavaScript /JS (app.alert\\(1\\)) >>\nendobj\n\
             3 0 obj\n<< /Length {} >>\nstream\n{inner}\nendstream\nendobj\n\
             trailer\n<< /Root 1 0 R >>\n%%EOF\n",
            inner.len()
        );
        let entries = members_of(pdf.as_bytes());
        assert!(
            entries.iter().all(|e| e.name != "pdf-encrypted"),
            "{entries:?}"
        );
        assert!(entries.iter().any(|e| e.name == "pdf-javascript"));
    }

    /// A trailer that names an encryption dictionary that is not the file's.
    #[cfg(feature = "decrypt")]
    const DECOY_TRAILER: &str = "trailer\n<< /Root 1 0 R /Encrypt << /Filter /Standard /V 1 \
                                 /R 2 /O (oooooooooooooooooooooooooooooooo) \
                                 /U (uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu) /P -4 >> >>\n";

    /// A file of `tests/fixtures/pdf`.
    #[cfg(feature = "decrypt")]
    fn fixture(name: &str) -> Vec<u8> {
        let path = format!("{}/tests/fixtures/pdf/{name}", env!("CARGO_MANIFEST_DIR"));
        crate::read_fixture(&path).unwrap()
    }

    /// The first `pdf-javascript` member of `pdf`, read with the empty password:
    /// the decrypted reading's when the file is read both ways.
    #[cfg(feature = "decrypt")]
    fn script_of(pdf: &[u8]) -> Option<String> {
        members_of(pdf)
            .iter()
            .find(|e| e.name == "pdf-javascript")
            .map(|e| String::from_utf8_lossy(&e.data).into_owned())
    }

    /// The script of the encrypted fixtures, in the clear.
    #[cfg(feature = "decrypt")]
    const FIXTURE_SCRIPT: &str = "app.alert('exav-js-marker');\n";

    /// A PDF of the objects `objects` (number and text), with a cross-reference
    /// table and a trailer that has `trailer` besides its `/Root`.
    #[cfg(feature = "decrypt")]
    fn pdf_of(objects: &[(u32, &str)], trailer: &str) -> Vec<u8> {
        let mut pdf = b"%PDF-1.5\n".to_vec();
        let mut at = Vec::new();
        for (number, text) in objects {
            at.push((*number, pdf.len()));
            pdf.extend_from_slice(format!("{number} 0 obj\n{text}\nendobj\n").as_bytes());
        }
        let size = objects.iter().map(|(n, _)| n + 1).max().unwrap_or(1);
        let mut table = format!("xref\n0 {size}\n0000000000 65535 f \n");
        for number in 1..size {
            match at.iter().find(|(n, _)| *n == number) {
                Some((_, offset)) => table += &format!("{offset:010} 00000 n \n"),
                None => table += "0000000000 65535 f \n",
            }
        }
        let start = pdf.len();
        pdf.extend_from_slice(
            format!(
                "{table}trailer\n<< /Size {size} /Root 1 0 R {trailer} >>\nstartxref\n{start}\n%%EOF\n"
            )
            .as_bytes(),
        );
        pdf
    }

    /// The objects of [`plain_pdf`]: a script an open action runs.
    #[cfg(feature = "decrypt")]
    const SCRIPT_OBJECTS: [(u32, &str); 2] = [
        (1, "<< /Type /Catalog /OpenAction 2 0 R >>"),
        (2, "<< /S /JavaScript /JS (app.alert\\(1\\)) >>"),
    ];

    /// A plain PDF with a script and a cross-reference table.
    #[cfg(feature = "decrypt")]
    fn plain_pdf() -> Vec<u8> {
        pdf_of(&SCRIPT_OBJECTS, "")
    }

    /// `base` with an update appended: an object, a table for it and a trailer
    /// that copies the one of `base`, without its `/Encrypt` entry unless
    /// `keep_encrypt`, and names its table as `/Prev`.
    #[cfg(feature = "decrypt")]
    fn updated(base: &[u8], keep_encrypt: bool) -> Vec<u8> {
        let last = |needle: &[u8]| base.windows(needle.len()).rposition(|w| w == needle);
        let trailer = last(b"trailer").unwrap() + b"trailer".len();
        let startxref = last(b"startxref").unwrap();
        let dict = String::from_utf8_lossy(&base[trailer..startxref]).into_owned();
        let dict = dict.trim().trim_end_matches(">>");
        let dict = if keep_encrypt {
            dict.to_string()
        } else {
            dict.replace("/Encrypt 5 0 R", "")
        };
        let prev = String::from_utf8_lossy(&base[startxref + b"startxref".len()..])
            .split_whitespace()
            .next()
            .unwrap()
            .to_string();
        let mut pdf = base.to_vec();
        pdf.extend_from_slice(b"\n90 0 obj\n<< /Type /Marker >>\nendobj\n");
        let table = pdf.len();
        pdf.extend_from_slice(
            format!(
                "xref\n0 1\n0000000000 65535 f \n90 1\n{:010} 00000 n \n\
                 trailer\n{dict} /Prev {prev} >>\nstartxref\n{table}\n%%EOF\n",
                base.len() + 1
            )
            .as_bytes(),
        );
        pdf
    }

    /// The trailer that opens a file is the one its last `startxref` names: a
    /// trailer text after the last `%%EOF` is not one, and a plain file with
    /// one is not encrypted. pdf.js opens it as a plain file.
    #[cfg(feature = "decrypt")]
    #[test]
    fn a_trailer_after_the_last_eof_does_not_encrypt_the_file() {
        let mut pdf = plain_pdf();
        pdf.extend_from_slice(DECOY_TRAILER.as_bytes());
        assert_eq!(script_of(&pdf).as_deref(), Some("app.alert(1)\n"));
    }

    /// The same before the header of an updated encrypted file, where the
    /// offsets count from the header: the newest trailer is the update's.
    #[cfg(feature = "decrypt")]
    #[test]
    fn an_updated_file_is_decrypted_by_the_trailer_of_its_update() {
        let pdf = [
            DECOY_TRAILER.as_bytes(),
            &updated(&fixture("qpdf_actions_aes128.pdf"), true),
        ]
        .concat();
        assert_eq!(script_of(&pdf).as_deref(), Some(FIXTURE_SCRIPT));
    }

    /// An update whose trailer has no `/Encrypt` makes the file a plain one, as
    /// pdf.js reads it: what an older trailer names does not count.
    #[cfg(feature = "decrypt")]
    #[test]
    fn the_newest_trailer_decides_when_it_does_not_name_the_encryption() {
        let pdf = updated(&fixture("qpdf_actions_aes128.pdf"), false);
        let script = script_of(&pdf).unwrap();
        assert!(!script.contains("exav-js-marker"), "{script:?}");
        assert!(members_of(&pdf).iter().all(|e| e.name != "pdf-encrypted"));
    }

    /// A linearized file has `/Encrypt` in its first-page trailer and none in
    /// the one at the end. pdf.js opens it at the first page whatever its last
    /// `startxref` says, as long as `/L` is the length of the file.
    #[cfg(feature = "decrypt")]
    #[test]
    fn a_linearized_file_is_decrypted_by_its_first_page_trailer() {
        let pdf = fixture("qpdf_linearized_objstm_aes128.pdf");
        assert_eq!(script_of(&pdf).as_deref(), Some(FIXTURE_SCRIPT));
        let pdf = fixture("qpdf_linearized_aes128.pdf");
        assert_eq!(script_of(&pdf).as_deref(), Some(FIXTURE_SCRIPT));
        let end = b"startxref\n216\n%%EOF\n";
        assert!(pdf.ends_with(end));
        let main = pdf.windows(6).rposition(|w| w == b"\nxref\n").unwrap() + 1;
        let mut pdf = pdf[..pdf.len() - end.len()].to_vec();
        pdf.extend_from_slice(format!("startxref\n{main}\n%%EOF").as_bytes());
        assert_eq!(pdf.len(), 1646);
        assert_eq!(script_of(&pdf).as_deref(), Some(FIXTURE_SCRIPT));
    }

    /// A file whose `startxref` names nothing is searched for its trailers, as
    /// pdf.js recovers: an encrypted file is decrypted, and a plain one with a
    /// trailer that names an encryption dictionary is encrypted by it.
    #[cfg(feature = "decrypt")]
    #[test]
    fn a_file_whose_startxref_names_nothing_is_searched_for_its_trailers() {
        let mut pdf = fixture("qpdf_actions_aes128.pdf");
        let at = pdf.windows(9).rposition(|w| w == b"startxref").unwrap();
        pdf.splice(at + 10.., *b"xyz\n%%EOF\n");
        assert_eq!(script_of(&pdf).as_deref(), Some(FIXTURE_SCRIPT));

        let mut pdf = plain_pdf();
        let at = pdf.windows(9).rposition(|w| w == b"startxref").unwrap();
        pdf.splice(at + 10.., *b"xyz\n%%EOF\n");
        pdf.extend_from_slice(DECOY_TRAILER.as_bytes());
        assert!(members_of(&pdf).iter().any(|e| e.name == "pdf-encrypted"));
    }

    /// The script of `qpdf_xref_stream_aes128.pdf`, in the clear.
    #[cfg(feature = "decrypt")]
    const XREF_STREAM_SCRIPT: &str = "app.alert('js-marker');\n";

    /// `qpdf_xref_stream_aes128.pdf` with the `t` of the `endstream` of object 7
    /// cut: its stream takes the objects after it, the encryption dictionary
    /// (object 8) and the cross-reference stream among them.
    #[cfg(feature = "decrypt")]
    fn xref_stream_pdf_with_an_open_stream() -> Vec<u8> {
        let mut pdf = fixture("qpdf_xref_stream_aes128.pdf");
        let object = pdf.windows(7).position(|w| w == b"7 0 obj").unwrap();
        let end = pdf[object..]
            .windows(9)
            .position(|w| w == b"endstream")
            .unwrap();
        pdf[object + end + 3] = b'(';
        pdf
    }

    /// A string or a stream left open by damage takes the objects after it, so
    /// the encryption dictionary is not seen among them. pdf.js reads the
    /// objects by the offsets of the cross-reference data, finds the dictionary
    /// and decrypts the file: the file is read decrypted too, and those members
    /// are not cipher text.
    #[cfg(feature = "decrypt")]
    #[test]
    fn an_object_left_open_does_not_hide_the_encryption_dictionary() {
        let pdf = xref_stream_pdf_with_an_open_stream();
        assert_eq!(script_of(&pdf).as_deref(), Some(XREF_STREAM_SCRIPT));
        let members = members_of(&pdf);
        assert!(
            members
                .iter()
                .any(|e| e.name == "pdf-obj-7-0" && e.data.starts_with(b"BT (PAGE-MARKER-ONE)")),
            "{members:?}"
        );

        // The last object before the dictionary of a file with a table: a
        // string with no end.
        let mut pdf = fixture("qpdf_actions_aes128.pdf");
        let at = pdf
            .windows(15)
            .position(|w| w == b"/Type /Annot >>")
            .unwrap();
        pdf[at + 13] = b'(';
        assert_eq!(script_of(&pdf).as_deref(), Some(FIXTURE_SCRIPT));
    }

    /// The same when the file has no readable trailer: the objects are found by
    /// their headers, and the `/ID` is the one of the cross-reference stream
    /// that names the dictionary.
    #[cfg(feature = "decrypt")]
    #[test]
    fn an_object_left_open_does_not_hide_the_encryption_of_a_file_with_no_trailer() {
        let mut pdf = xref_stream_pdf_with_an_open_stream();
        let at = pdf.windows(9).rposition(|w| w == b"startxref").unwrap();
        pdf.splice(at + 10.., *b"xyz\n%%EOF\n");
        assert_eq!(script_of(&pdf).as_deref(), Some(XREF_STREAM_SCRIPT));
    }

    /// A trailer left open in each of many gaps between objects is read as far
    /// as the next object, not to the end of the file each time.
    #[cfg(feature = "decrypt")]
    #[test]
    #[cfg_attr(target_family = "wasm", ignore = "needs a thread")]
    fn a_trailer_left_open_in_each_gap_is_not_read_to_the_end_each_time() {
        let mut pdf = b"%PDF-1.5\n".to_vec();
        for _ in 0..40_000 {
            pdf.extend_from_slice(b"1 0 obj\n<< /A 1 >>\nendobj\ntrailer\n<< /B (\n");
        }
        let at = pdf.len();
        pdf.extend_from_slice(
            format!(
                "xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Root 1 0 R /Encrypt 5 0 R >>\n\
                 startxref\n{at}\n%%EOF\n"
            )
            .as_bytes(),
        );
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(matches!(detect_encryption(&pdf), Detected::Plain));
        });
        let plain = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("did not return within 10 s");
        assert!(plain);
    }

    /// The second walk finds what a trailer or a cross-reference stream names,
    /// not an object that only looks like an encryption dictionary: one that an
    /// open string hides from the first walk does not encrypt a file that has
    /// no trailer.
    #[cfg(feature = "decrypt")]
    #[test]
    fn an_object_that_looks_like_an_encryption_dictionary_is_not_searched_for_by_headers() {
        let pdf = format!(
            "%PDF-1.5\n1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R >>\nendobj\n\
             2 0 obj\n<< /S /JavaScript /JS (app.alert\\(1\\)) >>\nendobj\n\
             3 0 obj\n<< /A (\n{DECOY}"
        );
        assert_eq!(script_of(pdf.as_bytes()).as_deref(), Some("app.alert(1)\n"));
    }

    /// The script of the plain files [`outer_holding`] makes.
    #[cfg(feature = "decrypt")]
    const OUTER_SCRIPT: &str = "app.alert('outer-marker');";

    /// A plain PDF whose object 5 is a stream holding `inner`, uncompressed.
    /// Its script is a string of object 4, or the stream 6 that object names.
    /// The cross-reference table and trailer are left out without `trailer`,
    /// and `startxref` is right only with `startxref_ok`.
    #[cfg(feature = "decrypt")]
    fn outer_holding(
        inner: &[u8],
        startxref_ok: bool,
        trailer: bool,
        script_in_stream: bool,
    ) -> Vec<u8> {
        let mut pdf = b"%PDF-1.7\n".to_vec();
        let mut at = Vec::new();
        let mut object = |pdf: &mut Vec<u8>, number: usize, body: &[u8]| {
            at.push((number, pdf.len()));
            pdf.extend_from_slice(format!("{number} 0 obj\n").as_bytes());
            pdf.extend_from_slice(body);
            pdf.extend_from_slice(b"\nendobj\n");
        };
        object(
            &mut pdf,
            1,
            b"<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>",
        );
        object(&mut pdf, 2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
        object(
            &mut pdf,
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
        );
        let stream = |dict: &str, data: &[u8]| {
            let mut body = format!("<< {dict} /Length {} >>\nstream\n", data.len()).into_bytes();
            body.extend_from_slice(data);
            body.extend_from_slice(b"\nendstream");
            body
        };
        if script_in_stream {
            object(&mut pdf, 4, b"<< /S /JavaScript /JS 6 0 R >>");
            object(&mut pdf, 6, &stream("", OUTER_SCRIPT.as_bytes()));
        } else {
            object(
                &mut pdf,
                4,
                b"<< /S /JavaScript /JS (app.alert\\('outer-marker'\\);) >>",
            );
        }
        object(&mut pdf, 5, &stream("/Type /EmbeddedFile", inner));
        if trailer {
            let start = pdf.len();
            let size = 7;
            let mut table = format!("xref\n0 {size}\n0000000000 65535 f \n");
            for number in 1..size {
                match at.iter().find(|(n, _)| *n == number) {
                    Some((_, offset)) => table += &format!("{offset:010} 00000 n \n"),
                    None => table += "0000000000 65535 f \n",
                }
            }
            let named = if startxref_ok { start } else { start + 7777 };
            pdf.extend_from_slice(
                format!(
                    "{table}trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{named}\n%%EOF\n"
                )
                .as_bytes(),
            );
        }
        pdf
    }

    /// The layouts of [`outer_holding`] with a wrong `startxref`: whether the
    /// file has a trailer, and whether its script is in a stream.
    #[cfg(feature = "decrypt")]
    const DAMAGED_LAYOUTS: [(bool, bool); 4] =
        [(false, false), (false, true), (true, false), (true, true)];

    /// Whether the members hold the outer file's script, whichever way it is
    /// written, and the inner file whole.
    #[cfg(feature = "decrypt")]
    fn holds_both(members: &[Entry], inner: &[u8], script_in_stream: bool) -> (bool, bool) {
        let script = members.iter().any(|e| {
            if script_in_stream {
                e.name == "pdf-obj-6-0" && e.data == OUTER_SCRIPT.as_bytes()
            } else {
                e.name == "pdf-javascript" && e.data == format!("{OUTER_SCRIPT}\n").as_bytes()
            }
        });
        let held = members
            .iter()
            .any(|e| e.name == "pdf-obj-5-0" && e.data == inner);
        (script, held)
    }

    /// A plain file with no readable trailer that holds an encrypted PDF in a
    /// stream is read both ways when the walk by headers finds the held file's
    /// encryption: its own script is a member, and so is the held file, whose
    /// script is its own.
    #[cfg(feature = "decrypt")]
    #[test]
    fn a_file_whose_encryption_only_the_walk_by_headers_finds_is_read_both_ways() {
        let inner = fixture("qpdf_actions_aes128.pdf");
        for (trailer, script_in_stream) in DAMAGED_LAYOUTS {
            let pdf = outer_holding(&inner, false, trailer, script_in_stream);
            let layout = format!("trailer {trailer}, script in stream {script_in_stream}");
            let (cipher, plain_too) = readings_of(&pdf, &[]);
            assert!(cipher.is_keyed() && plain_too, "{layout}");
            let members = members_of(&pdf);
            let (script, held) = holds_both(&members, &inner, script_in_stream);
            assert!(script, "{layout}: {members:?}");
            assert!(held, "{layout}: {members:?}");
            let member = members.iter().find(|e| e.data == inner).unwrap();
            assert_eq!(script_of(&member.data).as_deref(), Some(FIXTURE_SCRIPT));
            assert!(
                members.iter().all(|e| e.name != "pdf-encrypted"),
                "{layout}"
            );
        }
    }

    /// With a `startxref` that is right the trailer names no encryption, so
    /// the file is read once, plain, and the objects are not even walked for
    /// the encryption.
    #[cfg(feature = "decrypt")]
    #[test]
    fn a_plain_file_with_a_readable_trailer_is_read_once() {
        let inner = fixture("qpdf_actions_aes128.pdf");
        for script_in_stream in [false, true] {
            let pdf = outer_holding(&inner, true, true, script_in_stream);
            assert!(!detect_walking(&pdf, false).1);
            assert!(matches!(detect_encryption(&pdf), Detected::Plain));
            let (cipher, plain_too) = readings_of(&pdf, &[]);
            assert!(matches!(cipher, Cipher::Plain) && !plain_too);
            let members = members_of(&pdf);
            assert_eq!(holds_both(&members, &inner, script_in_stream), (true, true));
            let names: std::collections::HashSet<_> = members.iter().map(|e| &e.name).collect();
            assert_eq!(names.len(), members.len(), "{members:?}");
        }
        let pdf = plain_pdf();
        assert!(!detect_walking(&pdf, false).1);
        assert_eq!(members_of(&pdf).len(), 1);
    }

    /// An encrypted file whose first walk finds the dictionary is read once,
    /// decrypted only: no member is there twice, and none is plain cipher text.
    #[cfg(feature = "decrypt")]
    #[test]
    fn an_encrypted_file_is_read_once() {
        for name in ["qpdf_actions_aes128.pdf", "qpdf_xref_stream_aes128.pdf"] {
            let pdf = fixture(name);
            assert!(
                matches!(detect_encryption(&pdf), Detected::Dict(..)),
                "{name}"
            );
            let (cipher, plain_too) = readings_of(&pdf, &[]);
            assert!(cipher.is_keyed() && !plain_too, "{name}");
            let members = members_of(&pdf);
            let scripts = members.iter().filter(|e| e.name == "pdf-javascript");
            assert_eq!(scripts.count(), 1, "{name}");
            let mut once = std::collections::HashSet::new();
            for e in &members {
                assert!(once.insert((&e.name, &e.data)), "{name}: {}", e.name);
            }
        }
    }

    /// A cross-reference stream is not encrypted, so the second reading of a
    /// file read both ways has the same member for it as the first: it is
    /// emitted once, and the streams that decryption changes are in both
    /// readings.
    #[cfg(feature = "decrypt")]
    #[test]
    fn a_member_that_decryption_leaves_as_it_is_is_emitted_once() {
        let pdf = xref_stream_pdf_with_an_open_stream();
        let (cipher, plain_too) = readings_of(&pdf, &[]);
        assert!(cipher.is_keyed() && plain_too);
        let members = members_of(&pdf);
        let named = |name: &str| members.iter().filter(|e| e.name == name).count();
        assert_eq!(named("pdf-obj-9-0"), 1, "{members:?}");
        assert_eq!(named("pdf-obj-7-0"), 2, "{members:?}");
        assert!(
            members
                .iter()
                .any(|e| e.name == "pdf-obj-7-0" && e.data.starts_with(b"BT (PAGE-MARKER-ONE)"))
        );
    }

    /// A script or a target list the first reading has is not emitted again
    /// by the second: here the strings are not encrypted (`/StrF /Identity`).
    #[cfg(feature = "decrypt")]
    #[test]
    fn a_target_list_the_first_reading_has_is_emitted_once() {
        let mut pdf = b"%PDF-1.6\n4 0 obj\n(\nendobj\n5 0 obj\n<</Filter/Standard/O (".to_vec();
        pdf.extend_from_slice(
            b"\xe4\xa5`\xed\xd7\\b\x9c\xd0\x85\x0fB\x8c\xba\\)\x18\\(\xdc\\\\\xd8[\x1d\\)\xefFm\xb4\x96\xe2O\xf3<\xb0",
        );
        pdf.extend_from_slice(b")/U (");
        pdf.extend_from_slice(b"\xb7c\x87\xea/\xb6\\n\xa9\x0b\xe5O\x81\xc7\xcf\x80I");
        pdf.extend_from_slice(&[0; 16]);
        pdf.extend_from_slice(
            b")/P -300/R 4/EncryptMetadata false/V 4/Length 128/StrF/Identity/StmF/StdCF\
              /CF<</StdCF<</Length 16/AuthEvent/DocOpen/CFM/AESV2>>>>>>\nendobj\n",
        );
        let hex: String = b"http://evil.example/x"
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        pdf.extend_from_slice(
            format!(
                "92 0 obj\n<{hex}>\nendobj\n93 0 obj\n<< /S /URI /URI 92 0 R >>\nendobj\n\
                 trailer\n<< /Root 1 0 R /Encrypt 5 0 R \
                 /ID [<4db41f9bda1583e5463f724dd715f4ee> <4db41f9bda1583e5463f724dd715f4ee>] >>\n\
                 %%EOF\n"
            )
            .as_bytes(),
        );
        assert!(readings_of(&pdf, &[]).1);
        let members = members_of(&pdf);
        let uris: Vec<_> = members.iter().filter(|e| e.name == "pdf-uris").collect();
        assert_eq!(uris.len(), 1, "{members:?}");
        assert_eq!(uris[0].data, b"http://evil.example/x\n");
    }

    /// The held file's text for [`no_password_opens_the_encryption_the_walk_by_headers_finds`]:
    /// a trailer that names an encryption dictionary which no password opens.
    #[cfg(feature = "decrypt")]
    fn held_with_a_dictionary_no_password_opens(dictionary: &str) -> Vec<u8> {
        format!(
            "%PDF-1.5\n9 0 obj\n{dictionary}\nendobj\ntrailer\n<< /Root 1 0 R /Encrypt 9 0 R >>\n"
        )
        .into_bytes()
    }

    /// A dictionary that the walk by headers finds and no password opens (or
    /// that does not read as one) leaves the file plain: read once, and not
    /// reported as encrypted on that account.
    #[cfg(feature = "decrypt")]
    #[test]
    fn no_password_opens_the_encryption_the_walk_by_headers_finds() {
        let locked = "<< /Filter /Standard /V 1 /R 2 /O (oooooooooooooooooooooooooooooooo) \
                      /U (uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu) /P -4 >>";
        for (dictionary, found) in [(locked, true), (DAMAGED_DICT, false)] {
            let inner = held_with_a_dictionary_no_password_opens(dictionary);
            for (trailer, script_in_stream) in DAMAGED_LAYOUTS {
                let pdf = outer_holding(&inner, false, trailer, script_in_stream);
                let layout = format!("{dictionary} {trailer} {script_in_stream}");
                assert_eq!(
                    matches!(detect_encryption(&pdf), Detected::Hidden(..)),
                    found,
                    "{layout}"
                );
                let (cipher, plain_too) = readings_of(&pdf, &[]);
                assert!(matches!(cipher, Cipher::Plain) && !plain_too, "{layout}");
                let members = members_of(&pdf);
                assert_eq!(
                    holds_both(&members, &inner, script_in_stream),
                    (true, true),
                    "{layout}: {members:?}"
                );
                assert!(
                    members.iter().all(|e| e.name != "pdf-encrypted"),
                    "{layout}"
                );
                let names: std::collections::HashSet<_> = members.iter().map(|e| &e.name).collect();
                assert_eq!(names.len(), members.len(), "{layout}: {members:?}");
            }
        }
    }

    /// Both readings are charged to one budget: a limit of the members that the
    /// second reading reaches ends the extraction as any other, after the
    /// members of the first were seen.
    #[cfg(feature = "decrypt")]
    #[test]
    fn a_limit_reached_in_the_second_reading_is_reported() {
        let inner = fixture("qpdf_actions_aes128.pdf");
        let pdf = outer_holding(&inner, false, true, false);
        let run = |max_members: u64| {
            let limits = Limits {
                max_members,
                ..Limits::default()
            };
            let mut seen = Vec::new();
            let end = extract_pdf(&pdf, &mut Budget::new(limits), &mut |e, _| {
                seen.push(e.name);
                None
            });
            (end.map(|_| ()), seen)
        };
        let (end, seen) = run(1000);
        assert!(end.is_ok());
        let first = seen.iter().filter(|n| *n == "pdf-obj-5-0").count();
        assert_eq!(first, 2, "{seen:?}");
        // Each reading counts the file's five objects: seven fit the first only.
        let (end, seen) = run(7);
        assert!(end.is_err(), "{seen:?}");
        assert!(seen.iter().any(|n| n == "pdf-obj-5-0"), "{seen:?}");
        assert!(seen.iter().any(|n| n == "pdf-javascript"), "{seen:?}");
    }

    /// An encryption dictionary that names its filter and its owner entry and
    /// has none of `/V`, `/R` and `/U`.
    #[cfg(feature = "decrypt")]
    const DAMAGED_DICT: &str = "<< /Filter /Standard /O (oooooooooooooooooooooooooooooooo) >>";

    /// An `/Encrypt` entry that names a missing object or a value that is not
    /// a dictionary leaves the file plain: pdf.js takes it for a file with no
    /// encryption and shows it.
    #[cfg(feature = "decrypt")]
    #[test]
    fn an_encrypt_entry_that_names_no_dictionary_leaves_the_file_plain() {
        for (entry, extra) in [
            ("/Encrypt 99 0 R", None),
            ("/Encrypt 7 0 R", Some((7, "42"))),
            ("/Encrypt 7 0 R", Some((7, "[ 1 2 ]"))),
            ("/Encrypt 5", None),
        ] {
            let mut objects = SCRIPT_OBJECTS.to_vec();
            objects.extend(extra);
            let pdf = pdf_of(&objects, entry);
            assert_eq!(
                script_of(&pdf).as_deref(),
                Some("app.alert(1)\n"),
                "{entry} {extra:?}"
            );
            assert!(members_of(&pdf).iter().all(|e| e.name != "pdf-encrypted"));
        }
    }

    /// An `/Encrypt` entry that names a dictionary that does not read as an
    /// encryption dictionary, directly or by a reference, makes the file an
    /// encrypted one that is not opened: pdf.js refuses to open it, and what it
    /// holds may be cipher text.
    #[cfg(feature = "decrypt")]
    #[test]
    fn an_encrypt_entry_that_names_a_damaged_dictionary_is_not_a_plain_file() {
        let mut objects = SCRIPT_OBJECTS.to_vec();
        objects.push((5, DAMAGED_DICT));
        for (entry, objects) in [
            ("/Encrypt 5 0 R".to_string(), objects),
            (format!("/Encrypt {DAMAGED_DICT}"), SCRIPT_OBJECTS.to_vec()),
        ] {
            let members = members_of(&pdf_of(&objects, &entry));
            assert!(members.iter().any(|e| e.name == "pdf-encrypted"), "{entry}");
            assert!(
                members.iter().all(|e| e.name != "pdf-javascript"),
                "{entry}"
            );
        }
    }

    /// A PDF with no active content emits no JS/URI members (no false members).
    #[test]
    fn no_actions_no_members() {
        let pdf =
            b"%PDF-1.5\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF";
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Pdf, pdf, &mut budget).unwrap();
        assert!(
            entries
                .iter()
                .all(|e| e.name != "pdf-javascript" && e.name != "pdf-uris")
        );
    }
}

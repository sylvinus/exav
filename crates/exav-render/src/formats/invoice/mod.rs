//! Electronic invoices as the data of a page: OASIS UBL 2 `Invoice`,
//! `CreditNote`, `SelfBilledInvoice`, `SelfBilledCreditNote` and
//! `FreightInvoice`, UN/CEFACT Cross Industry Invoice (the two syntaxes of
//! EN 16931, XRechnung and Factur-X among them), ZUGFeRD 1.0 and the Italian
//! FatturaPA.
//!
//! Every value is the file's text, trimmed of the white space XML allows
//! around it: nothing is computed, rounded or converted. The page's sections
//! are tables of element paths ([`Spec`]); each element a path reaches is
//! shown, however often it repeats. Every other element that holds text is
//! counted and named in `unshown`. The XML is read by exav-unpack's reader,
//! which expands no document type and no entity of the file's own.

mod cii;
mod fatturapa;
mod ubl;

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::fmt;

use exav_unpack::p7m;
use exav_unpack::xml::{self, Node};
use quick_xml::events::Event;
use quick_xml::name::ResolveResult;

use crate::formats::json_string::string;
use crate::formats::xmlenc::xml_utf8;

/// What a read may take. `0` is no limit.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Largest file read, in bytes.
    pub max_bytes: u64,
    /// Most memory the XML tree may take, in bytes.
    pub max_memory: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_bytes: 32 * 1024 * 1024,
            max_memory: 512 * 1024 * 1024,
        }
    }
}

/// Why a file is not shown as an invoice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Past [`Limits::max_bytes`] or [`Limits::max_memory`].
    TooLarge,
    /// Its root element is not an invoice's.
    NotInvoice,
    /// The XML does not parse, or is nested too deep.
    Malformed(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::TooLarge => f.write_str("too large"),
            Error::NotInvoice => f.write_str("not an invoice"),
            Error::Malformed(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for Error {}

/// What the file is, by the root element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Syntax {
    UblInvoice,
    UblCreditNote,
    UblSelfBilledInvoice,
    UblSelfBilledCreditNote,
    UblFreightInvoice,
    Cii,
    /// ZUGFeRD 1.0, or its release candidate (`rc`).
    Zugferd1 {
        rc: bool,
    },
    FatturaPa,
}

const UBL_INVOICE: &str = "urn:oasis:names:specification:ubl:schema:xsd:Invoice-2";
const UBL_CREDIT_NOTE: &str = "urn:oasis:names:specification:ubl:schema:xsd:CreditNote-2";
const UBL_SELF_BILLED_INVOICE: &str =
    "urn:oasis:names:specification:ubl:schema:xsd:SelfBilledInvoice-2";
const UBL_SELF_BILLED_CREDIT_NOTE: &str =
    "urn:oasis:names:specification:ubl:schema:xsd:SelfBilledCreditNote-2";
const UBL_FREIGHT_INVOICE: &str = "urn:oasis:names:specification:ubl:schema:xsd:FreightInvoice-2";
/// The document type codes (UNTDID 1001) EN 16931 lists for credit notes.
const CREDIT_NOTES: [&str; 13] = [
    "81", "83", "261", "262", "296", "308", "381", "396", "420", "458", "502", "503", "532",
];
const CII: &str = "urn:un:unece:uncefact:data:standard:CrossIndustryInvoice:100";
/// FatturaPA 1.0, 1.1 and 1.2 (the last one the SdI takes).
const FATTURA: [&str; 3] = [
    "http://www.fatturapa.gov.it/sdi/fatturapa/v1.0",
    "http://www.fatturapa.gov.it/sdi/fatturapa/v1.1",
    "http://ivaservizi.agenziaentrate.gov.it/docs/xsd/fatture/v1.2",
];

fn syntax_of(ns: &str, local: &str) -> Option<Syntax> {
    match local {
        "Invoice" if ns == UBL_INVOICE => Some(Syntax::UblInvoice),
        "CreditNote" if ns == UBL_CREDIT_NOTE => Some(Syntax::UblCreditNote),
        "SelfBilledInvoice" if ns == UBL_SELF_BILLED_INVOICE => Some(Syntax::UblSelfBilledInvoice),
        "SelfBilledCreditNote" if ns == UBL_SELF_BILLED_CREDIT_NOTE => {
            Some(Syntax::UblSelfBilledCreditNote)
        }
        "FreightInvoice" if ns == UBL_FREIGHT_INVOICE => Some(Syntax::UblFreightInvoice),
        "CrossIndustryInvoice" if ns == CII => Some(Syntax::Cii),
        "CrossIndustryDocument" if ns == cii::ZUGFERD1 => Some(Syntax::Zugferd1 { rc: false }),
        "Invoice" if ns == cii::ZUGFERD1_RC => Some(Syntax::Zugferd1 { rc: true }),
        "FatturaElettronica" if FATTURA.contains(&ns) => Some(Syntax::FatturaPa),
        _ => None,
    }
}

/// The syntax of the document's first element.
fn root_syntax(xml: &[u8]) -> Option<Syntax> {
    let mut r = xml::ns_reader(xml);
    loop {
        match r.read_resolved_event() {
            Ok((ns, Event::Start(e) | Event::Empty(e))) => {
                let ResolveResult::Bound(ns) = ns else {
                    return None;
                };
                return syntax_of(ns.as_ref(), e.local_name().as_ref());
            }
            Ok((_, Event::Eof)) | Err(_) => return None,
            Ok(_) => {}
        }
    }
}

/// Whether the start of a file is an invoice this reads: the namespace and the
/// name of its root element.
pub fn is_invoice(head: &[u8]) -> bool {
    // A signed envelope (`.p7m`) is what it holds; of its start, what it
    // holds so far.
    match p7m::content(head) {
        Some(inner) => is_invoice_xml(&inner.data),
        None => is_invoice_xml(head),
    }
}

fn is_invoice_xml(head: &[u8]) -> bool {
    // Only UTF-16 is decoded: every other encoding an XML declaration names
    // writes a root's name and namespace as ASCII, so other bytes may be read
    // lossily. `xml_utf8` would bring every decoder into the modules that only
    // tell what a file is.
    let text = utf16_head(head).map_or_else(|| String::from_utf8_lossy(head), Cow::Owned);
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
    text.trim_ascii_start().starts_with('<') && root_syntax(text.as_bytes()).is_some()
}

/// `head` as text when it is UTF-16, by its byte order mark or its first `<`.
fn utf16_head(head: &[u8]) -> Option<String> {
    let (body, big) = match head {
        [0xFF, 0xFE, rest @ ..] => (rest, false),
        [0xFE, 0xFF, rest @ ..] => (rest, true),
        [b'<', 0, ..] => (head, false),
        [0, b'<', ..] => (head, true),
        _ => return None,
    };
    let units = body.as_chunks::<2>().0.iter().map(|&pair| {
        if big {
            u16::from_be_bytes(pair)
        } else {
            u16::from_le_bytes(pair)
        }
    });
    Some(
        char::decode_utf16(units)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect(),
    )
}

/// Where a value comes from, and what the page calls it.
enum Spec {
    /// Every element at `path`, under `label` (none for "").
    F(&'static str, &'static str),
    /// The same, its value a code of the list named last.
    C(&'static str, &'static str, &'static str),
    /// A section titled so for every element at the path ("" the current one).
    S(&'static str, &'static str, &'static [Spec]),
    /// A table titled so, a row for every element at the path.
    T(
        &'static str,
        &'static str,
        &'static [(&'static str, &'static [Spec])],
    ),
    /// Technical fields: identifiers of the format and of the transmission,
    /// which the page sets apart. Nothing that bears on what is owed.
    X(&'static [Spec]),
    /// A file packed as base64 in the element at `data`.
    File {
        data: &'static str,
        name: Get,
        mime: Get,
    },
}

/// Where a packed file's name and type are written.
enum Get {
    /// An attribute of the data element.
    Attr(&'static str),
    /// A child of the element the data element is in.
    Child(&'static str),
}

#[derive(Debug)]
struct Item {
    label: &'static str,
    list: &'static str,
    value: String,
    attrs: Vec<(String, String)>,
    /// From [`Spec::X`].
    technical: bool,
}

#[derive(Debug)]
struct File {
    name: String,
    mime: String,
    /// The base64 text without its white space.
    data: String,
}

#[derive(Debug)]
struct Table {
    columns: Vec<&'static str>,
    rows: Vec<Vec<Vec<Item>>>,
}

#[derive(Debug, Default)]
struct Section {
    title: &'static str,
    items: Vec<Item>,
    table: Option<Table>,
    sections: Vec<Section>,
    files: Vec<File>,
}

impl Section {
    fn is_empty(&self) -> bool {
        self.items.is_empty()
            && self.table.is_none()
            && self.sections.is_empty()
            && self.files.is_empty()
    }

    /// Marks its values and its subsections' as technical.
    fn set_apart(&mut self) {
        for item in &mut self.items {
            item.technical = true;
        }
        for s in &mut self.sections {
            s.set_apart();
        }
    }

    /// Its values and its subsections', as the cell of a table holds them.
    fn flatten(self, out: &mut Vec<Item>) {
        out.extend(self.items);
        for s in self.sections {
            s.flatten(out);
        }
    }
}

/// An invoice as its page.
#[derive(Debug)]
pub struct Invoice {
    syntax: &'static str,
    /// "invoice", "credit_note", "fattura" or "fattura_credit_note".
    title: &'static str,
    sections: Vec<Section>,
    /// Elements holding text that no section shows: "parent/name", how many.
    unshown: BTreeMap<String, u64>,
    well_formed: bool,
    /// Read out of a signed envelope, whose signature is not checked.
    signed: bool,
}

/// What a signed envelope holds: the XML to show for a `.p7m` invoice.
pub fn signed_content(bytes: &[u8]) -> Option<Cow<'_, [u8]>> {
    p7m::content(bytes).map(|c| c.data)
}

/// Reads an invoice, from its XML or from a signed envelope (`.p7m`) around it.
pub fn read(bytes: &[u8], limits: &Limits) -> Result<Invoice, Error> {
    if limits.max_bytes > 0 && bytes.len() as u64 > limits.max_bytes {
        return Err(Error::TooLarge);
    }
    let envelope = p7m::content(bytes);
    if envelope.as_ref().is_some_and(|e| !e.complete) {
        return Err(Error::Malformed(
            "the signed envelope is cut or damaged".to_string(),
        ));
    }
    let signed = envelope.is_some();
    let xml = xml_utf8(envelope.as_ref().map_or(bytes, |e| &e.data));
    let syntax = root_syntax(&xml).ok_or(Error::NotInvoice)?;
    let mut charge = xml::within(if limits.max_memory == 0 {
        u64::MAX
    } else {
        limits.max_memory
    });
    let root = xml::parse(&xml, &mut charge).map_err(|e| match e {
        xml::Error::TooLarge(_) => Error::TooLarge,
        e => Error::Malformed(e.to_string()),
    })?;
    // The namespace of the root as the tree writes it: "{uri}:name".
    let root_ns = root
        .name
        .strip_prefix('{')
        .and_then(|n| n.split_once('}'))
        .map_or("", |(ns, _)| ns);
    let (name, specs, prefixes): (_, &[Spec], Prefixes) = match syntax {
        Syntax::UblInvoice | Syntax::UblSelfBilledInvoice | Syntax::UblFreightInvoice => {
            ("ubl", ubl::INVOICE, ubl::PREFIXES)
        }
        Syntax::UblCreditNote | Syntax::UblSelfBilledCreditNote => {
            ("ubl", ubl::CREDIT_NOTE, ubl::PREFIXES)
        }
        Syntax::Cii => ("cii", cii::DOCUMENT, cii::PREFIXES),
        Syntax::Zugferd1 { rc: false } => ("cii", cii::DOCUMENT, cii::ZUGFERD1_PREFIXES),
        Syntax::Zugferd1 { rc: true } => ("cii", cii::DOCUMENT, cii::ZUGFERD1_RC_PREFIXES),
        Syntax::FatturaPa => ("fatturapa", fatturapa::DOCUMENT, &[]),
    };
    let mut walk = Walk {
        prefixes,
        renames: match syntax {
            Syntax::Zugferd1 { .. } => cii::ZUGFERD1_NAMES,
            _ => &[],
        },
        // The release candidate writes a date in the date element itself.
        skip: (syntax == Syntax::Zugferd1 { rc: true }).then_some("udt:DateTimeString"),
        root_ns,
        used: HashSet::new(),
    };
    let top = walk.section("", &root, specs);
    let type_code = match syntax {
        Syntax::UblInvoice | Syntax::UblSelfBilledInvoice | Syntax::UblFreightInvoice => {
            walk.first(&root, "cbc:InvoiceTypeCode")
        }
        Syntax::Cii | Syntax::Zugferd1 { .. } => {
            walk.first(&root, "rsm:ExchangedDocument/ram:TypeCode")
        }
        _ => None,
    };
    // A file of credit notes alone (TD04, simplified TD08) is titled so.
    let credit = syntax == Syntax::FatturaPa && {
        let types = walk.find(
            &root,
            "FatturaElettronicaBody/DatiGenerali/DatiGeneraliDocumento/TipoDocumento",
        );
        !types.is_empty()
            && types
                .iter()
                .all(|n| matches!(trimmed(&n.own_text()), "TD04" | "TD08"))
    };
    let credit_code = type_code
        .as_deref()
        .is_some_and(|c| CREDIT_NOTES.contains(&c));
    let title = match syntax {
        Syntax::FatturaPa if credit => "fattura_credit_note",
        Syntax::FatturaPa => "fattura",
        Syntax::UblCreditNote => "credit_note",
        Syntax::UblSelfBilledCreditNote => "self_billed_credit_note",
        Syntax::UblSelfBilledInvoice if credit_code => "self_billed_credit_note",
        Syntax::UblSelfBilledInvoice => "self_billed_invoice",
        _ if credit_code => "credit_note",
        Syntax::UblFreightInvoice => "freight_invoice",
        _ => "invoice",
    };
    let mut sections = top.sections;
    if !top.items.is_empty() {
        sections.insert(
            0,
            Section {
                title: "document",
                items: top.items,
                ..Section::default()
            },
        );
    }
    match syntax {
        // BT-28 and BT-45: the name beside the legal one is the trading name.
        Syntax::UblInvoice
        | Syntax::UblCreditNote
        | Syntax::UblSelfBilledInvoice
        | Syntax::UblSelfBilledCreditNote
        | Syntax::UblFreightInvoice => {
            for s in sections
                .iter_mut()
                .filter(|s| matches!(s.title, "seller" | "buyer"))
            {
                relabel(&mut s.items, "name", "trading_name");
            }
        }
        Syntax::Cii | Syntax::Zugferd1 { .. } => label_tenders(&mut sections),
        Syntax::FatturaPa => {}
    }
    Ok(Invoice {
        syntax: name,
        title,
        sections,
        unshown: walk.unshown(&root),
        well_formed: well_formed(&xml),
        signed,
    })
}

fn relabel(items: &mut [Item], from: &str, to: &'static str) {
    for i in items.iter_mut().filter(|i| i.label == from) {
        i.label = to;
    }
}

/// A CII referenced document of type 50 is the tender or lot (BT-17).
fn label_tenders(sections: &mut [Section]) {
    for s in sections {
        if s.items
            .iter()
            .any(|i| i.label == "document_type_code" && i.value == "50")
        {
            relabel(&mut s.items, "document_reference", "tender_reference");
        }
        label_tenders(&mut s.sections);
    }
}

/// `YYYYMMDD` as `YYYY-MM-DD`, `None` unless it is a real date.
fn iso_date(value: &str) -> Option<String> {
    if value.len() != 8 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, rest) = value.split_at(4);
    let (month, day) = rest.split_at(2);
    let y: u32 = year.parse().ok()?;
    let leap = y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400));
    let last = match month.parse::<u32>().ok()? {
        2 => 28 + u32::from(leap),
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    (1..=last)
        .contains(&day.parse().ok()?)
        .then(|| format!("{year}-{month}-{day}"))
}

/// Whether a strict read finds nothing that the lenient one of the tree
/// passed over: an element left open or closed under another name, a second
/// root, a repeated attribute, a reference to an entity, bytes not UTF-8.
fn well_formed(src: &[u8]) -> bool {
    if std::str::from_utf8(src).is_err() {
        return false;
    }
    let mut r = xml::reader(src);
    let c = r.config_mut();
    c.check_end_names = true;
    c.allow_unmatched_ends = false;
    c.allow_dangling_amp = false;
    let (mut depth, mut roots) = (0usize, 0usize);
    loop {
        let Ok(event) = r.read_event() else {
            return false;
        };
        match event {
            Event::Start(ref e) | Event::Empty(ref e) => {
                if e.attributes().any(|a| a.is_err()) {
                    return false;
                }
                roots += usize::from(depth == 0);
                depth += usize::from(matches!(event, Event::Start(_)));
            }
            Event::End(_) => match depth.checked_sub(1) {
                Some(d) => depth = d,
                None => return false,
            },
            Event::GeneralRef(g) => {
                if xml::reference(&g).is_none() {
                    return false;
                }
            }
            Event::Eof => return depth == 0 && roots == 1,
            _ => {}
        }
    }
}

type Prefixes = &'static [(&'static str, &'static str)];

struct Walk<'a> {
    /// The prefixes the paths use, and their namespaces.
    prefixes: Prefixes,
    /// Element names that differ from the paths': the path's, the file's.
    renames: &'static [(&'static str, &'static str)],
    /// A step of the paths the file has no element for.
    skip: Option<&'static str>,
    /// The root's namespace, which an unprefixed step may also carry.
    root_ns: &'a str,
    /// The elements shown, by address.
    used: HashSet<usize>,
}

fn address(n: &Node) -> usize {
    std::ptr::from_ref(n) as usize
}

/// `name` is `local` in namespace `ns`, which the tree writes `{ns}:local`.
fn is_named(name: &str, ns: &str, local: &str) -> bool {
    name.strip_prefix('{')
        .and_then(|n| n.strip_prefix(ns))
        .and_then(|n| n.strip_prefix("}:"))
        == Some(local)
}

/// The text of a value: white space around it is layout.
fn trimmed(s: &str) -> &str {
    s.trim_matches([' ', '\t', '\r', '\n'])
}

impl Walk<'_> {
    fn step(&self, n: &Node, step: &str) -> bool {
        match step.split_once(':') {
            Some((prefix, local)) => {
                let local = self
                    .renames
                    .iter()
                    .find(|r| r.0 == local)
                    .map_or(local, |r| r.1);
                self.prefixes
                    .iter()
                    .find(|p| p.0 == prefix)
                    .is_some_and(|p| match p.1 {
                        "" => n.name == local,
                        ns => is_named(&n.name, ns, local),
                    })
            }
            None => n.name == step || is_named(&n.name, self.root_ns, step),
        }
    }

    /// The elements at `path` under `node`, in the document's order.
    fn find<'n>(&self, node: &'n Node, path: &str) -> Vec<&'n Node> {
        let mut found = vec![node];
        for step in path
            .split('/')
            .filter(|s| !s.is_empty() && self.skip != Some(*s))
        {
            found = found
                .iter()
                .flat_map(|n| n.nodes())
                .filter(|n| self.step(n, step))
                .collect();
        }
        found
    }

    fn first(&self, node: &Node, path: &str) -> Option<String> {
        self.find(node, path)
            .first()
            .map(|n| trimmed(&n.own_text()).to_string())
    }

    fn item(&mut self, n: &Node, label: &'static str, list: &'static str) -> Option<Item> {
        self.used.insert(address(n));
        let mut value = trimmed(&n.own_text()).to_string();
        // Format 102 is YYYYMMDD, shown as other syntaxes write a date.
        let is_102 = |(k, v): &(String, String)| k == "format" && v == "102";
        if n.attrs.iter().any(is_102)
            && let Some(date) = iso_date(&value)
        {
            value = date;
        }
        let attrs: Vec<(String, String)> = n
            .attrs
            .iter()
            .filter(|(k, _)| !k.contains("xmlns"))
            .filter(|a| !is_102(a))
            .cloned()
            .collect();
        (!value.is_empty() || !attrs.is_empty()).then_some(Item {
            label,
            list,
            value,
            attrs,
            technical: false,
        })
    }

    fn section(&mut self, title: &'static str, node: &Node, specs: &[Spec]) -> Section {
        let mut out = Section {
            title,
            ..Section::default()
        };
        for spec in specs {
            match *spec {
                Spec::F(path, label) => {
                    for n in self.find(node, path) {
                        out.items.extend(self.item(n, label, ""));
                    }
                }
                Spec::C(path, label, list) => {
                    for n in self.find(node, path) {
                        out.items.extend(self.item(n, label, list));
                    }
                }
                Spec::S(title, path, body) => {
                    for n in self.find(node, path) {
                        let s = self.section(title, n, body);
                        if !s.is_empty() {
                            out.sections.push(s);
                        }
                    }
                }
                Spec::T(title, path, columns) => {
                    let mut rows = Vec::new();
                    for n in self.find(node, path) {
                        rows.push(
                            columns
                                .iter()
                                .map(|(_, specs)| {
                                    let mut items = Vec::new();
                                    self.section("", n, specs).flatten(&mut items);
                                    items
                                })
                                .collect(),
                        );
                    }
                    if !rows.is_empty() {
                        out.sections.push(Section {
                            title,
                            table: Some(Table {
                                columns: columns.iter().map(|c| c.0).collect(),
                                rows,
                            }),
                            ..Section::default()
                        });
                    }
                }
                Spec::X(body) => {
                    let mut s = self.section("", node, body);
                    s.set_apart();
                    out.items.append(&mut s.items);
                    out.sections.append(&mut s.sections);
                }
                Spec::File {
                    data,
                    ref name,
                    ref mime,
                } => {
                    let (parent, leaf) = data.rsplit_once('/').unwrap_or(("", data));
                    for at in self.find(node, parent) {
                        for n in self.find(at, leaf) {
                            self.used.insert(address(n));
                            let get = |g: &Get| match *g {
                                Get::Attr(a) => n.attr(a).unwrap_or_default().to_string(),
                                Get::Child(c) => self.first(at, c).unwrap_or_default(),
                            };
                            out.files.push(File {
                                name: get(name),
                                mime: get(mime),
                                data: n
                                    .own_text()
                                    .chars()
                                    .filter(|c| !c.is_ascii_whitespace())
                                    .collect(),
                            });
                        }
                    }
                }
            }
        }
        out
    }

    /// The elements that hold text and are in no section.
    fn unshown(&self, root: &Node) -> BTreeMap<String, u64> {
        let mut out = BTreeMap::new();
        let mut stack = vec![("", root)];
        while let Some((parent, n)) = stack.pop() {
            let name = n.name.rsplit_once("}:").map_or(n.name.as_str(), |p| p.1);
            if !self.used.contains(&address(n)) && !trimmed(&n.own_text()).is_empty() {
                *out.entry(format!("{parent}/{name}")).or_insert(0) += 1;
            }
            stack.extend(n.nodes().map(|c| (name, c)));
        }
        out
    }
}

fn comma(out: &mut String, i: usize) {
    if i > 0 {
        out.push(',');
    }
}

fn json_items(out: &mut String, items: &[Item]) {
    out.push('[');
    for (i, item) in items.iter().enumerate() {
        comma(out, i);
        out.push_str("{\"l\":");
        string(out, item.label);
        out.push_str(",\"v\":");
        string(out, &item.value);
        if !item.list.is_empty() {
            out.push_str(",\"c\":");
            string(out, item.list);
        }
        if !item.attrs.is_empty() {
            out.push_str(",\"a\":[");
            for (k, (name, value)) in item.attrs.iter().enumerate() {
                comma(out, k);
                out.push('[');
                string(out, name);
                out.push(',');
                string(out, value);
                out.push(']');
            }
            out.push(']');
        }
        if item.technical {
            out.push_str(",\"x\":1");
        }
        out.push('}');
    }
    out.push(']');
}

fn json_sections(out: &mut String, sections: &[Section]) {
    out.push('[');
    for (i, s) in sections.iter().enumerate() {
        comma(out, i);
        out.push_str("{\"t\":");
        string(out, s.title);
        out.push_str(",\"i\":");
        json_items(out, &s.items);
        if let Some(t) = &s.table {
            out.push_str(",\"tb\":{\"c\":[");
            for (k, c) in t.columns.iter().enumerate() {
                comma(out, k);
                string(out, c);
            }
            out.push_str("],\"r\":[");
            for (k, row) in t.rows.iter().enumerate() {
                comma(out, k);
                out.push('[');
                for (j, cell) in row.iter().enumerate() {
                    comma(out, j);
                    json_items(out, cell);
                }
                out.push(']');
            }
            out.push_str("]}");
        }
        out.push_str(",\"s\":");
        json_sections(out, &s.sections);
        out.push_str(",\"f\":[");
        for (k, f) in s.files.iter().enumerate() {
            comma(out, k);
            out.push_str("{\"n\":");
            string(out, &f.name);
            out.push_str(",\"m\":");
            string(out, &f.mime);
            out.push_str(",\"d\":");
            string(out, &f.data);
            out.push('}');
        }
        out.push_str("]}");
    }
    out.push(']');
}

impl Invoice {
    /// The page's `Invoice` type (`ts/invoice/types.ts`) is this shape.
    pub fn to_json(&self) -> String {
        let mut out = String::from("{\"syntax\":");
        string(&mut out, self.syntax);
        out.push_str(",\"title\":");
        string(&mut out, self.title);
        out.push_str(",\"sections\":");
        json_sections(&mut out, &self.sections);
        out.push_str(",\"unshown\":[");
        for (i, (name, count)) in self.unshown.iter().enumerate() {
            comma(&mut out, i);
            out.push('[');
            string(&mut out, name);
            out.push_str(&format!(",{count}]"));
        }
        out.push_str(&format!("],\"wellFormed\":{}", self.well_formed));
        if self.signed {
            out.push_str(",\"signed\":true");
        }
        out.push('}');
        out
    }
}

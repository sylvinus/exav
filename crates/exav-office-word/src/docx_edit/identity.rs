// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! Paragraph identities: session keys, Word paragraph IDs and anchors.
//!
//! A pilcrow's `paraId` is the opaque session key every op addresses; it is
//! never saved. A paragraph's Word paragraph ID (`w14:paraId`) is its
//! `ooxmlParaId` binding when the session allocated one, else the immutable
//! `sourceParaId` seeding recorded from the source package. Identity moves
//! with the paragraph: a split's first half keeps it and the second half is
//! allocated a fresh one, a plain merge keeps the earlier paragraph's and a
//! tracked join the later one's. Editor-only paragraphs carry
//! `paraOrigin: synthetic` until authoring promotes them.
//!
//! Allocated IDs are recorded as claims `{id}/{owner}` in the replicated
//! [`PARAGRAPH_IDS`] map and published once a save wrote them; a claim keeps
//! its ID reserved after the paragraph is deleted. Source paragraphs outside
//! the stories (separators, comments, retained XML) take IDs by occurrence in
//! [`SOURCE_PARAGRAPH_IDS`]. Duplicates are repaired by ownership: source and
//! published claims keep their IDs over unpublished ones and copies, and only
//! an explicit persistence repairs duplicated source IDs.

mod unit_matches;

use std::cell::OnceCell;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::mem::size_of;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use crate::docx_parse::paragraph_identity::{ParagraphOccurrence, allocate_paragraph_id_where, format_paragraph_id, parse_paragraph_id};
use crate::docx_parse::paragraph_patch::{LegacyParagraphV1, ParagraphPatchV1};
use crate::docx_parse::serializer::{S13TablePatch};
use exav_office_base::ooxml_opc::PackageBytes;
use exav_office_base::shim::yrs::branch::Branch;
use exav_office_base::shim::yrs::types::text::YChange;
use exav_office_base::shim::yrs::types::{Delta, EntryChange, Event};
use exav_office_base::shim::yrs::{Any, BranchID, DeepObservable, Doc, Map, MapRef, Observable, Out, ReadTxn, Subscription, Text, TextRef, Transact, Transaction, TransactionMut};

use crate::docx_edit::bridge::run_size_provenance::ParagraphSizes;
use crate::docx_edit::format::KeptReason;
use crate::docx_edit::{EditCtx, EditError, EditResult, EditingDoc, KIND_KEY, PARA_ID, ParagraphId, STORIES, StoryId, map_string, pilcrows, story_ref};

/// Pilcrow key: a Word paragraph ID the session allocated.
pub(crate) const OOXML_PARA_ID: &str = "ooxmlParaId";
/// Pilcrow key: the source paragraph ID seeding recorded.
pub(crate) const SOURCE_PARA_ID: &str = "sourceParaId";
/// Pilcrow key: `synthetic` for a paragraph the editor added.
pub(crate) const PARA_ORIGIN: &str = "paraOrigin";
pub(crate) const SYNTHETIC: &str = "synthetic";
/// Root map of allocation claims.
pub(crate) const PARAGRAPH_IDS: &str = "paragraphIds";
/// Root map of IDs assigned to source paragraphs outside the stories.
pub(crate) const SOURCE_PARAGRAPH_IDS: &str = "sourceParagraphIds";
/// Root map holding the opening generation.
pub(crate) const SESSION: &str = "session";
pub(crate) const GENERATION: &str = "generation";

fn fresh_generation(document: &EditingDoc) -> String {
    let [high, low] = draw_entropy(Some(document));
    format!("{high:016x}{low:016x}")
}

pub(crate) fn entropy() -> [u64; 2] {
    draw_entropy(None)
}

/// One 64-bit word from two draws in `[0, 1)`: 32 high bits from `high`, 32 low bits from `low`.
#[cfg_attr(not(all(any(), any())), allow(dead_code))]
pub(crate) fn combine_draws(high: f64, low: f64) -> u64 {
    let half = |draw: f64| (draw * 4_294_967_296.0).clamp(0.0, 4_294_967_295.0) as u64;
    half(high) << 32 | half(low)
}

#[cfg(all(
    target_family = "wasm",
    target_os = "unknown",
    not(all(any(), any()))
))]
fn draw_entropy(document: Option<&EditingDoc>) -> [u64; 2] {
    static DRAWS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let counter = DRAWS.fetch_add(1, Ordering::Relaxed);
    bare_wasm_entropy(counter, document)
}

#[cfg(any(
    any(),
    all(
        target_family = "wasm",
        target_os = "unknown",
        not(all(any(), any()))
    )
))]
fn bare_wasm_entropy(counter: u64, document: Option<&EditingDoc>) -> [u64; 2] {
    use crate::docx_edit::batch::splitmix64;
    let draw = splitmix64(counter);
    let bytes_hash = document.map_or(0, EditingDoc::opening_package_hash);
    [splitmix64(draw), splitmix64(draw ^ 1 ^ bytes_hash)]
}

#[cfg(any(
    any(),
    all(
        target_family = "wasm",
        target_os = "unknown",
        not(all(any(), any()))
    )
))]
fn digest_prefix(digest: &str) -> u64 {
    u64::from_str_radix(&digest[..16], 16).expect("package digest is SHA-256")
}

#[cfg(not(any(
    all(any(), any()),
    all(target_family = "wasm", target_os = "unknown")
)))]
fn draw_entropy(_document: Option<&EditingDoc>) -> [u64; 2] {
    use std::hash::{BuildHasher, Hasher};
    static OPENINGS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let opening = OPENINGS.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    [0u64, 1].map(|lane| {
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u64(lane);
        hasher.write_u128(nanos);
        hasher.write_u64(opening);
        hasher.finish()
    })
}

/// Kind of Word story a source part holds.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum SourceStoryKind {
    Body,
    Header,
    Footer,
    Footnote,
    Endnote,
    Comment,
}

/// A Word story qualified by the package part it is read from.
#[derive(Clone, Debug, Eq, Hash, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceStory {
    /// The OPC part name, such as `/word/document.xml`.
    pub part_uri: String,
    pub kind: SourceStoryKind,
    /// The note or comment ID, for the stories that share a part.
    #[serde(deserialize_with = "crate::docx_edit::peer_bootstrap::required_option")]
    pub item_id: Option<String>,
}

/// A paragraph occurrence in the exact source package.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct SourceParagraphRef {
    pub package_sha256: String,
    pub part_uri: String,
    /// Zero-based among the part's `w:p` elements in document order.
    pub paragraph_ordinal: u32,
}

/// Where a paragraph came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParagraphOrigin {
    Source,
    Authored,
    /// Added by the editor; it saves without an ID until content is authored into it.
    Synthetic,
}

/// Where a paragraph's Word paragraph ID comes from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParagraphIdOrigin {
    /// Present in the source package.
    Source,
    /// Allocated when the paragraph was authored.
    Authored,
    /// Allocated by [`EditingDoc::persist_paragraph_ids`].
    Persisted,
    /// Allocated to replace a duplicate.
    Repaired,
}

impl ParagraphIdOrigin {
    /// The lowercase wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Authored => "authored",
            Self::Persisted => "persisted",
            Self::Repaired => "repaired",
        }
    }

    fn parse(value: &str) -> Self {
        match value {
            "persisted" => Self::Persisted,
            "repaired" => Self::Repaired,
            _ => Self::Authored,
        }
    }
}

/// The paragraph an anchor, assignment or diagnostic names.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum ParagraphRef {
    Session {
        story: StoryId,
        para_id: ParagraphId,
    },
    /// A source paragraph outside the session stories.
    Source(SourceParagraphRef),
}

/// One paragraph's identities.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParagraphIdentity {
    pub paragraph: ParagraphRef,
    pub origin: ParagraphOrigin,
    /// The Word paragraph ID the paragraph saves with.
    pub ooxml_para_id: Option<String>,
    pub id_origin: Option<ParagraphIdOrigin>,
    /// The story its persisted anchor is qualified by.
    pub source_story: Option<SourceStory>,
    /// Its occurrence in the retained source package.
    pub source: Option<SourceParagraphRef>,
}

/// Every paragraph's identities: session paragraphs with stories sorted and in
/// document order, then source paragraphs outside the stories in package order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParagraphIdentities {
    pub session_id: String,
    pub package_sha256: Option<String>,
    pub paragraphs: Vec<ParagraphIdentity>,
}

/// Paragraph IDs a save applies: IDs for source paragraphs outside the
/// stories, by part and occurrence, and the story parts unchanged since
/// seeding, which it writes as their source bytes with IDs patched in.
/// Story parts that still hold the paragraphs they were seeded with, in
/// order, are spliced: written as their source bytes with only the
/// paragraphs that changed re-serialized.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ParagraphSavePlan {
    /// `(part path, ordinal, ID)`.
    pub assignments: Vec<(String, u32, String)>,
    /// `(part path, [(ordinal, ID)])`.
    pub patched_parts: Vec<(String, Vec<(u32, String)>)>,
    pub spliced_parts: Vec<SplicedPart>,
    pub section_spliced_parts: Vec<SplicedPart>,
    /// Parts no paragraph of which can be spliced, because the parser does not read them as
    /// written, whose changes are all run formatting: each is written from the model, or kept as
    /// its source when that would drop structure.
    pub whole_parts: Vec<SplicedPart>,
    /// `(part path, ordinals)`: the paragraphs an edit changed or removed in a part with no splice
    /// plan, which a whole write of it may rightly change. Parts are sorted by path in byte order
    /// (`header10` before `header2`) and each part's ordinals ascend, so the list is the same in
    /// every session.
    pub touched_parts: Vec<(String, Vec<u32>)>,
}

/// A story part whose stories hold the paragraphs seeded from it that they still hold in the
/// same order, with paragraphs the source lacks only next to one seeded from it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SplicedPart {
    pub part: String,
    /// Lowercase hex SHA-256 of the source part.
    pub sha256: String,
    /// `(ordinal, session key)` of every paragraph seeded from the part that the stories hold.
    pub paragraphs: Vec<(u32, String)>,
    /// The ordinals of those whose segments changed since seeding.
    pub changed: Vec<u32>,
    pub section_only: Vec<u32>,
    /// Where each paragraph the source lacks goes, in document order.
    pub inserted: Vec<SpliceAnchor>,
    /// The ordinals of the paragraphs seeded from the part that the stories no longer hold.
    pub removed: Vec<u32>,
    pub paragraph_patches: Vec<ParagraphPatchV1>,
    pub legacy_paragraphs: Vec<LegacyParagraphV1>,
    pub table_patches: Vec<S13TablePatch>,
    /// The ordinals among `changed` whose text, embeds and paragraph properties are as seeded,
    /// only their run formatting changed.
    pub format_only: Vec<u32>,
}

impl Eq for SplicedPart {}

/// Where a spliced part takes a paragraph its source lacks: next to a source paragraph of the
/// same story, with no table or block content control between them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpliceAnchor {
    /// Right before the source paragraph with this ordinal.
    Before(u32),
    /// Right after the source paragraph with this ordinal.
    After(u32),
}

impl SpliceAnchor {
}

/// One paragraph as the seeder lowers it, in document order.
pub(crate) struct SeededParagraph {
    pub(crate) root: String,
    pub(crate) key: String,
    pub(crate) source_para_id: Option<String>,
    /// The paragraph's `w:p` occurrence in its part.
    pub(crate) ordinal: Option<u32>,
    /// `false` for the paragraphs seeding adds.
    pub(crate) source: bool,
}

/// One story part: its path, kind, XML and the root stories seeded from it.
pub(crate) struct SourcePartInput {
    pub(crate) path: String,
    pub(crate) kind: SourceStoryKind,
    pub(crate) xml: String,
    /// `(root story, note ID)`.
    pub(crate) roots: Vec<(String, Option<String>)>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SourcePart {
    uri: String,
    /// Lowercase hex SHA-256 of the part's XML.
    sha256: String,
    /// Whether the parser reads the part's XML exactly as written, so its bytes can be kept.
    as_written: bool,
    kind: SourceStoryKind,
    #[serde(with = "crate::docx_edit::peer_bootstrap::occurrences")]
    occurrences: Vec<ParagraphOccurrence>,
    /// Occurrence ordinal to the session keys seeded from it: one per root
    /// story sharing the part, each a view of the same paragraph, first seeded first.
    #[serde(with = "crate::docx_edit::peer_bootstrap::sorted_map")]
    backed: HashMap<u32, Vec<String>>,
    roots: Vec<String>,
    #[serde(skip)]
    simple_tables: OnceLock<BTreeSet<u32>>,
}

impl SourcePart {
    fn story(&self, item_id: Option<&str>) -> SourceStory {
        let itemized = matches!(
            self.kind,
            SourceStoryKind::Footnote | SourceStoryKind::Endnote | SourceStoryKind::Comment
        );
        SourceStory {
            part_uri: self.uri.clone(),
            kind: self.kind,
            item_id: item_id.filter(|_| itemized).map(str::to_owned),
        }
    }

    fn path(&self) -> &str {
        &self.uri[1..]
    }

    fn occurrence(&self, ordinal: u32) -> Option<&ParagraphOccurrence> {
        self.occurrences.get(ordinal as usize)
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Seeded {
    root: String,
    #[serde(deserialize_with = "crate::docx_edit::peer_bootstrap::required_option")]
    part: Option<usize>,
    #[serde(deserialize_with = "crate::docx_edit::peer_bootstrap::required_option")]
    ordinal: Option<u32>,
    #[serde(deserialize_with = "crate::docx_edit::peer_bootstrap::required_option")]
    source_para_id: Option<String>,
}

/// Identity index of the retained source package, reconstructible from its bytes.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SourceIndex {
    package_sha256: String,
    #[serde(skip, default = "empty_package_bytes")]
    bytes: PackageBytes,
    #[serde(skip)]
    pub(crate) parse_limits: crate::docx_parse::ParseLimits,
    occupied: BTreeSet<u32>,
    /// Story parts in package order.
    parts: Vec<SourcePart>,
    #[serde(with = "crate::docx_edit::peer_bootstrap::sorted_map")]
    roots: HashMap<String, SourceStory>,
    #[serde(with = "crate::docx_edit::peer_bootstrap::sorted_map")]
    seeded: HashMap<String, Seeded>,
    /// IDs the comment companion parts reference.
    comment_references: BTreeSet<u32>,
    #[serde(skip)]
    seed_states: OnceLock<SeedStates>,
    #[cfg(any())]
    #[serde(skip)]
    reseed_calls: std::sync::atomic::AtomicUsize,
    #[serde(skip)]
    own_digest: OnceLock<bool>,
    #[serde(skip)]
    group_pictures: OnceLock<crate::docx_edit::bridge::GroupPictureSources>,
    #[serde(skip)]
    render_theme: OnceLock<crate::docx_parse::Theme>,
    #[serde(skip)]
    mirror_margins: OnceLock<bool>,
    #[serde(skip)]
    run_size_sources: Mutex<BTreeMap<String, Option<Arc<ParagraphSizes>>>>,
    #[serde(skip)]
    run_size_paragraphs: Mutex<BTreeMap<usize, BTreeMap<u32, crate::docx_parse::xml::XmlElement>>>,
    #[serde(skip)]
    run_size_seeded: OnceLock<SeededUnitDigests>,
    /// Seeded digests of paragraphs read from the session while it was unchanged since seeding,
    /// keyed like [`Self::run_size_seeded`].
    #[serde(skip)]
    run_size_unchanged: Mutex<BTreeMap<String, (String, [u8; 32])>>,
}

type SeededUnitDigests = BTreeMap<String, Option<(String, [u8; 32])>>;

#[derive(Default)]
struct SeedStates {
    stories: HashMap<String, Arc<StoryState>>,
    patch_table_styles: crate::docx_edit::seed::PatchTableStyles,
    raw_marks: Option<Vec<(usize, crate::docx_edit::ResolvedRawMark)>>,
}

fn empty_package_bytes() -> PackageBytes {
    Vec::new().into()
}

impl SourceIndex {
    pub(crate) fn package_digest(&self) -> &str {
        &self.package_sha256
    }

    pub(crate) fn seed_states_initialized(&self) -> bool {
        self.seed_states.get().is_some()
    }

    pub(crate) fn group_picture_sources(&self) -> crate::docx_edit::bridge::GroupPictureSources {
        self.group_pictures
            .get_or_init(|| crate::docx_edit::bridge::group_pictures::source_shapes(self.bytes(), &self.roots))
            .clone()
    }

    pub(crate) fn render_theme(&self) -> &crate::docx_parse::Theme {
        self.render_theme.get_or_init(|| {
            exav_office_base::ooxml_opc::RetainedPackage::from_bytes(self.bytes())
                .ok()
                .as_ref()
                .and_then(crate::docx_edit::bridge::package_font_theme)
                .unwrap_or_default()
        })
    }

    pub(crate) fn mirror_margins(&self) -> bool {
        *self.mirror_margins.get_or_init(|| {
            use crate::docx_parse::relationships::relationship_types::SETTINGS;
            use crate::docx_parse::relationships::{
                RelationshipTarget, parse_relationships, resolve_relationship_target,
            };

            let limits = crate::docx_parse::ParseLimits::default();
            let Ok(package) = exav_office_base::ooxml_opc::RetainedPackage::from_bytes(self.bytes()) else {
                return false;
            };
            let read = |path: &str| {
                let position = package.parts().position(|(name, size)| {
                    name.eq_ignore_ascii_case(path) && size <= limits.max_xml_bytes as u64
                })?;
                package.read(position).ok()
            };
            let main = self.roots.get("body").map_or("word/document.xml", |body| {
                body.part_uri.trim_start_matches('/')
            });
            let rels = main.rsplit_once('/').map_or_else(
                || format!("_rels/{main}.rels"),
                |(directory, name)| format!("{directory}/_rels/{name}.rels"),
            );
            let mut budget = crate::docx_parse::ParseBudget::new(&limits);
            let target = read(&rels)
                .and_then(|bytes| parse_relationships(&bytes, &rels, &mut budget).ok())
                .and_then(|relationships| {
                    relationships.values().find_map(|relationship| {
                        if !matches!(
                            relationship.relationship_type.as_str(),
                            SETTINGS
                                | "http://purl.oclc.org/ooxml/officeDocument/relationships/settings"
                        ) {
                            return None;
                        }
                        match resolve_relationship_target(&rels, relationship).ok()? {
                            RelationshipTarget::Internal(path) => Some(path),
                            RelationshipTarget::External(_) => None,
                        }
                    })
                });
            target
                .as_deref()
                .and_then(|path| read(path).map(|bytes| (path, bytes)))
                .or_else(|| read("word/settings.xml").map(|bytes| ("word/settings.xml", bytes)))
                .is_some_and(|(path, bytes)| {
                    crate::docx_parse::xml::parse_xml(&bytes, path, &mut budget).is_ok_and(|settings| {
                        settings
                            .root()
                            .and_then(|root| root.child("w", "mirrorMargins"))
                            .is_some_and(|element| element.parse_boolean("w"))
                    })
                })
        })
    }

    pub(crate) fn bytes(&self) -> PackageBytes {
        self.bytes.clone()
    }

    fn part_xml(&self, part: &SourcePart) -> Option<String> {
        let package = exav_office_base::ooxml_opc::RetainedPackage::from_bytes(self.bytes()).ok()?;
        let position = package.parts().position(|(path, _)| path == part.path())?;
        let xml = package.read(position).ok()?;
        #[cfg(any())]
        PART_XML_READS.with(|count| count.set(count.get() + 1));
        String::from_utf8(xml).ok()
    }

    pub(crate) fn run_size_source(&self, key: &str, story: &str) -> Option<Arc<ParagraphSizes>> {
        if self.seeded.get(key)?.root != crate::docx_edit::structured::source::story_root(story) {
            return None;
        }
        self.view_of(key)?;
        let unchanged = self.run_size_unchanged.lock().unwrap().get(key).cloned();
        let (seed_story, fingerprint) = match unchanged {
            Some(seeded) => seeded,
            None => {
                let seeded = self.run_size_seeded.get_or_init(|| {
                    #[cfg(any())]
                    RUN_SIZE_SEEDED_SNAPSHOTS.with(|count| count.set(count.get() + 1));
                    let mut units = BTreeMap::new();
                    for (story, state) in self.seed_states() {
                        for unit in &state.units {
                            if let Some(key) = &unit.key {
                                match units.entry(key.clone()) {
                                    std::collections::btree_map::Entry::Vacant(entry) => {
                                        entry.insert(Some((story.clone(), unit.digest)));
                                    }
                                    std::collections::btree_map::Entry::Occupied(mut entry) => {
                                        entry.insert(None);
                                    }
                                }
                            }
                        }
                    }
                    units
                });
                seeded.get(key)?.clone()?
            }
        };
        if seed_story != story {
            return None;
        }
        let mut cache = self.run_size_sources.lock().unwrap();
        cache
            .entry(key.to_owned())
            .or_insert_with(|| self.collect_run_sizes(key, fingerprint).map(Arc::new))
            .clone()
    }

    /// Whether a paragraph read from the session now is what seeding recorded: no commit has
    /// landed since seeding, seed states are not yet known, and the package was opened under
    /// its own digest, so the session's stories are those a reseed would give.
    pub(crate) fn reads_as_seeded(&self, doc: &EditingDoc) -> bool {
        doc.unchanged_since_seeded()
            && !self.seed_states_initialized()
            && self.opened_under_own_digest()
    }

    /// Records the seeded digest of the paragraph `key` closes in `story`, read from a session
    /// for which [`Self::reads_as_seeded`] holds, where `key` closes no other paragraph, so a
    /// run size proof for it needs no seed states.
    pub(crate) fn note_seeded_run_size(&self, key: &str, story: &str, fingerprint: [u8; 32]) {
        self.run_size_unchanged
            .lock()
            .unwrap()
            .entry(key.to_owned())
            .or_insert_with(|| (story.to_owned(), fingerprint));
    }

    fn collect_run_sizes(&self, key: &str, fingerprint: [u8; 32]) -> Option<ParagraphSizes> {
        use crate::docx_parse::xml::{ParseBudget, ParseLimits, XmlElement, parse_xml};

        fn paragraphs(node: &XmlElement, output: &mut BTreeMap<u32, XmlElement>) {
            if node.local_name() == "p"
                && let Some(ordinal) = node.paragraph_ordinal
            {
                output.insert(ordinal, node.clone());
            }
            for child in node.child_elements() {
                paragraphs(child, output);
            }
        }

        let ((part_index, ordinal), _) = self.view_of(key)?;
        let path = self.parts.get(part_index)?.path();
        let limits = ParseLimits::default();
        let mut budget = ParseBudget::new(&limits);
        budget.record_source_ordinals();
        let mut cache = self.run_size_paragraphs.lock().unwrap();
        let nodes = cache.entry(part_index).or_insert_with(|| {
            #[cfg(any())]
            RUN_SIZE_SOURCE_PARTS.with(|count| count.set(count.get() + 1));
            let mut nodes = BTreeMap::new();
            let Ok(package) = exav_office_base::ooxml_opc::RetainedPackage::from_bytes(self.bytes()) else {
                return nodes;
            };
            let Some(index) = package.parts().position(|(name, _)| name == path) else {
                return nodes;
            };
            if let Ok(bytes) = package.read(index)
                && let Ok(document) = parse_xml(&bytes, path, &mut budget)
                && let Some(root) = document.root()
            {
                paragraphs(root, &mut nodes);
            }
            nodes
        });
        crate::docx_edit::bridge::run_size_provenance::paragraph_sizes(nodes.get(&ordinal)?, fingerprint)
    }

    pub(crate) fn new(
        package_sha256: String,
        bytes: PackageBytes,
        occupied: BTreeSet<u32>,
        inputs: Vec<SourcePartInput>,
        comment_references: BTreeSet<u32>,
        lowered: Vec<SeededParagraph>,
    ) -> Self {
        let mut parts = Vec::new();
        let mut roots = HashMap::new();
        let mut part_of_root = HashMap::new();
        for input in inputs {
            let part = SourcePart {
                uri: format!("/{}", input.path),
                sha256: {
                    use exav_office_base::shim::sha2::{Digest, Sha256};
                    format!("{:x}", Sha256::digest(input.xml.as_bytes()))
                },
                as_written: crate::docx_parse::xml::reads_as_written(input.xml.as_bytes()),
                kind: input.kind,
                occurrences: crate::docx_parse::paragraph_identity::paragraph_occurrences(&input.xml)
                    .unwrap_or_default(),
                backed: HashMap::new(),
                roots: input.roots.iter().map(|(root, _)| root.clone()).collect(),
                simple_tables: OnceLock::new(),
            };
            for (root, item_id) in &input.roots {
                roots.insert(root.clone(), part.story(item_id.as_deref()));
                part_of_root.insert(root.clone(), parts.len());
            }
            parts.push(part);
        }
        let mut seeded = HashMap::new();
        for paragraph in lowered.into_iter().filter(|paragraph| paragraph.source) {
            let part = part_of_root.get(&paragraph.root).copied();
            let mut ordinal = None;
            if let (Some(index), Some(candidate)) = (part, paragraph.ordinal) {
                let views = parts[index].backed.entry(candidate).or_default();
                let viewed = |key: &String| {
                    seeded
                        .get(key)
                        .is_some_and(|seed: &Seeded| seed.root == paragraph.root)
                };
                if !views.iter().any(viewed) {
                    views.push(paragraph.key.clone());
                    ordinal = Some(candidate);
                }
            }
            seeded.insert(
                paragraph.key,
                Seeded {
                    root: paragraph.root,
                    part,
                    ordinal,
                    source_para_id: paragraph.source_para_id,
                },
            );
        }
        Self {
            package_sha256,
            bytes,
            parse_limits: crate::docx_parse::ParseLimits::default(),
            occupied,
            parts,
            roots,
            seeded,
            comment_references,
            seed_states: OnceLock::new(),
            #[cfg(any())]
            reseed_calls: std::sync::atomic::AtomicUsize::new(0),
            own_digest: OnceLock::new(),
            group_pictures: OnceLock::new(),
            render_theme: OnceLock::new(),
            mirror_margins: OnceLock::new(),
            run_size_sources: Mutex::new(BTreeMap::new()),
            run_size_paragraphs: Mutex::new(BTreeMap::new()),
            run_size_seeded: OnceLock::new(),
            run_size_unchanged: Mutex::new(BTreeMap::new()),
        }
    }

    /// The part and occurrence `key` was seeded from, and the rank of its
    /// view among the stories sharing the part, the first seeded first.
    fn view_of(&self, key: &str) -> Option<((usize, u32), usize)> {
        let seed = self.seeded.get(key)?;
        let (part, ordinal) = seed.part.zip(seed.ordinal)?;
        let rank = self.parts[part]
            .backed
            .get(&ordinal)?
            .iter()
            .position(|view| view == key)?;
        Some(((part, ordinal), rank))
    }

    /// Every story as seeded; see [`StoryState`].
    fn seed_states(&self) -> &HashMap<String, Arc<StoryState>> {
        self.seed_states_or(|| self.reseeded(false))
    }

    /// [`Self::seed_states`], taken from `seeded` when not yet known: what a session's stories
    /// hold while unchanged since it seeded them from this package, which seeding a scratch
    /// document again would only repeat.
    fn seed_states_or(
        &self,
        seeded: impl FnOnce() -> SeedStates,
    ) -> &HashMap<String, Arc<StoryState>> {
        if let Some(seeded) = self.seed_states.get() {
            return &seeded.stories;
        }
        let seeded = seeded();
        &self.seed_states.get_or_init(|| seeded).stories
    }

    /// Whether the package was opened under its own digest, the one seeding it again derives
    /// paragraph IDs from.
    fn opened_under_own_digest(&self) -> bool {
        *self
            .own_digest
            .get_or_init(|| crate::docx_edit::seed::package_digest(&self.bytes) == self.package_sha256)
    }

    fn reseeded(&self, selective: bool) -> SeedStates {
        #[cfg(any())]
        self.reseed_calls.fetch_add(1, Ordering::Relaxed);
        let scratch = EditingDoc::new(0);
        if crate::docx_edit::seed::seed_stories_with_limits(&scratch, &self.bytes, &self.parse_limits).is_err()
        {
            return SeedStates::default();
        }
        let txn = scratch.yrs_doc().transact();
        let stories = story_states_within(&scratch, &txn, None).unwrap_or_default();
        let mut seeded = scratch.live_save_seed_states(stories);
        seeded.raw_marks = selective.then(|| scratch.save_raw_marks(&txn));
        seeded
    }

}

/// The retained source package: its bytes, and their digest when known,
/// until an identity read needs the index.
pub(crate) enum SourcePackage {
    Pending(PackageBytes, Option<String>),
    Ready(Arc<SourceIndex>),
}

pub(crate) fn source_index(source: &Mutex<Option<SourcePackage>>) -> Option<Arc<SourceIndex>> {
    let mut source = source.lock().unwrap();
    let index = match source.as_ref()? {
        SourcePackage::Ready(index) => return Some(Arc::clone(index)),
        SourcePackage::Pending(bytes, digest) => {
            crate::docx_edit::seed::source_index(bytes.clone(), digest.clone())
                .ok()
                .map(Arc::new)
        }
    };
    *source = index.clone().map(SourcePackage::Ready);
    index
}

/// What a save projects from one story, compared with the story as seeded
/// to decide whether its part saves as its source bytes.
#[derive(Debug, PartialEq)]
struct StoryState {
    root: String,
    /// Digest of every segment the projection reads: see [`story_fingerprint`].
    fingerprint: [u8; 32],
    /// The story's paragraphs, each with the segments up to and including its pilcrow.
    units: Vec<UnitState>,
    /// Where each comment anchored in the story starts and ends, carets and
    /// ranges over embeds included: the projection's comment markers.
    comments: BTreeMap<String, Vec<(u32, u32)>>,
}

impl StoryState {
}

#[derive(Default)]
pub(crate) struct StoryStateCache {
    generation: u64,
    media: Option<Arc<crate::docx_parse::media::MediaTable>>,
    entries: HashMap<String, CachedStoryState>,
}

struct CachedStoryState {
    revision: u64,
    state: Arc<StoryState>,
    pending_trim: bool,
}

impl StoryStateCache {
    pub(crate) fn clear(&mut self) {
        *self = Self {
            generation: self.generation.wrapping_add(1),
            ..Self::default()
        };
    }

    pub(crate) fn evict_root_changes(
        cache: &Mutex<Self>,
        txn: &TransactionMut<'_>,
        events: &exav_office_base::shim::yrs::types::Events,
    ) {
        for event in events.iter() {
            if let Event::Map(event) = event
                && event.path().is_empty()
            {
                let mut cache = cache.lock().unwrap();
                for story in event.keys(txn).keys() {
                    cache.entries.remove(story.as_ref());
                }
            }
        }
    }
}

/// One paragraph's segments in a story, or the segments after its last pilcrow.
#[derive(Clone, Debug, PartialEq)]
struct UnitState {
    projection: Arc<UnitProjection>,
    segments: Option<Vec<crate::docx_edit::StorySegment>>,
}

#[derive(Debug, PartialEq)]
struct UnitProjection {
    /// The session key of the pilcrow closing the unit.
    key: Option<String>,
    /// Digest of all the unit's segments.
    digest: [u8; 32],
    /// Digest of its table and block content control embeds, which open their own blocks.
    blocks: [u8; 32],
    block_content: Vec<serde_json::Value>,
    content_digest: [u8; 32],
    section_digest: [u8; 32],
    /// Whether the unit holds anything besides those embeds and its pilcrow.
    inline: bool,
    markers: Vec<(u32, String, bool)>,
}

impl std::ops::Deref for UnitState {
    type Target = UnitProjection;

    fn deref(&self) -> &Self::Target {
        &self.projection
    }
}

impl UnitState {
    fn from_projection(
        projection: UnitProjection,
        segments: Vec<crate::docx_edit::StorySegment>,
        seeded: Option<&UnitIndex<'_>>,
    ) -> Self {
        let seed = seeded
            .and_then(|seeded| projection.key.as_deref().and_then(|key| seeded.get(key)))
            .map(|(_, unit)| *unit);
        let segments = if seed.is_some_and(|seed| {
            projection.digest == seed.digest && projection.content_digest == seed.content_digest
        }) {
            None
        } else {
            Some(segments)
        };
        let projection = match seed {
            Some(seed) if projection.same_projection(&seed.projection) => {
                Arc::clone(&seed.projection)
            }
            _ => {
                #[cfg(any())]
                UNIT_PROJECTIONS.with(|count| count.set(count.get() + 1));
                Arc::new(projection)
            }
        };
        Self {
            projection,
            segments,
        }
    }

}

impl UnitProjection {
    fn same_projection(&self, other: &Self) -> bool {
        self.key == other.key
            && self.digest == other.digest
            && self.blocks == other.blocks
            && self.content_digest == other.content_digest
            && self.section_digest == other.section_digest
            && self.inline == other.inline
    }
}

#[derive(Clone, Copy)]
struct SaveSeeds<'a> {
    stories: &'a HashMap<String, Arc<StoryState>>,
    units: &'a UnitIndex<'a>,
}

/// [`story_states_in`] within `budget` bytes, when given one, of media URLs
/// written and of segment text held, each counted at every use; `None` once
/// it runs out.
fn story_states_within(
    doc: &EditingDoc,
    txn: &Transaction<'_>,
    mut budget: Option<usize>,
) -> Option<HashMap<String, Arc<StoryState>>> {
    let (scan, mut comments) = {
        let scan = doc.committed_scan(txn);
        let comments: HashMap<String, BTreeMap<String, Vec<(u32, u32)>>> = scan
            .stories
            .iter()
            .map(|story| {
                let anchors = crate::docx_edit::canonical::story_comment_anchors(txn, story);
                (story.clone(), anchors)
            })
            .collect();
        (scan, comments)
    };
    let mut states = HashMap::new();
    for story in &scan.stories {
        let comments = comments.remove(story).unwrap_or_default();
        let fingerprint = story_fingerprint_within(doc, txn, story, &comments, &mut budget);
        if budget == Some(0) {
            return None;
        }
        let Some((fingerprint, units)) = fingerprint else {
            continue;
        };
        let root = scan.root(story).to_owned();
        let state = Arc::new(StoryState {
            root,
            fingerprint,
            units,
            comments,
        });
        states.insert(story.clone(), state);
    }
    Some(states)
}

fn ordered(value: &Any) -> serde_json::Value {
    match value {
        Any::Map(map) => ordered_map(map.iter()),
        Any::Array(values) => serde_json::Value::Array(values.iter().map(ordered).collect()),
        value => serde_json::to_value(value).unwrap_or(serde_json::Value::Null),
    }
}

fn ordered_map<'a>(entries: impl Iterator<Item = (&'a String, &'a Any)>) -> serde_json::Value {
    let sorted: BTreeMap<&String, serde_json::Value> =
        entries.map(|(key, value)| (key, ordered(value))).collect();
    serde_json::Value::Object(
        sorted
            .into_iter()
            .map(|(key, value)| (key.clone(), value))
            .collect(),
    )
}

/// The pilcrow key that is display state, no part of what a save compares or writes.
const DISPLAY_ONLY: &str = crate::docx_edit::list_definitions::LIST_LEVEL_INDENTS;

/// `segment` as the `[content, attributes]` value a unit keeps for a block embed, map keys sorted.
fn segment_value(segment: &crate::docx_edit::StorySegment) -> serde_json::Value {
    let content = match &segment.content {
        crate::docx_edit::SegmentContent::Text(text) => serde_json::json!({ "text": text }),
        crate::docx_edit::SegmentContent::Pilcrow(properties) => {
            let saved = properties
                .values
                .iter()
                .filter(|(key, _)| key.as_str() != DISPLAY_ONLY);
            serde_json::json!({ "pilcrow": ordered_map(saved) })
        }
        crate::docx_edit::SegmentContent::OtherEmbed { kind, payload } => {
            serde_json::json!({ "embed": kind, "payload": ordered_map(payload.iter()) })
        }
    };
    serde_json::json!([content, ordered_map(segment.attributes.iter())])
}

/// Writes into `entry` the JSON of [`segment_value`], and into `section` the JSON of that value
/// with its pilcrow's section properties left out, or with a null pilcrow when it has none,
/// byte for byte as `serde_json` writes them, without building either value.
/// The bytes of text and strings `segment` holds, each counted at every use:
/// about what [`segment_canonical`] copies of it.
fn segment_text_len(segment: &crate::docx_edit::StorySegment) -> usize {
    let content = match &segment.content {
        crate::docx_edit::SegmentContent::Text(text) => text.len(),
        crate::docx_edit::SegmentContent::Pilcrow(properties) => entries_text_len(&properties.values),
        crate::docx_edit::SegmentContent::OtherEmbed { payload, .. } => entries_text_len(payload),
    };
    content.saturating_add(entries_text_len(&segment.attributes))
}

fn entries_text_len<'a>(entries: impl IntoIterator<Item = (&'a String, &'a Any)>) -> usize {
    entries.into_iter().fold(0, |total, (key, value)| {
        total
            .saturating_add(key.len())
            .saturating_add(any_text_len(value))
    })
}

fn any_text_len(value: &Any) -> usize {
    match value {
        Any::String(text) => text.len(),
        Any::Buffer(bytes) => bytes.len(),
        Any::Array(items) => items
            .iter()
            .fold(0, |total, item| total.saturating_add(any_text_len(item))),
        Any::Map(map) => entries_text_len(map.iter()),
        _ => 8,
    }
}

fn segment_canonical(segment: &crate::docx_edit::StorySegment, entry: &mut Vec<u8>, section: &mut Vec<u8>) {
    entry.clear();
    section.clear();
    match &segment.content {
        crate::docx_edit::SegmentContent::Text(text) => {
            entry.extend_from_slice(b"[{\"text\":");
            write_canonical_str(entry, text);
            entry.push(b'}');
            write_canonical_attributes(entry, segment);
            section.extend_from_slice(b"[{\"pilcrow\":null,");
            section.extend_from_slice(&entry[2..]);
        }
        crate::docx_edit::SegmentContent::OtherEmbed { kind, payload } => {
            entry.extend_from_slice(b"[{\"embed\":");
            write_canonical_str(entry, kind);
            entry.extend_from_slice(b",\"payload\":");
            write_canonical_map(entry, payload.iter(), &[]);
            let end = entry.len();
            entry.push(b'}');
            write_canonical_attributes(entry, segment);
            section.extend_from_slice(&entry[..end]);
            section.extend_from_slice(b",\"pilcrow\":null");
            section.extend_from_slice(&entry[end..]);
        }
        crate::docx_edit::SegmentContent::Pilcrow(properties) => {
            entry.extend_from_slice(b"[{\"pilcrow\":");
            write_canonical_map(entry, properties.values.iter(), &[DISPLAY_ONLY]);
            let end = entry.len();
            entry.push(b'}');
            write_canonical_attributes(entry, segment);
            section.extend_from_slice(b"[{\"pilcrow\":");
            write_canonical_map(
                section,
                properties.values.iter(),
                &[
                    "sectPr",
                    "_sectionProperties",
                    "sectionBreakType",
                    DISPLAY_ONLY,
                ],
            );
            section.extend_from_slice(&entry[end..]);
        }
    }
}

fn write_canonical_attributes(out: &mut Vec<u8>, segment: &crate::docx_edit::StorySegment) {
    out.push(b',');
    write_canonical_map(out, segment.attributes.iter(), &[]);
    out.push(b']');
}

fn write_canonical_str(out: &mut Vec<u8>, value: &str) {
    serde_json::to_writer(&mut *out, value).expect("JSON writes to a Vec");
}

/// Writes `entries` but those in `skip` as a JSON object, in key order.
fn write_canonical_map<'a>(
    out: &mut Vec<u8>,
    entries: impl Iterator<Item = (&'a String, &'a Any)>,
    skip: &[&str],
) {
    let mut sorted: Vec<_> = entries
        .filter(|(key, _)| !skip.contains(&key.as_str()))
        .collect();
    sorted.sort_unstable_by_key(|(key, _)| *key);
    out.push(b'{');
    for (index, (key, value)) in sorted.into_iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        write_canonical_str(out, key);
        out.push(b':');
        write_canonical(out, value);
    }
    out.push(b'}');
}

/// Writes the JSON of [`ordered`] of `value`.
fn write_canonical(out: &mut Vec<u8>, value: &Any) {
    match value {
        Any::Map(map) => write_canonical_map(out, map.iter(), &[]),
        Any::Array(values) => {
            out.push(b'[');
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_canonical(out, value);
            }
            out.push(b']');
        }
        value => serde_json::to_writer(&mut *out, value).expect("JSON writes to a Vec"),
    }
}

/// Embed payload keys, per embed kind, that only steer display. Saves never write them, so they
/// never mark a paragraph changed.
const DISPLAY_ONLY_KEYS: &[(&str, &[&str])] = &[
    ("image", &["horizontalRule"]),
    ("opaqueDrawing", &["preview", "previews", "textBoxJson"]),
];

fn display_only_keys(kind: &str) -> &'static [&'static str] {
    DISPLAY_ONLY_KEYS
        .iter()
        .find(|(listed, _)| *listed == kind)
        .map_or(&[], |(_, keys)| keys)
}

/// The embed kind of the payload held under `key` in a map: an item's `payload` takes the item's
/// `embedKind` or `kind`, and an opaque drawing's `preview` / `previews` are pictures.
fn nested_kind<'a>(parent: Option<&str>, key: &str, item_kind: Option<&'a str>) -> Option<&'a str> {
    match key {
        "payload" => item_kind,
        "preview" | "previews" if parent == Some("opaqueDrawing") => Some("image"),
        _ => None,
    }
}

/// `value`, the payload of a `kind` embed when `kind` is set, without its [`DISPLAY_ONLY_KEYS`]
/// at any depth; `None` when it holds none. Payloads inside JSON strings are not inspected.
fn without_display_only_keys(kind: Option<&str>, value: &Any) -> Option<Any> {
    match value {
        Any::Array(items) => {
            let stripped: Vec<_> = items
                .iter()
                .map(|item| without_display_only_keys(kind, item))
                .collect();
            stripped.iter().any(Option::is_some).then(|| {
                Any::Array(
                    items
                        .iter()
                        .zip(stripped)
                        .map(|(item, stripped)| stripped.unwrap_or_else(|| item.clone()))
                        .collect(),
                )
            })
        }
        Any::Map(map) => {
            let mut stripped: Option<HashMap<String, Any>> = None;
            let removed = kind.map_or(&[][..], display_only_keys);
            for key in removed {
                if map.contains_key(*key) {
                    stripped.get_or_insert_with(|| (**map).clone()).remove(*key);
                }
            }
            let item_kind = ["embedKind", "kind"]
                .iter()
                .find_map(|key| match map.get(*key) {
                    Some(Any::String(kind)) => Some(&**kind),
                    _ => None,
                });
            for (key, child) in map
                .iter()
                .filter(|(key, _)| !removed.contains(&key.as_str()))
            {
                if let Some(child) =
                    without_display_only_keys(nested_kind(kind, key, item_kind), child)
                {
                    stripped
                        .get_or_insert_with(|| (**map).clone())
                        .insert(key.clone(), child);
                }
            }
            stripped.map(|map| Any::Map(Arc::new(map)))
        }
        _ => None,
    }
}

/// Removes [`DISPLAY_ONLY_KEYS`] from every embed payload, including the embeds nested in content
/// control content, field result projections and opaque drawing previews, before hashing.
fn strip_display_only_keys(segments: &mut [crate::docx_edit::StorySegment]) {
    for segment in segments {
        let crate::docx_edit::SegmentContent::OtherEmbed { kind, payload } = &mut segment.content else {
            continue;
        };
        for key in display_only_keys(kind) {
            payload.remove(*key);
        }
        for (key, value) in payload.iter_mut() {
            if let Some(stripped) =
                without_display_only_keys(nested_kind(Some(kind.as_str()), key, None), value)
            {
                *value = stripped;
            }
        }
    }
}

#[cfg(any())]
thread_local! {
    pub(crate) static STORY_FINGERPRINTS: std::cell::Cell<usize> = const {
        std::cell::Cell::new(0)
    };
    static UNIT_PROJECTIONS: std::cell::Cell<usize> = const {
        std::cell::Cell::new(0)
    };
    static PART_XML_READS: std::cell::Cell<usize> = const {
        std::cell::Cell::new(0)
    };
    pub(crate) static RUN_SIZE_FINGERPRINTS: std::cell::Cell<usize> = const {
        std::cell::Cell::new(0)
    };
    pub(crate) static RUN_SIZE_SOURCE_PARTS: std::cell::Cell<usize> = const {
        std::cell::Cell::new(0)
    };
    pub(crate) static RUN_SIZE_SEEDED_SNAPSHOTS: std::cell::Cell<usize> = const {
        std::cell::Cell::new(0)
    };
}

#[derive(Default)]
struct UnitDigest(exav_office_base::shim::sha2::Sha256);

impl UnitDigest {
    fn segment(&mut self, bytes: &[u8]) {
        use exav_office_base::shim::sha2::Digest;
        self.0.update(bytes);
        self.0.update(b"\n");
    }

    fn marker(&mut self, relative: u32, key: &str, end: bool) -> Option<Vec<u8>> {
        use exav_office_base::shim::sha2::Digest;
        let bytes = serde_json::to_vec(&(relative, key, end)).ok()?;
        self.0.update(&bytes);
        Some(bytes)
    }

    fn finish(self) -> [u8; 32] {
        use exav_office_base::shim::sha2::Digest;
        self.0.finalize().into()
    }
}

fn run_size_media(value: &Any) -> bool {
    match value {
        Any::String(value) => value.contains("media:"),
        Any::Array(values) => values.iter().any(run_size_media),
        Any::Map(values) => values.values().any(run_size_media),
        _ => false,
    }
}

pub(crate) fn run_size_fingerprint<'a>(
    segments: impl Iterator<Item = crate::docx_edit::StorySegment>,
    markers: impl Iterator<Item = (u32, &'a str, bool)>,
) -> Option<[u8; 32]> {
    #[cfg(any())]
    RUN_SIZE_FINGERPRINTS.with(|count| count.set(count.get() + 1));
    let mut segments: Vec<_> = segments.collect();
    strip_display_only_keys(&mut segments);
    let mut digest = UnitDigest::default();
    let mut bytes = Vec::new();
    let mut section = Vec::new();
    let mut closed = false;
    for segment in segments {
        if closed || segment.attributes.values().any(run_size_media) {
            return None;
        }
        match &segment.content {
            crate::docx_edit::SegmentContent::Pilcrow(properties) => {
                if properties.values.values().any(run_size_media) {
                    return None;
                }
                closed = true;
            }
            crate::docx_edit::SegmentContent::OtherEmbed { kind, payload } => {
                if kind != "field" || payload.values().any(run_size_media) {
                    return None;
                }
            }
            _ => {}
        }
        segment_canonical(&segment, &mut bytes, &mut section);
        digest.segment(&bytes);
    }
    if !closed {
        return None;
    }
    for (relative, key, end) in markers {
        digest.marker(relative, key, end)?;
    }
    Some(digest.finish())
}

/// Each paragraph's [`UnitState`] and the SHA-256 of their digests in order,
/// hashing the story's save segments with media tokens expanded; takes the
/// media URLs it writes and the segment text it hashes off `budget` when
/// given one, which it leaves at `Some(0)` once spent.
fn story_fingerprint_within(
    doc: &EditingDoc,
    txn: &Transaction<'_>,
    story: &str,
    comments: &BTreeMap<String, Vec<(u32, u32)>>,
    budget: &mut Option<usize>,
) -> Option<([u8; 32], Vec<UnitState>)> {
    story_fingerprint_for_save(doc, txn, story, comments, budget, None)
        .map(|(fingerprint, units, _)| (fingerprint, units))
}

fn story_fingerprint_for_save(
    doc: &EditingDoc,
    txn: &Transaction<'_>,
    story: &str,
    comments: &BTreeMap<String, Vec<(u32, u32)>>,
    budget: &mut Option<usize>,
    seeded: Option<SaveSeeds<'_>>,
) -> Option<([u8; 32], Vec<UnitState>, bool)> {
    let mut fingerprint = StoryFingerprint::start(
        doc,
        txn,
        story,
        comments,
        *budget,
        seeded,
        PRIME_SLICE_SEGMENTS,
    )?;
    fingerprint.advance(txn, budget, usize::MAX)?;
    fingerprint.finish()
}

/// Story segments read per slice.
const PRIME_SLICE_SEGMENTS: usize = 512;
const PRIME_SEGMENT_COST: usize = 64;
/// The product worker's save seed caps (`residentEngineWorker.ts`).
#[cfg_attr(not(any()), allow(dead_code))]
const SAVE_SEED_MAX_PARAGRAPHS: u32 = 4096;
#[cfg_attr(not(any()), allow(dead_code))]
const SAVE_SEED_MAX_INFLATED_BYTES: u32 = 16 * 1024 * 1024;

/// A save seed state prime in progress between slices.
pub(crate) struct PrimeProgress {
    epoch: u64,
    max_paragraphs: u32,
    phase: PrimePhase,
    budget: Option<usize>,
    stories: std::collections::VecDeque<String>,
    roots: HashMap<String, String>,
    anchors: HashMap<String, crate::docx_edit::canonical::CommentAnchors>,
    comments: HashMap<String, BTreeMap<String, Vec<(u32, u32)>>>,
    states: HashMap<String, Arc<StoryState>>,
    current: Option<(String, StoryFingerprint<'static>)>,
    scan: Option<ScanBuilder>,
    kept: HashMap<String, Vec<crate::docx_edit::PendingSegment>>,
}

/// The setup step a prime takes next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PrimePhase {
    Scan,
    Anchors,
    Stories,
}

/// A story's [`story_fingerprint_for_save`], taken a few segments at a time.
struct StoryFingerprint<'a> {
    story: String,
    seeded: Option<SaveSeeds<'a>>,
    cursor: crate::docx_edit::StorySegmentCursor,
    vanished: bool,
    chunk: usize,
    media: Option<Arc<crate::docx_parse::media::MediaTable>>,
    urls: crate::docx_edit::media::SegmentDataUrls,
    text: usize,
    segments: std::vec::IntoIter<crate::docx_edit::StorySegment>,
    boundaries: std::iter::Peekable<std::vec::IntoIter<(u32, String, bool)>>,
    units: Vec<UnitState>,
    unit: UnitDigest,
    blocks: exav_office_base::shim::sha2::Sha256,
    block_content: Vec<serde_json::Value>,
    inline_content: exav_office_base::shim::sha2::Sha256,
    section_content: exav_office_base::shim::sha2::Sha256,
    inline: bool,
    unit_segments: Vec<crate::docx_edit::StorySegment>,
    markers: Vec<(u32, String, bool)>,
    block_positions: Vec<u32>,
    start: u32,
    position: u32,
    bytes: Vec<u8>,
    section_bytes: Vec<u8>,
    /// The cost charged over every [`Self::advance`] call, counted as each segment goes in.
    charged: u64,
}

impl<'a> StoryFingerprint<'a> {
    fn start(
        doc: &EditingDoc,
        txn: &Transaction<'_>,
        story: &str,
        comments: &BTreeMap<String, Vec<(u32, u32)>>,
        budget: Option<usize>,
        seeded: Option<SaveSeeds<'a>>,
        chunk: usize,
    ) -> Option<Self> {
        let cursor = || doc.story_segment_cursor_in(txn, story).ok();
        Self::start_from(doc, story, comments, budget, seeded, chunk, cursor)
    }

    /// [`Self::start`] over the segments `cursor` gives.
    fn start_from(
        doc: &EditingDoc,
        story: &str,
        comments: &BTreeMap<String, Vec<(u32, u32)>>,
        budget: Option<usize>,
        seeded: Option<SaveSeeds<'a>>,
        chunk: usize,
        cursor: impl FnOnce() -> Option<crate::docx_edit::StorySegmentCursor>,
    ) -> Option<Self> {
        use exav_office_base::shim::sha2::Digest;
        #[cfg(any())]
        STORY_FINGERPRINTS.with(|count| count.set(count.get() + 1));
        let cursor = cursor()?;
        let mut boundaries: Vec<(u32, String, bool)> = comments
            .iter()
            .flat_map(|(key, anchors)| {
                anchors.iter().flat_map(move |(start, end)| {
                    [(*start, key.clone(), false), (*end, key.clone(), true)]
                })
            })
            .collect();
        boundaries.sort_unstable();
        Some(Self {
            story: story.to_owned(),
            seeded,
            cursor,
            vanished: false,
            chunk: chunk.max(1),
            media: doc.media_table(),
            urls: crate::docx_edit::media::SegmentDataUrls::new(budget),
            text: 0,
            segments: Vec::new().into_iter(),
            boundaries: boundaries.into_iter().peekable(),
            units: Vec::new(),
            unit: UnitDigest::default(),
            blocks: exav_office_base::shim::sha2::Sha256::new(),
            block_content: Vec::new(),
            inline_content: exav_office_base::shim::sha2::Sha256::new(),
            section_content: exav_office_base::shim::sha2::Sha256::new(),
            inline: false,
            unit_segments: Vec::new(),
            markers: Vec::new(),
            block_positions: Vec::new(),
            start: 0,
            position: 0,
            bytes: Vec::new(),
            section_bytes: Vec::new(),
            charged: 0,
        })
    }

    /// Digests segments until about `max_bytes` canonical bytes went in, answering whether every
    /// segment did and how many bytes this call digested; `None` where the whole story yields
    /// none.
    fn advance(
        &mut self,
        txn: &Transaction<'_>,
        budget: &mut Option<usize>,
        max_bytes: usize,
    ) -> Option<(bool, usize)> {
        use exav_office_base::shim::sha2::Digest;
        let seeded_units = self
            .seeded
            .map(|seeded| seeded.units)
            .filter(|units| units.unique);
        let mut digested = 0usize;
        while let Some(segment) = self.next_segment(txn, budget)? {
            segment_canonical(&segment, &mut self.bytes, &mut self.section_bytes);
            let segment_bytes = self.bytes.len() + PRIME_SEGMENT_COST;
            digested = digested.saturating_add(segment_bytes);
            self.charged = self.charged.saturating_add(segment_bytes as u64);
            self.unit.segment(&self.bytes);
            self.section_content.update(&self.section_bytes);
            self.section_content.update(b"\n");
            let block = matches!(&segment.content, crate::docx_edit::SegmentContent::OtherEmbed { kind, .. }
                if matches!(kind.as_str(), "table" | "blockSdt"));
            if !block {
                self.inline_content.update(&self.bytes);
                self.inline_content.update(b"\n");
            }
            self.position += match &segment.content {
                crate::docx_edit::SegmentContent::Text(text) => {
                    u32::try_from(text.encode_utf16().count()).ok()?
                }
                _ => 1,
            };
            if block {
                self.block_positions.push(self.position - self.start - 1);
            } else {
                self.unit_segments.push(segment.clone());
            }
            match &segment.content {
                crate::docx_edit::SegmentContent::Pilcrow(properties) => {
                    let position = self.position;
                    while let Some((at, key, end)) =
                        self.boundaries.next_if(|(at, ..)| *at < position)
                    {
                        let marker = self.unit.marker(at - self.start, &key, end)?;
                        let relative = at - self.start;
                        let excluded =
                            self.block_positions.partition_point(|&at| at < relative) as u32;
                        self.markers.push((relative - excluded, key, end));
                        self.section_content.update(&marker);
                        self.inline_content.update(&marker);
                    }
                    self.start = self.position;
                    self.block_positions.clear();
                    self.units.push(UnitState::from_projection(
                        UnitProjection {
                            key: Some(properties.para_id.clone()),
                            digest: std::mem::take(&mut self.unit).finish(),
                            blocks: std::mem::take(&mut self.blocks).finalize().into(),
                            block_content: std::mem::take(&mut self.block_content),
                            content_digest: std::mem::take(&mut self.inline_content)
                                .finalize()
                                .into(),
                            section_digest: std::mem::take(&mut self.section_content)
                                .finalize()
                                .into(),
                            inline: std::mem::take(&mut self.inline),
                            markers: std::mem::take(&mut self.markers),
                        },
                        std::mem::take(&mut self.unit_segments),
                        seeded_units,
                    ));
                }
                crate::docx_edit::SegmentContent::OtherEmbed { kind, .. }
                    if matches!(kind.as_str(), "table" | "blockSdt") =>
                {
                    self.blocks.update(&self.bytes);
                    self.blocks.update(b"\n");
                    self.block_content.push(segment_value(&segment));
                }
                _ => self.inline = true,
            }
            if digested >= max_bytes {
                let done = self.segments.as_slice().is_empty() && self.cursor.is_empty();
                return Some((done, digested));
            }
        }
        Some((true, digested))
    }

    /// The story's next segment, ready to digest.
    fn next_segment(
        &mut self,
        txn: &Transaction<'_>,
        budget: &mut Option<usize>,
    ) -> Option<Option<crate::docx_edit::StorySegment>> {
        if self.segments.as_slice().is_empty() {
            let Some(mut chunk) = self.cursor.next_chunk(txn, self.chunk) else {
                self.vanished = true;
                return None;
            };
            if chunk.is_empty() {
                return Some(None);
            }
            strip_display_only_keys(&mut chunk);
            if let Some(media) = self.media.clone() {
                self.urls.write(&mut chunk, &media);
                if self.urls.failed() || self.urls.spent() {
                    return self.decline(txn, budget);
                }
            }
            self.segments = chunk.into_iter();
        }
        let Some(segment) = self.segments.next() else {
            return Some(None);
        };
        if let Some(left) = self.urls.budget() {
            let text = self.text.saturating_add(segment_text_len(&segment));
            let Some(rest) = left.checked_sub(text) else {
                return self.decline(txn, budget);
            };
            self.text = text;
            *budget = Some(rest);
        }
        Some(Some(segment))
    }

    /// Ends a story that yields nothing.
    fn decline(
        &mut self,
        txn: &Transaction<'_>,
        budget: &mut Option<usize>,
    ) -> Option<Option<crate::docx_edit::StorySegment>> {
        if budget.is_none() {
            return None;
        }
        if let Some(media) = self.media.clone() {
            while !self.urls.spent() {
                let Some(mut chunk) = self.cursor.next_chunk(txn, self.chunk) else {
                    self.vanished = true;
                    return None;
                };
                if chunk.is_empty() {
                    break;
                }
                strip_display_only_keys(&mut chunk);
                self.urls.write(&mut chunk, &media);
            }
        }
        *budget = Some(match self.urls.budget() {
            Some(left) if self.urls.failed() => left,
            _ => 0,
        });
        None
    }

    fn finish(mut self) -> Option<([u8; 32], Vec<UnitState>, bool)> {
        use exav_office_base::shim::sha2::{Digest, Sha256};
        let seeded_units = self
            .seeded
            .map(|seeded| seeded.units)
            .filter(|units| units.unique);
        for (at, key, end) in self.boundaries.by_ref() {
            let marker = self.unit.marker(at.saturating_sub(self.start), &key, end)?;
            let relative = at.saturating_sub(self.start);
            let excluded = self.block_positions.partition_point(|&at| at < relative) as u32;
            self.markers
                .push((relative.saturating_sub(excluded), key, end));
            self.section_content.update(&marker);
            self.inline_content.update(&marker);
        }
        let trailing = self.unit.finish();
        let empty: [u8; 32] = Sha256::new().finalize().into();
        let mut units = self.units;
        if trailing != empty {
            units.push(UnitState::from_projection(
                UnitProjection {
                    key: None,
                    digest: trailing,
                    blocks: self.blocks.finalize().into(),
                    block_content: self.block_content,
                    content_digest: self.inline_content.finalize().into(),
                    section_digest: self.section_content.finalize().into(),
                    inline: self.inline,
                    markers: self.markers,
                },
                self.unit_segments,
                seeded_units,
            ));
        }
        let mut hasher = Sha256::new();
        let seed = self
            .seeded
            .and_then(|seeded| seeded.stories.get(&self.story));
        let mut same_seed = seed.is_some_and(|seed| seed.units.len() == units.len());
        for (index, unit) in units.iter().enumerate() {
            hasher.update(unit.digest);
            same_seed = same_seed
                && seed.is_some_and(|seed| {
                    Arc::ptr_eq(&unit.projection, &seed.units[index].projection)
                });
        }
        Some((hasher.finalize().into(), units, same_seed))
    }
}

fn valid(value: Option<String>) -> Option<String> {
    value.filter(|value| parse_paragraph_id(value).is_some())
}

struct Pilcrow {
    story: String,
    key: String,
    map: MapRef,
    allocated: Option<String>,
    source: Option<String>,
    synthetic: bool,
    /// The paragraph holds text or inline content, not only block embeds.
    content: bool,
}

impl Pilcrow {
    fn read<T: ReadTxn>(story: &str, map: MapRef, txn: &T) -> Self {
        Self {
            story: story.to_owned(),
            key: map_string(&map, txn, PARA_ID).unwrap_or_default(),
            allocated: valid(map_string(&map, txn, OOXML_PARA_ID)),
            source: valid(map_string(&map, txn, SOURCE_PARA_ID)),
            synthetic: map_string(&map, txn, PARA_ORIGIN).as_deref() == Some(SYNTHETIC),
            content: false,
            map,
        }
    }

    /// The ID it saves with, and whether it is the source ID seeding recorded.
    fn saved_id(&self, source: Option<&SourceIndex>) -> Option<(String, bool)> {
        self.allocated
            .clone()
            .map(|id| (id, false))
            .or_else(|| self.source.clone().map(|id| (id, true)))
            .or_else(|| {
                valid(source?.seeded.get(&self.key)?.source_para_id.clone()).map(|id| (id, true))
            })
    }
}

/// How many paragraphs each session key closes across every story.
pub(crate) fn paragraph_key_counts<T: ReadTxn>(txn: &T) -> HashMap<String, usize> {
    let mut counts = HashMap::new();
    for pilcrow in Scan::new(txn).pilcrows {
        *counts.entry(pilcrow.key).or_insert(0) += 1;
    }
    counts
}

/// Every story and pilcrow, stories in sorted order, plus each nested story's parent.
pub(crate) struct Scan {
    stories: Vec<String>,
    pilcrows: Vec<Pilcrow>,
    parents: HashMap<String, String>,
}

impl Scan {
    fn new<T: ReadTxn>(txn: &T) -> Self {
        let mut scan = Self {
            stories: Vec::new(),
            pilcrows: Vec::new(),
            parents: HashMap::new(),
        };
        let Some(stories) = txn.get_map(STORIES) else {
            return scan;
        };
        let mut texts: Vec<(String, TextRef)> = crate::docx_edit::live_stories(&stories, txn)
            .filter_map(|(id, value)| match value {
                Out::YText(text) => Some((id.to_string(), text)),
                _ => None,
            })
            .collect();
        crate::docx_edit::sort::sort_by(&mut texts, &|left, right| left.0.cmp(&right.0));
        for (story, text) in texts {
            let mut content = false;
            for diff in text.diff(txn, YChange::identity) {
                exav_office_base::ooxml_opc::progress::tick();
                let Out::YMap(map) = diff.insert else {
                    content = true;
                    continue;
                };
                match map_string(&map, txn, KIND_KEY).as_deref() {
                    Some(crate::docx_edit::PILCROW_KIND) => {
                        let mut pilcrow = Pilcrow::read(&story, map, txn);
                        pilcrow.content = std::mem::take(&mut content);
                        scan.pilcrows.push(pilcrow);
                    }
                    Some("table") => {
                        let Some(Out::Any(Any::Array(rows))) = map.get(txn, "rows") else {
                            continue;
                        };
                        for row in rows.iter() {
                            let Any::Map(row) = row else { continue };
                            let Some(Any::Array(cells)) = row.get("cells") else {
                                continue;
                            };
                            for cell in cells.iter() {
                                if let Any::Map(cell) = cell
                                    && let Some(Any::String(child)) = cell.get("story")
                                {
                                    scan.parents.insert(child.to_string(), story.clone());
                                }
                            }
                        }
                    }
                    Some("blockSdt") => {
                        if let Some(child) = map_string(&map, txn, "story") {
                            scan.parents.insert(child, story.clone());
                        }
                    }
                    _ => content = true,
                }
            }
            scan.stories.push(story);
        }
        scan
    }

    /// The root story a story is nested in, itself when it is a root.
    fn root<'a>(&'a self, mut story: &'a str) -> &'a str {
        for _ in 0..=self.parents.len() {
            match self.parents.get(story) {
                Some(parent) => story = parent,
                None => break,
            }
        }
        story
    }
}

/// A [`Pilcrow`] read in an earlier slice, its map held as a hook.
struct HookedPilcrow {
    story: String,
    key: String,
    hook: exav_office_base::shim::yrs::Hook<MapRef>,
    allocated: Option<String>,
    source: Option<String>,
    synthetic: bool,
    content: bool,
}

impl HookedPilcrow {
}

/// [`Scan::new`] taken a few segments at a time, holding no yrs reference between calls.
struct ScanBuilder {
    stories: Vec<String>,
    next: usize,
    current: Option<Vec<crate::docx_edit::PendingSegment>>,
    position: usize,
    content: bool,
    pilcrows: Vec<HookedPilcrow>,
    parents: HashMap<String, String>,
    kept: HashMap<String, Vec<crate::docx_edit::PendingSegment>>,
}

impl ScanBuilder {
}

/// The [`Scan`] of the last committed state read, with the epoch it was read at.
#[derive(Default)]
pub(crate) struct ScanCache(Mutex<Option<(u64, Arc<Scan>)>>);

struct Claim {
    owner: String,
    origin: ParagraphIdOrigin,
    published: bool,
}

fn claims<T: ReadTxn>(txn: &T) -> HashMap<u32, Vec<Claim>> {
    let mut claims: HashMap<u32, Vec<Claim>> = HashMap::new();
    let Some(map) = txn.get_map(PARAGRAPH_IDS) else {
        return claims;
    };
    for (key, value) in map.iter(txn) {
        let Some((id, owner)) = key.split_once('/') else {
            continue;
        };
        let (Some(id), Out::Any(Any::Map(value))) = (parse_paragraph_id(id), value) else {
            continue;
        };
        claims.entry(id).or_default().push(Claim {
            owner: owner.to_owned(),
            origin: match value.get("origin") {
                Some(Any::String(origin)) => ParagraphIdOrigin::parse(origin),
                _ => ParagraphIdOrigin::Authored,
            },
            published: matches!(value.get("published"), Some(Any::Bool(true))),
        });
    }
    claims
}

/// Claims `id` for `owner` and binds it to `pilcrow`.
fn attach(
    txn: &mut TransactionMut<'_>,
    pilcrow: &MapRef,
    owner: &str,
    id: &str,
    origin: ParagraphIdOrigin,
) {
    record_claim(txn, id, owner, origin, false);
    pilcrow.insert(txn, OOXML_PARA_ID, id);
}

fn source_assignments<T: ReadTxn>(txn: &T) -> HashMap<String, String> {
    txn.get_map(SOURCE_PARAGRAPH_IDS)
        .map(|map| {
            map.iter(txn)
                .filter_map(|(key, value)| match value {
                    Out::Any(Any::String(id)) if parse_paragraph_id(&id).is_some() => {
                        Some((key.to_owned(), id.to_string()))
                    }
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

fn record_claim(
    txn: &mut TransactionMut<'_>,
    id: &str,
    owner: &str,
    origin: ParagraphIdOrigin,
    published: bool,
) {
    txn.get_map(PARAGRAPH_IDS)
        .expect("paragraph IDs root is declared by EditingDoc::new")
        .insert(
            txn,
            format!("{id}/{owner}"),
            Any::Map(Arc::new(HashMap::from([
                ("origin".to_owned(), Any::from(origin.as_str())),
                ("published".to_owned(), Any::Bool(published)),
            ]))),
        );
}

/// Every Word paragraph ID and session key this replica has seen, whether
/// current, claimed, assigned or since deleted, and every pilcrow seeded as
/// editor-only. Built on first use and kept current by [`observe_seen`];
/// entries only accumulate, so a deleted identity stays reserved and a
/// promotion that undo reverts is found again.
#[derive(Default)]
pub(crate) struct Seen {
    ids: HashSet<u32>,
    keys: HashSet<String>,
    /// Pilcrows seeded as editor-only, with their stories.
    synthetic: Vec<(String, MapRef)>,
}

pub(crate) type SeenCell = Arc<Mutex<Option<Seen>>>;

/// The keys and Word paragraph IDs of a [`Seen`].
#[derive(Clone)]
pub(crate) struct SeenIds {
    ids: HashSet<u32>,
    keys: HashSet<String>,
}

impl EditingDoc {
}

impl Seen {
    pub(crate) fn scan<T: ReadTxn>(txn: &T) -> Self {
        let mut seen = Self::default();
        for pilcrow in Scan::new(txn).pilcrows {
            seen.add(&pilcrow);
        }
        for (id, owners) in claims(txn) {
            seen.ids.insert(id);
            seen.keys
                .extend(owners.into_iter().map(|claim| claim.owner));
        }
        seen.ids.extend(
            source_assignments(txn)
                .values()
                .filter_map(|id| parse_paragraph_id(id)),
        );
        seen
    }

    fn add(&mut self, pilcrow: &Pilcrow) {
        self.keys.insert(pilcrow.key.clone());
        for id in [&pilcrow.allocated, &pilcrow.source].into_iter().flatten() {
            self.ids.extend(parse_paragraph_id(id));
        }
        if pilcrow.synthetic && !self.synthetic.iter().any(|(_, map)| *map == pilcrow.map) {
            self.synthetic
                .push((pilcrow.story.clone(), pilcrow.map.clone()));
        }
    }

    fn add_story<T: ReadTxn>(&mut self, story: &str, text: &TextRef, txn: &T) {
        for diff in text.diff(txn, YChange::identity) {
            if let Out::YMap(map) = diff.insert
                && map_string(&map, txn, KIND_KEY).as_deref() == Some(crate::docx_edit::PILCROW_KIND)
            {
                self.add(&Pilcrow::read(story, map, txn));
            }
        }
    }
}

/// Keeps a replica's [`Seen`] identities current once they are first read:
/// stories as they are added, and every claim and assignment. A pilcrow
/// inserted into an existing story or re-keyed carries a copied identity or
/// one allocated, and so claimed, already.
pub(crate) fn observe_seen(doc: &Doc, cell: &SeenCell) -> Vec<Subscription> {
    let (stories, claimed, assigned) = {
        let txn = doc.transact();
        (
            txn.get_map(STORIES),
            txn.get_map(PARAGRAPH_IDS),
            txn.get_map(SOURCE_PARAGRAPH_IDS),
        )
    };
    let mut subscriptions = Vec::new();
    if let Some(stories) = stories {
        let cell = Arc::clone(cell);
        subscriptions.push(stories.observe(move |txn, event| {
            if let Some(seen) = cell.lock().unwrap().as_mut() {
                for (story, change) in event.keys(txn) {
                    if let EntryChange::Inserted(Out::YText(text))
                    | EntryChange::Updated(_, Out::YText(text)) = change
                    {
                        seen.add_story(story, text, txn);
                    }
                }
            }
        }));
    }
    if let Some(claimed) = claimed {
        let cell = Arc::clone(cell);
        subscriptions.push(claimed.observe(move |txn, event| {
            if let Some(seen) = cell.lock().unwrap().as_mut() {
                for key in event.keys(txn).keys() {
                    if let Some((id, owner)) = key.split_once('/') {
                        seen.ids.extend(parse_paragraph_id(id));
                        seen.keys.insert(owner.to_owned());
                    }
                }
            }
        }));
    }
    if let Some(assigned) = assigned {
        let cell = Arc::clone(cell);
        subscriptions.push(assigned.observe(move |txn, event| {
            if let Some(seen) = cell.lock().unwrap().as_mut() {
                for change in event.keys(txn).values() {
                    if let EntryChange::Inserted(Out::Any(Any::String(id)))
                    | EntryChange::Updated(_, Out::Any(Any::String(id))) = change
                    {
                        seen.ids.extend(parse_paragraph_id(id));
                    }
                }
            }
        }));
    }
    subscriptions
}

/// Allocates Word paragraph IDs and session keys that no current, reserved,
/// assigned or source identity uses.
pub(crate) struct IdAllocator {
    seen: SeenCell,
    source: Option<Arc<SourceIndex>>,
}

impl IdAllocator {
    pub(crate) fn new<T: ReadTxn>(doc: &EditingDoc, txn: &T) -> Self {
        doc.with_seen(txn, |_| ());
        Self {
            seen: doc.seen_cell(),
            source: doc.source_index(),
        }
    }

    fn allocate(&mut self, owner: &str) -> String {
        let mut guard = self.seen.lock().unwrap();
        let seen = guard
            .as_mut()
            .expect("IdAllocator::new builds the seen identities");
        let source = self.source.as_deref();
        let id = allocate_paragraph_id_where(owner, |id| {
            seen.ids.contains(&id) || source.is_some_and(|source| source.occupied.contains(&id))
        })
        .expect("the paragraph ID space outnumbers every document's paragraphs");
        seen.ids.insert(id);
        format_paragraph_id(id)
    }

    /// The next `clientId:counter` key no paragraph has carried.
    pub(crate) fn session_key<T: ReadTxn>(&mut self, doc: &EditingDoc, txn: &T) -> String {
        let mut guard = self.seen.lock().unwrap();
        let seen = guard
            .as_mut()
            .expect("IdAllocator::new builds the seen identities");
        loop {
            let key = doc.next_id(txn);
            if seen.keys.insert(key.clone()) {
                return key;
            }
        }
    }

    /// Allocates, claims and binds a fresh ID to `pilcrow`.
    pub(crate) fn bind(
        &mut self,
        txn: &mut TransactionMut<'_>,
        pilcrow: &MapRef,
        owner: &str,
        origin: ParagraphIdOrigin,
    ) -> String {
        let id = self.allocate(owner);
        attach(txn, pilcrow, owner, &id, origin);
        id
    }

}

/// Makes an editor-only paragraph authored content in the mutation that
/// authors into it: it loses the synthetic marker and is allocated its own
/// Word paragraph ID.
pub(crate) fn promote(doc: &EditingDoc, txn: &mut TransactionMut<'_>, pilcrow: &MapRef) {
    if map_string(pilcrow, txn, PARA_ORIGIN).as_deref() != Some(SYNTHETIC) {
        return;
    }
    pilcrow.remove(txn, PARA_ORIGIN);
    let key = map_string(pilcrow, txn, PARA_ID).unwrap_or_default();
    IdAllocator::new(doc, txn).bind(txn, pilcrow, &key, ParagraphIdOrigin::Authored);
}

/// [`promote`] for an edit at story unit `index`. Editor-only paragraphs are
/// empty and end their story, so only an edit at a story's final unit can
/// author into one; whether a seeded one still is editor-only is read from
/// its replicated marker.
pub(crate) fn promote_at(
    doc: &EditingDoc,
    txn: &mut TransactionMut<'_>,
    story_id: &str,
    story: &TextRef,
    index: u32,
) {
    if index + 1 == story.len(txn) {
        promote_story(doc, txn, story_id);
    }
}

/// [`promote`] for an edit that authored into the paragraph ending `story_id`.
pub(crate) fn promote_story(doc: &EditingDoc, txn: &mut TransactionMut<'_>, story_id: &str) {
    let seeded: Vec<MapRef> = doc.with_seen(&*txn, |seen| {
        seen.synthetic
            .iter()
            .filter(|(story, _)| story == story_id)
            .map(|(_, pilcrow)| pilcrow.clone())
            .collect()
    });
    for pilcrow in seeded {
        promote(doc, txn, &pilcrow);
    }
}

impl EditingDoc {
    /// [`Scan::new`] over the committed state `txn` reads, shared by every
    /// read-only query until the next committed change.
    fn committed_scan(&self, txn: &Transaction<'_>) -> Arc<Scan> {
        // No commit lands while `txn` is open, so this is the epoch of what it reads.
        let epoch = self.epoch.load(Ordering::Relaxed);
        let mut cache = self.scan_cache.0.lock().unwrap();
        if let Some((cached, scan)) = cache.as_ref()
            && *cached == epoch
        {
            return Arc::clone(scan);
        }
        let scan = Arc::new(Scan::new(txn));
        *cache = Some((epoch, Arc::clone(&scan)));
        scan
    }

    /// Starts a new opening of this document: writes its generation into
    /// replicated state, identical on every replica that syncs it, so session
    /// anchors are scoped to that opening. Every path that establishes a document
    /// session calls it; `generation` fixes the value, as a deterministic
    /// shared seed needs, and is otherwise freshly minted. System-origin and
    /// outside undo.
    ///
    /// On bare Wasm, fresh instances can share session IDs and version tokens for identical packages or openings without a retained source package (unsourced documents, previews, peer bootstraps).
    pub fn begin_opening(&self, generation: Option<&str>) {
        self.clear_edit_provenance();
        self.save_story_states.lock().unwrap().clear();
        self.projection.lock().unwrap().reset_opening();
        let generation = generation.map_or_else(|| fresh_generation(self), str::to_owned);
        let mut txn = self.transact_for(&EditCtx::system(""));
        txn.get_map(SESSION)
            .expect("session root is declared by EditingDoc::new")
            .insert(&mut txn, GENERATION, generation);
    }

    #[cfg(any(
        any(),
        all(
            target_family = "wasm",
            target_os = "unknown",
            not(all(any(), any()))
        )
    ))]
    pub(crate) fn opening_package_hash(&self) -> u64 {
        match self.source.lock().unwrap().as_ref() {
            Some(SourcePackage::Ready(index)) => digest_prefix(index.package_digest()),
            Some(SourcePackage::Pending(bytes, digest)) => digest.as_deref().map_or_else(
                || digest_prefix(&crate::docx_edit::seed::package_digest(bytes)),
                digest_prefix,
            ),
            None => 0,
        }
    }

}

impl EditingDoc {
    pub(crate) fn story_paragraph_ids_in<T: ReadTxn>(
        &self,
        txn: &T,
        story_id: &str,
        source: Option<&SourceIndex>,
    ) -> EditResult<Vec<Option<String>>> {
        let story = match story_ref(txn, story_id) {
            Ok(story) => story,
            Err(crate::docx_edit::EditError::CellHasNoStory(_)) => return Ok(vec![None]),
            Err(error) => return Err(error),
        };
        Ok(pilcrows(&story, txn)
            .into_iter()
            .map(|(_, map)| {
                Pilcrow::read(story_id, map, txn)
                    .saved_id(source)
                    .map(|(id, _)| id)
            })
            .collect())
    }

    fn save_raw_marks(&self, txn: &Transaction<'_>) -> Vec<(usize, crate::docx_edit::ResolvedRawMark)> {
        let mut indexes = HashMap::new();
        let mut marks: Vec<_> = self
            .resolve_raw_marks_in(txn)
            .into_iter()
            .filter_map(|mut mark| {
                let index = indexes
                    .entry(mark.story.clone())
                    .or_insert_with(|| {
                        self.build_story_indexes_in(&mark.story, txn)
                            .ok()
                            .map(|(_, paragraphs)| paragraphs)
                    })
                    .as_ref()?;
                let (unit, start) = index.unit_at(mark.offset);
                mark.offset -= start;
                Some((unit, mark))
            })
            .collect();
        marks.sort_unstable_by(|(left_unit, left), (right_unit, right)| {
            (&left.story, left_unit, left.offset, left.ordinal, &left.xml).cmp(&(
                &right.story,
                right_unit,
                right.offset,
                right.ordinal,
                &right.xml,
            ))
        });
        marks
    }

    fn live_save_seed_states(&self, stories: HashMap<String, Arc<StoryState>>) -> SeedStates {
        SeedStates {
            stories,
            patch_table_styles: self
                .source_metadata()
                .map(|metadata| metadata.patch_table_styles().clone())
                .unwrap_or_default(),
            raw_marks: None,
        }
    }

}

struct UnitIndex<'a> {
    by_key: HashMap<&'a str, (&'a str, &'a UnitState)>,
    unique: bool,
}

impl<'a> std::ops::Deref for UnitIndex<'a> {
    type Target = HashMap<&'a str, (&'a str, &'a UnitState)>;

    fn deref(&self) -> &Self::Target {
        &self.by_key
    }
}

fn find_tag_end(tag: &str) -> Option<usize> {
    if matches!(tag.as_bytes().get(1), Some(b'!' | b'?')) {
        return tag.find('>');
    }
    let mut quote = None;
    for (offset, byte) in tag.bytes().enumerate().skip(1) {
        match (quote, byte) {
            (None, b'\'' | b'"') => quote = Some(byte),
            (Some(current), byte) if current == byte => quote = None,
            (None, b'>') => return Some(offset),
            _ => {}
        }
    }
    None
}

/// The source paragraphs of a package, each part read once.
pub(crate) struct SourceParagraphs {
    index: Arc<SourceIndex>,
    parts: HashMap<usize, Option<(String, Vec<std::ops::Range<usize>>)>>,
}

impl SourceParagraphs {
    pub(crate) fn new(index: Arc<SourceIndex>) -> Self {
        Self {
            index,
            parts: HashMap::new(),
        }
    }

    /// Why saving the paragraph seeded as `key` rewritten from the model would lose content of
    /// its source (see [`rewriting_loses_source_runs`]; a content control inside it counts too).
    /// `None` for a paragraph with no source, or one that rewrites whole.
    pub(crate) fn rewrite_loss(&mut self, key: &str) -> Option<KeptReason> {
        let ((part, ordinal), _) = self.index.view_of(key)?;
        let index = &self.index;
        let source = &index.parts[part];
        let Some((xml, cell_controls)) = self.parts.entry(part).or_insert_with(|| {
            let xml = index.part_xml(source)?;
            let controls = cell_control_spans(&xml)?;
            Some((xml, controls))
        }) else {
            return Some(KeptReason::Unreadable);
        };
        let Some(start) = source
            .occurrence(ordinal)
            .map(|occurrence| occurrence.tag.start)
        else {
            return Some(KeptReason::Unreadable);
        };
        if cell_controls.iter().any(|span| span.contains(&start)) {
            return Some(KeptReason::ContentControl);
        }
        let paragraph = xml
            .get(start..)
            .and_then(|rest| Some(&rest[crate::docx_parse::serializer::element_span(rest, &[])?]));
        match paragraph {
            Some(paragraph) => source_rewrite_loss(paragraph, true),
            None => Some(KeptReason::Unreadable),
        }
    }
}

/// The spans of `xml` taken by content controls that wrap a table cell (a `w:sdt` whose parent is
/// a `w:tr`): rewriting a row drops such a wrapper, so the paragraphs inside one are kept.
/// `None` on markup it cannot follow.
fn cell_control_spans(xml: &str) -> Option<Vec<std::ops::Range<usize>>> {
    let mut spans = Vec::new();
    let mut open: Vec<(&str, usize)> = Vec::new();
    let mut at = 0;
    while let Some(found) = xml[at..].find('<') {
        let start = at + found;
        let rest = &xml[start..];
        if let Some((_, close)) = [
            ("<!--", "-->"),
            ("<![CDATA[", "]]>"),
            ("<?", "?>"),
            ("<!", ">"),
        ]
        .into_iter()
        .find(|(open, _)| rest.starts_with(open))
        {
            at = start + rest.find(close)? + close.len();
            continue;
        }
        let end = start + find_tag_end(rest)?;
        let tag = &xml[start + 1..end];
        at = end + 1;
        let name = tag
            .trim_start_matches('/')
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or_default();
        if tag.starts_with('/') {
            let (opened, from) = open.pop()?;
            if opened != name {
                return None;
            }
            if name == "w:sdt" && open.last().is_some_and(|(parent, _)| *parent == "w:tr") {
                spans.push(from..at);
            }
        } else if !tag.ends_with('/') {
            open.push((name, start));
        }
    }
    open.is_empty().then_some(spans)
}

fn source_rewrite_loss(xml: &str, content_controls: bool) -> Option<KeptReason> {
    let mut hyperlinks = 0usize;
    let mut fields = 0usize;
    let mut rest = xml;
    'scan: while let Some(at) = rest.find('<') {
        rest = &rest[at..];
        for (open, close) in [("<!--", "-->"), ("<![CDATA[", "]]>"), ("<?", "?>")] {
            if rest.starts_with(open) {
                let Some(end) = rest.find(close) else {
                    return Some(KeptReason::Unreadable);
                };
                rest = &rest[end + close.len()..];
                continue 'scan;
            }
        }
        let Some(end) = find_tag_end(rest) else {
            return Some(KeptReason::Unreadable);
        };
        let tag = &rest[1..end];
        rest = &rest[end + 1..];
        let closing = tag.starts_with('/');
        let empty = tag.ends_with('/');
        let name = tag
            .trim_start_matches('/')
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or_default();
        let local = name.rsplit_once(':').map_or(name, |(_, local)| local);
        match local {
            "AlternateContent" => return Some(KeptReason::AlternateContent),
            "br" if tag.contains("\"page\"") || tag.contains("\"column\"") => {
                return Some(KeptReason::Break);
            }
            "sdt" if content_controls => return Some(KeptReason::ContentControl),
            "hyperlink" if !empty => {
                if closing {
                    hyperlinks = hyperlinks.saturating_sub(1);
                } else {
                    hyperlinks += 1;
                }
            }
            "bookmarkStart" | "bookmarkEnd" | "permStart" | "permEnd" if hyperlinks > 0 => {
                return Some(KeptReason::HyperlinkMarker);
            }
            "fldChar" if !closing => {
                if hyperlinks > 0 {
                    return Some(KeptReason::Field);
                }
                if tag.contains("\"begin\"") {
                    fields += 1;
                    if fields > 1 {
                        return Some(KeptReason::Field);
                    }
                } else if tag.contains("\"end\"") {
                    fields = fields.saturating_sub(1);
                }
            }
            _ => {}
        }
    }
    None
}


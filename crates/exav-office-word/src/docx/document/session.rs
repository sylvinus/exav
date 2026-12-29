// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::docx_edit::save::session::{SessionSaveError, Unsupported};
use crate::docx_edit::structured::Anchor;
use crate::docx_edit::{DocumentVersion, EditCtx, EditError, EditFailureCode, EditOperation, EditingDoc, ParagraphIdentities, ParagraphIdentity, ParagraphRef, ParagraphTarget, PeerMetadataError, Receipt, SearchScope, TextRange, TextTarget, UndoSession};
use crate::docx_parse::block::BlockContent;
use crate::docx_parse::document::DocumentBody;
use crate::docx_parse::paragraph::Paragraph;
use crate::docx_parse::paragraph_identity::{ParagraphOccurrence, paragraph_occurrences};
use crate::docx_parse::relationships::{RelationshipTarget, office_document_path, relationship_types, resolve_relationship_target};
use crate::docx_parse::serializer::s13::element_span;
use crate::docx_parse::serializer::{S13ParagraphId, S13ParagraphIds, S13SpliceAnchor};
use crate::docx_parse::xml::{ParseBudget, XmlElement, namespaces, parse_xml};
use exav_office_base::shim::sha2::{Digest, Sha256};

use super::{Dirty, Document, visit_paragraphs_mut};
use crate::docx::{Error, Result};

static OPENED: AtomicU64 = AtomicU64::new(0);

#[cfg(any())]
thread_local! {
    static FAIL_NEXT_SESSION_PACKAGE_WRITE: Cell<bool> = const { Cell::new(false) };
}

/// A version-token nonce no other document opened by this process shares.
pub(super) fn version_nonce(seed: &str) -> u64 {
    let digest = u64::from_str_radix(&seed[..16], 16).unwrap_or_default();
    digest ^ OPENED.fetch_add(1, Ordering::Relaxed).rotate_left(32)
}

impl Document {
}


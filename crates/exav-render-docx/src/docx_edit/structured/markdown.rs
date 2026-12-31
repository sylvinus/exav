// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Markdown rendering of structured content. The rendering keeps story boundaries, heading,
//! list and table semantics and markup-view revisions; it never evaluates fields, fetches
//! relationships or claims to preserve Word layout. Tables Markdown cannot express are rendered
//! as HTML, whose text is entity-escaped rather than Markdown-escaped. Every document string is
//! inert: no line break survives, so none can open a block, and only http, https, mailto and
//! internal-anchor links are linked, judged after the decoding a consumer applies.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;

use super::{BreakType, Diagnostic, DiagnosticCode, ExportFailure, Revision, RevisionKind, Severity, StoryKind};


// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Namespace-aware source XML: canonical forms without bookkeeping, and body paragraph models.

use std::collections::HashSet;
use std::rc::Rc;

use crate::docx_parse::{XmlElement, XmlNode};

use super::CompareDiagnosticCode;
use crate::docx_edit::target::AtomKind;


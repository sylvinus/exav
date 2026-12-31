// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Package inspection: content types, tracked changes, inspection limits and parts outside the
//! main document.

use std::collections::{BTreeSet, HashMap};

use crate::docx_parse::{XmlElement, XmlNode};

use super::{CompareDiagnosticCode, CompareInput, Diagnostics};
use crate::docx_edit::structured::Severity;
use crate::docx_edit::structured::source::relationship_part;


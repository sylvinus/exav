// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Paragraph properties and inline-content serialization.

use std::borrow::Borrow;

use crate::docx_parse::borders::Borders;
use crate::docx_parse::formatting::{NumberingProperties, ParagraphCnfStyle, ParagraphFormatting, ParagraphFrame};
use crate::docx_parse::inline::{BookmarkEnd, BookmarkStart, ComplexField, DirectionScope, Hyperlink, InlineNode, InlineSdt, MathEquation, Run, RunContent, SdtProperties, SimpleField, field_run_digest, field_runs, inline_holds_field};
use crate::docx_parse::paragraph::{CommentRange, Paragraph, ParagraphContent, ParagraphPropertyChange, RangeEnd, RangeStart, RawAttribute, TrackedChangeInfo, TrackedInline};
use crate::docx_parse::paragraph_identity::W14_NAMESPACE;
use crate::docx_parse::section::SectionProperties;
use crate::docx_parse::xml::ParseError;

use super::xml_writer::{XmlWriter, js_number};


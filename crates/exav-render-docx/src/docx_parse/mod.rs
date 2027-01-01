// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
#![allow(
    clippy::cloned_ref_to_slice_refs,
    clippy::collapsible_if,
    clippy::collapsible_match,
    clippy::doc_lazy_continuation,
    clippy::excessive_precision,
    clippy::field_reassign_with_default,
    clippy::if_same_then_else,
    clippy::inconsistent_digit_grouping,
    clippy::items_after_test_module,
    clippy::large_enum_variant,
    clippy::manual_contains,
    clippy::manual_is_multiple_of,
    clippy::manual_pattern_char_comparison,
    clippy::manual_repeat_n,
    clippy::manual_unwrap_or,
    clippy::map_clone,
    clippy::needless_lifetimes,
    clippy::obfuscated_if_else,
    clippy::too_many_arguments,
    clippy::trim_split_whitespace,
    clippy::type_complexity,
    clippy::unnecessary_filter_map,
    clippy::unnecessary_lazy_evaluations,
    clippy::unnecessary_sort_by
)]

//! Safe DOCX parsing and serialization.

#[doc(hidden)]
pub mod json;
#[doc(hidden)]
pub mod nesting;

pub mod block;
pub mod borders;
pub mod canonical;
pub mod chart;
pub mod comments;
pub mod content_control;
pub mod document;
pub mod drawingml;
mod fmath;
pub mod fonts;
pub mod formatting;
pub mod header_footer;
pub mod image;
pub mod inline;
pub mod media;
pub mod notes;
pub mod numbering;
mod package_integrity;
pub mod paragraph;
pub mod paragraph_identity;
pub mod paragraph_patch;
pub mod relationships;
pub mod s2;
pub mod s3;
pub mod s4;
pub mod s5;
pub mod s6;
pub mod s7;
pub mod s8;
pub mod s9;
pub mod scalars;
pub mod section;
pub mod serializer;
pub mod settings;
pub mod shape;
pub mod smart_art;
pub mod styles;
pub mod table;
pub mod tabs;
pub mod text_box;
pub mod theme;
pub mod vml;
pub mod wrap;
pub mod xml;

pub use block::{BlockContent, BlockSdt, StoryParser, story_block_elements, table_part_elements};
pub use borders::{BorderSpec, Borders, parse_border_spec, parse_paragraph_borders};
pub use comments::{Comment, parse_comments, remove_orphan_comment_ranges};
pub use content_control::{clear_showing_placeholder_xml, parse_sdt_properties_xml};
pub use document::{DocumentBody, Section, extract_all_template_variables, extract_template_variables, get_paragraph_text};
pub use fonts::{FontEmbed, FontInfo, FontTable, parse_font_table};
pub use formatting::{CellMargins, ConditionalFormatStyle, FloatingTableProperties, FontFamily, NumberingProperties, ParagraphCnfStyle, ParagraphFormatting, ParagraphFrame, RunLanguage, SpacingExplicit, TableCellFormatting, TableFormatting, TableLook, TableMeasurement, TableRowFormatting, TextFill, TextFormatting, TextGlow, TextGradientStop, TextModernEffects, TextOutline, TextReflection, TextShadow, merge_paragraph_formatting, merge_text_formatting, parse_paragraph_properties, parse_run_properties, parse_table_cell_properties, parse_table_properties, parse_table_row_properties};
pub use header_footer::{HeaderFooter, HeaderFooterAliasGroup, normalize_header_footer_type, parse_header_footer, parse_related_header_footers, parse_related_header_footers_with_aliases};
pub use inline::{BookmarkEnd, BookmarkStart, ComplexField, DirectionKind, DirectionScope, FieldFormData, Hyperlink, InlineNode, InlineSdt, MathEquation, Run, RunContent, RunProjection, SdtProperties, SimpleField, StructuredFieldContent, StructuredFieldTree, field_run_digest, parse_bookmark_end, parse_bookmark_start, parse_field_type, parse_hyperlink, parse_inline_container, parse_run, parse_sdt_properties, parse_simple_field, sanitize_href};
pub use notes::{Note, NoteProperties, NoteSeparatorReference, parse_endnote_properties, parse_footnote_properties, parse_note_type, parse_notes};
pub use numbering::{AbstractNumbering, LegacyLevel, LevelOverride, ListLevel, ListRendering, NumberingDefinitions, NumberingInstance, NumberingMap, compute_list_rendering, parse_numbering};
pub use paragraph::{CommentRange, DrawingContext, HexIdAllocator, Paragraph, ParagraphContent, ParagraphPropertyChange, RangeEnd, RangeStart, TrackedChangeInfo, TrackedInline, convert_bullet_to_unicode, paragraph_starts_with_rendered_page_break, parse_document_paragraph_properties};
pub use relationships::{Relationship, RelationshipMap, RelationshipTarget, TargetMode, parse_relationships, relationship_types, resolve_relationship_target, resolve_relative_path, resolve_target};
pub use s9::{BinaryPartWire, S9DocumentBodyWire, S9DocumentWire, S9PackageWire, S9ParseOptions, S9SectionWire, S9WireEnvelope, media_table_parts_bytes};
pub use scalars::{ColorValue, ShadingProperties, UnderlineValue, parse_color_value, parse_shading_properties, parse_underline};
pub use section::{Column, DocumentGrid, LineNumbering, PageBorders, PageNumberingProperties, SectionBackground, SectionProperties, StoryReference, apply_section_inheritance, default_section_properties, parse_section_properties};
pub use serializer::{element_span};
pub use settings::{CompatibilityFlags, DocumentSettings, RevisionView, ThemeFontLanguage, parse_settings};
pub use styles::{DocDefaults, LatentStyles, Style, StyleDefinitions, StyleMap, TableStyleConditional, get_default_character_style, get_default_paragraph_style, parse_style_definitions};
pub use table::{Table, TableCell, TableCellPropertyChange, TablePropertyChange, TableRow, TableRowPropertyChange, TableStructuralChangeInfo, infer_implicit_single_cell_row_spans, parse_conditional_format_style, parse_document_shading, parse_document_table_borders, parse_document_table_cell_properties, parse_document_table_look, parse_document_table_properties, parse_document_table_row_properties, parse_floating_table_properties, parse_table_cell_property_changes, parse_table_cell_structural_change, parse_table_grid, parse_table_measurement, parse_table_property_changes, parse_table_row_property_changes, parse_table_row_structural_change};
pub use tabs::{TabStop};
pub use theme::{Theme, ThemeColorScheme, ThemeFont, ThemeFontScheme, apply_theme_font_lang, get_default_theme, get_major_font, get_minor_font, get_theme_color, get_theme_fonts, parse_theme, resolve_theme_font_ref};
pub use xml::{MAX_NESTING_DEPTH, ParseBudget, ParseError, ParseLimits, XmlDocument, XmlElement, XmlNode, namespaces, parse_xml};


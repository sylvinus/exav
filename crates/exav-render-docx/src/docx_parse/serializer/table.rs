// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Table, row, cell, and table-property serializers.

use std::collections::BTreeSet;

use crate::docx_parse::borders::Borders;
use crate::docx_parse::formatting::{CellMargins, FloatingTableProperties, TableCellFormatting, TableFormatting, TableLook, TableMeasurement, TableRowFormatting};
use crate::docx_parse::paragraph::{RawAttribute, TrackedChangeInfo};
use crate::docx_parse::table::{Table, TableCell, TableCellPropertyChange, TablePropertyChange, TableRow, TableRowPropertyChange, TableStructuralChangeInfo};
use crate::docx_parse::xml::{ParseError, canonical_namespace};

use super::xml_writer::{XmlWriter};


// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! S10 border, conditional-format, and table-grid serializers.

use crate::docx_parse::borders::BorderSpec;
use crate::docx_parse::formatting::ConditionalFormatStyle;
use crate::docx_parse::table::{Table, TableRow};

use super::xml_writer::{XmlWriter};


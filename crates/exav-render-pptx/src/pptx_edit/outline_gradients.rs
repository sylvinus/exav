// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use exav_render_ooxml::ooxml_drawingml::ShapeOutline;
use serde_json::Value;
use exav_render_ooxml::shim::yrs::{Any, Map, MapRef, ReadTxn, Transact};

use crate::pptx_edit::deck::SourceImport;
use crate::pptx_edit::{DeckSession, EditError, EditResult, META, MIGRATE_ORIGIN, ShapeSnapshot};


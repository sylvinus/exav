// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! The raster pictures a sheet's drawings anchor, as a frame draws them.

use crate::xlsx_model::{PictureCrop, SheetPicture};

use crate::xlsx_parse::MAX_CHART_ANCHORS;
use crate::xlsx_parse::chart::{
    NS_RELATIONSHIPS, NS_SPREADSHEET_DRAWING, anchor_geometry, directory_of, is_anchor,
    parse_relationships, relationship_part_path, sheet_drawings, type_is,
};
use crate::xlsx_parse::package::PreservedPackage;
use crate::xlsx_parse::tree::{Element, parse_tree};
use crate::xlsx_parse::xml::{find_part, resolve_part_path};

/// Every picture the drawings of the sheet stored at `sheet_path` anchor directly and do not hide,
/// in drawing then anchor order, at most [`MAX_CHART_ANCHORS`] of them. `parts` must carry the
/// sheet's relationship part, its drawing parts and their relationship parts; one that is missing
/// or does not read contributes nothing.
pub fn sheet_pictures(parts: &[(String, Vec<u8>)], sheet_path: &str) -> Vec<SheetPicture> {
    let Ok(drawings) = sheet_drawings(parts, sheet_path) else {
        return Vec::new();
    };
    let mut pictures = Vec::new();
    for (drawing, bytes) in drawings {
        let Ok(root) = parse_tree(bytes) else {
            continue;
        };
        if !root.is(NS_SPREADSHEET_DRAWING, "wsDr") {
            continue;
        }
        let relationships = find_part(parts, &relationship_part_path(&drawing))
            .and_then(|rels| parse_relationships(rels).ok())
            .unwrap_or_default();
        let base = directory_of(&drawing);
        let anchors = root.child_elements().filter(is_anchor);
        for (anchor_index, element) in anchors.enumerate().take(MAX_CHART_ANCHORS) {
            let Some(pic) = element
                .child_elements()
                .find(|child| child.is(NS_SPREADSHEET_DRAWING, "pic"))
            else {
                continue;
            };
            let hidden = pic
                .child("nvPicPr")
                .and_then(|properties| properties.child("cNvPr"))
                .and_then(|properties| properties.attribute_local("hidden"))
                .is_some_and(|hidden| matches!(hidden, "1" | "true"));
            let Some(fill) = pic.child("blipFill") else {
                continue;
            };
            let media = fill
                .child("blip")
                .and_then(|blip| blip.attribute_ns(NS_RELATIONSHIPS, "embed"))
                .and_then(|id| {
                    relationships
                        .iter()
                        .find(|(rel_id, kind, _)| rel_id == id && type_is(kind, "image"))
                })
                .map(|(_, _, target)| resolve_part_path(base, target));
            let (false, Some(media), Ok(anchor)) = (hidden, media, anchor_geometry(element)) else {
                continue;
            };
            pictures.push(SheetPicture {
                media,
                drawing: drawing.clone(),
                anchor_index,
                anchor,
                crop: fill.child("srcRect").map(source_rect).unwrap_or_default(),
            });
            if pictures.len() >= MAX_CHART_ANCHORS {
                return pictures;
            }
        }
    }
    pictures
}

fn source_rect(rect: &Element) -> PictureCrop {
    let inset = |name: &str| {
        rect.attribute_local(name)
            .and_then(|value| value.trim().parse().ok())
            .unwrap_or(0)
    };
    PictureCrop {
        left: inset("l"),
        top: inset("t"),
        right: inset("r"),
        bottom: inset("b"),
    }
}

impl PreservedPackage {
    /// [`sheet_pictures`] of source sheet `index`.
    pub fn source_sheet_pictures(&self, index: usize) -> Vec<SheetPicture> {
        self.source_sheet_part(index)
            .map_or_else(Vec::new, |path| sheet_pictures(&self.parts, path))
    }
}


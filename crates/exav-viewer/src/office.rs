//! Word, Excel and PowerPoint files drawn by exav-render-docx, -xlsx and -pptx, one document a
//! module instance. Pages and sheets are counted from 0. A limit of 0 is off.

use wasm_bindgen::prelude::*;

use crate::json::string;

use exav_unpack::{PackageRefused, decrypt_package};

// The crate of the format the module draws.
#[cfg(feature = "office-docx")]
use exav_render_docx::{self as office, Document};
#[cfg(all(feature = "office-pptx", not(feature = "office-docx")))]
use exav_render_pptx::{self as office, PptxDocument as Document};
#[cfg(all(
    feature = "office-xlsx",
    not(any(feature = "office-docx", feature = "office-pptx"))
))]
use exav_render_xlsx::{self as office, XlsxWorkbook as Document};

use office::device::{self, Lacking};
use office::{Fallback, Limits};

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

thread_local! {
    static OPEN: RefCell<Option<Document>> = const { RefCell::new(None) };
    static LIMITS: Cell<Limits> = Cell::new(Limits::default());
    static LACKING: RefCell<Lacking> = RefCell::default();
    static GLYPHS: RefCell<BTreeMap<char, device::Picture>> = const { RefCell::new(BTreeMap::new()) };
}

fn error(e: impl std::fmt::Display) -> JsError {
    JsError::new(&e.to_string())
}

fn with<T>(f: impl FnOnce(&mut Document) -> Result<T, office::Error>) -> Result<T, JsError> {
    OPEN.with(|open| {
        let mut open = open.borrow_mut();
        let document = open
            .as_mut()
            .ok_or_else(|| JsError::new("no document is open"))?;
        f(document).map_err(error)
    })
}

fn limit(n: f64) -> u64 {
    if n > 0.0 { n as u64 } else { 0 }
}

#[wasm_bindgen(js_name = setLimits)]
#[allow(clippy::too_many_arguments)]
pub fn set_limits(
    expanded_bytes: f64,
    archive_entries: f64,
    part_bytes: f64,
    pages: f64,
    sheet_cells: f64,
    picture_pixels: f64,
    comments: f64,
    comment_bytes: f64,
) {
    LIMITS.set(Limits {
        max_expanded_bytes: limit(expanded_bytes),
        max_archive_entries: limit(archive_entries),
        max_part_bytes: limit(part_bytes),
        max_pages: limit(pages),
        max_sheet_cells: limit(sheet_cells),
        max_picture_pixels: limit(picture_pixels),
        max_comments: limit(comments),
        max_comment_bytes: limit(comment_bytes),
    });
}

/// The faces drawn when no other has a character. The first call wins.
#[wasm_bindgen(js_name = setFallback)]
pub fn set_fallback(
    regular: Vec<u8>,
    bold: Vec<u8>,
    italic: Vec<u8>,
    bold_italic: Vec<u8>,
    sheet: Vec<u8>,
) -> Result<(), JsError> {
    office::set_fallback(Fallback {
        regular,
        italic,
        bold,
        bold_italic,
        sheet,
    })
    .map_err(error)
}

/// Opens the file and returns what fonts it asks for:
/// `{"families":[..],"chars":[[first,last],..]}`. Errors `password` and
/// `wrong-password` ask for one.
#[wasm_bindgen]
pub fn open(data: &[u8], password: Option<String>) -> Result<String, JsError> {
    let plain = plain(data, password.as_deref())?;
    let document = Document::open(&plain, &LIMITS.get()).map_err(error)?;
    let needs = needs_json(&document);
    OPEN.set(Some(document));
    Ok(needs)
}

/// An encrypted package opened by exav-unpack; other bytes as they are.
fn plain<'a>(data: &'a [u8], password: Option<&str>) -> Result<Cow<'a, [u8]>, JsError> {
    let passwords: Vec<String> = password.into_iter().map(String::from).collect();
    let max = match LIMITS.get().max_expanded_bytes {
        0 => u64::MAX,
        max => max,
    };
    match decrypt_package(data, &passwords, max) {
        Ok(opened) => Ok(Cow::Owned(opened)),
        Err(PackageRefused::NotEncrypted) => Ok(Cow::Borrowed(data)),
        Err(PackageRefused::Password) => Err(JsError::new(if password.is_some() {
            "wrong-password"
        } else {
            "password"
        })),
        Err(PackageRefused::TooLarge) => Err(JsError::new("the package is over the limit")),
    }
}

fn needs_json(document: &Document) -> String {
    let needs = document.font_needs();
    LACKING.set(Lacking::of(&needs));
    let mut out = String::from("{\"families\":");
    list(&mut out, &needs.families, |out, f| string(out, f));
    out.push_str(",\"chars\":");
    list(&mut out, &needs.chars, |out, (first, last)| {
        out.push_str(&format!("[{first},{last}]"));
    });
    out.push('}');
    out
}

#[wasm_bindgen(js_name = addFont)]
pub fn add_font(family: &str, bold: bool, italic: bool, data: &[u8]) -> Result<(), JsError> {
    with(|d| d.register_font(family, bold, italic, data))?;
    LACKING.with_borrow_mut(|lacking| lacking.without(data));
    Ok(())
}

/// The characters of the file that no font given so far has, three numbers
/// each: the code point, the language in the bits from the fifth, and the pixels
/// an em to draw it at.
#[wasm_bindgen(js_name = missingGlyphs)]
pub fn missing_glyphs() -> Vec<u32> {
    LACKING.with_borrow(|lacking| {
        let language = lacking.language() << 4;
        lacking
            .chars()
            .flat_map(|ch| [u32::from(ch), language, u32::from(device::EM)])
            .collect()
    })
}

/// The picture of a glyph [`missing_glyphs`] lists: its coverage, a byte a
/// pixel, the pixels right of the origin of its left edge and above the baseline
/// of its top one, and its advance in pixels. It is drawn after [`use_glyphs`].
#[wasm_bindgen(js_name = addGlyph)]
#[allow(clippy::too_many_arguments)]
pub fn add_glyph(
    ch: u32,
    _flags: u32,
    em: u32,
    width: u32,
    height: u32,
    left: i32,
    top: i32,
    advance: f64,
    alpha: Vec<u8>,
) -> bool {
    let Some(ch) = char::from_u32(ch).filter(|_| em == u32::from(device::EM)) else {
        return false;
    };
    let picture = device::Picture {
        width,
        height,
        left,
        top,
        advance: advance as f32,
        alpha,
    };
    GLYPHS.with_borrow_mut(|glyphs| glyphs.insert(ch, picture));
    true
}

/// Makes a font of the glyphs given, for the text no other font covers.
#[wasm_bindgen(js_name = useGlyphs)]
pub fn use_glyphs() -> Result<(), JsError> {
    match device::font_of(&GLYPHS.take()) {
        Some(font) => add_font("exav device glyphs", false, false, &font),
        None => Ok(()),
    }
}

fn list<T>(out: &mut String, items: &[T], mut each: impl FnMut(&mut String, &T)) {
    out.push('[');
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        each(out, item);
    }
    out.push(']');
}

#[wasm_bindgen]
pub struct Tile {
    pixels: Vec<u8>,
    gaps: String,
}

#[wasm_bindgen]
impl Tile {
    #[wasm_bindgen(getter)]
    pub fn gaps(&self) -> String {
        self.gaps.clone()
    }

    #[wasm_bindgen(js_name = takeRgba)]
    pub fn take_rgba(&mut self) -> wasm_bindgen::Clamped<Vec<u8>> {
        wasm_bindgen::Clamped(std::mem::take(&mut self.pixels))
    }
}

#[cfg(any(feature = "office-docx", feature = "office-pptx"))]
mod pages {
    use super::*;

    /// A first part of a Word file: what `open` returns, with `"early"`, or
    /// nothing when the file cannot be cut.
    #[cfg(feature = "office-docx")]
    #[wasm_bindgen(js_name = openEarly)]
    pub fn open_early(
        data: &[u8],
        password: Option<String>,
        pages: u32,
    ) -> Result<Option<String>, JsError> {
        let plain = plain(data, password.as_deref())?;
        let early = Document::open_early(&plain, &LIMITS.get(), pages as usize).map_err(error)?;
        Ok(early.map(|(document, cut)| {
            let mut needs = needs_json(&document);
            OPEN.set(Some(document));
            needs.pop();
            let cut = match cut {
                office::Cut::Exact => "exact",
                office::Cut::Near => "near",
            };
            needs.push_str(&format!(",\"early\":\"{cut}\"}}"));
            needs
        }))
    }

    /// `{"pages":n,"gaps":[..],"notes"?:[..],"comments"?:"all"|"cut"}`, `notes`
    /// a slide's or "", `comments` of a Word file that has some.
    #[wasm_bindgen]
    pub fn layout() -> Result<String, JsError> {
        with(|d| {
            let pages = d.layout()?;
            #[cfg(feature = "office-docx")]
            let comments = d.comment_count()?;
            let mut out = format!("{{\"pages\":{pages},\"gaps\":");
            list(&mut out, &d.gaps(), |out, g| string(out, g));
            #[cfg(feature = "office-docx")]
            out.push_str(match comments {
                (0, false) => "",
                (_, false) => ",\"comments\":\"all\"",
                (_, true) => ",\"comments\":\"cut\"",
            });
            #[cfg(not(feature = "office-docx"))]
            {
                out.push_str(",\"notes\":");
                list(&mut out, &d.notes(), |out, n| string(out, n));
            }
            out.push('}');
            Ok(out)
        })
    }

    #[wasm_bindgen(js_name = pageSize)]
    pub fn page_size(page: u32) -> Result<Vec<f64>, JsError> {
        with(|d| d.page_size(page as usize).map(|(w, h)| vec![w, h]))
    }

    /// `width` x `height` pixels whose first is the page's point (x, y) / scale.
    #[wasm_bindgen]
    pub fn tile(
        page: u32,
        scale: f64,
        x: f64,
        y: f64,
        width: u32,
        height: u32,
        background: u32,
    ) -> Result<Tile, JsError> {
        with(|d| {
            d.draw(page as usize, scale, x, y, width, height, background)
                .map(|drawn| Tile {
                    pixels: drawn.rgba,
                    gaps: drawn.gaps.join("\n"),
                })
        })
    }

    #[wasm_bindgen]
    pub struct Text {
        data: office::TextData,
        gaps: String,
    }

    #[wasm_bindgen]
    impl Text {
        #[wasm_bindgen(getter)]
        pub fn text(&self) -> String {
            self.data.text.clone()
        }

        #[wasm_bindgen(js_name = takeStarts)]
        pub fn take_starts(&mut self) -> Vec<u32> {
            std::mem::take(&mut self.data.starts)
        }

        #[wasm_bindgen(js_name = takeRuns)]
        pub fn take_runs(&mut self) -> Vec<f64> {
            std::mem::take(&mut self.data.runs)
        }

        #[wasm_bindgen(js_name = takeEdges)]
        pub fn take_edges(&mut self) -> Vec<f32> {
            std::mem::take(&mut self.data.edges)
        }

        #[wasm_bindgen(js_name = takeOrder)]
        pub fn take_order(&mut self) -> Vec<u32> {
            std::mem::take(&mut self.data.order)
        }

        #[wasm_bindgen(getter)]
        pub fn gaps(&self) -> String {
            self.gaps.clone()
        }
    }

    #[wasm_bindgen]
    pub fn text(page: u32) -> Result<Text, JsError> {
        with(|d| {
            d.text(page as usize).map(|(data, gaps)| Text {
                data,
                gaps: gaps.join("\n"),
            })
        })
    }

    /// `{"links":[{"areas":[[x,y,w,h]],"url"?,"dest"?}]}`, in points.
    #[wasm_bindgen]
    pub fn links(page: u32) -> Result<String, JsError> {
        with(|d| {
            let links = d.links(page as usize)?;
            let mut out = String::from("{\"links\":");
            list(&mut out, &links, |out, link| {
                out.push_str("{\"areas\":");
                list(out, &link.areas, |out, a| {
                    out.push_str(&format!("[{},{},{},{}]", a[0], a[1], a[2], a[3]));
                });
                match &link.to {
                    office::Target::Url(url) => {
                        out.push_str(",\"url\":");
                        string(out, url);
                    }
                    office::Target::Place { page, y } => {
                        out.push_str(&format!(",\"dest\":\"{page}:{y}\""));
                    }
                }
                out.push('}');
            });
            out.push('}');
            Ok(out)
        })
    }

    /// `{"notes":[{"author","date","text","resolved"?,"area"?:[x,y,w,h],
    /// "replies":[{"author","date","text"}]}]}`, in points.
    #[cfg(feature = "office-docx")]
    #[wasm_bindgen]
    pub fn comments(page: u32) -> Result<String, JsError> {
        let said = |out: &mut String, s: &office::Said| {
            for (key, value) in [
                ("{\"author\":", &s.author),
                (",\"date\":", &s.date),
                (",\"text\":", &s.text),
            ] {
                out.push_str(key);
                string(out, value);
            }
        };
        with(|d| {
            let comments = d.comments(page as usize)?;
            let mut out = String::from("{\"notes\":");
            list(&mut out, &comments, |out, c| {
                said(out, &c.said);
                if c.resolved {
                    out.push_str(",\"resolved\":true");
                }
                if let Some([x, y, w, h]) = c.area {
                    out.push_str(&format!(",\"area\":[{x},{y},{w},{h}]"));
                }
                out.push_str(",\"replies\":");
                list(out, &c.replies, |out, reply| {
                    said(out, reply);
                    out.push('}');
                });
                out.push('}');
            });
            out.push('}');
            Ok(out)
        })
    }

    /// `{"entries":[{"level","title","dest"}],"gaps":".."}`.
    #[wasm_bindgen]
    pub fn outline(max_depth: u32, max_entries: f64) -> Result<String, JsError> {
        with(|d| {
            let (entries, gaps) = d.outline(max_depth, limit(max_entries.min(1e9)) as usize)?;
            let mut out = String::from("{\"gaps\":");
            string(&mut out, &gaps.join("\n"));
            out.push_str(",\"entries\":");
            list(&mut out, &entries, |out, e| {
                out.push_str(&format!("{{\"level\":{},\"title\":", e.level));
                string(out, &e.title);
                out.push_str(&format!(",\"dest\":\"{}:{}\"}}", e.page, e.y));
            });
            out.push('}');
            Ok(out)
        })
    }
}

#[cfg(all(
    feature = "office-xlsx",
    not(any(feature = "office-docx", feature = "office-pptx"))
))]
mod sheets {
    use super::*;

    /// `{"sheets":[{"name","hidden"?,"color"?}],"active":n,"gaps":[..]}`.
    #[wasm_bindgen]
    pub fn layout() -> Result<String, JsError> {
        with(|d| {
            let tabs = d.sheets()?;
            let mut out = String::from("{\"sheets\":");
            list(&mut out, &tabs, |out, tab| {
                out.push_str("{\"name\":");
                string(out, &tab.name);
                if tab.hidden {
                    out.push_str(",\"hidden\":true");
                }
                if let Some(color) = &tab.color {
                    out.push_str(",\"color\":");
                    string(out, color);
                }
                out.push('}');
            });
            out.push_str(&format!(",\"active\":{},\"gaps\":", d.active(&tabs)));
            list(&mut out, &d.gaps(), |out, g| string(out, g));
            out.push('}');
            Ok(out)
        })
    }

    /// The grid of a sheet, lengths in CSS pixels at zoom 1.
    #[wasm_bindgen]
    pub fn sheet(index: u32) -> Result<String, JsError> {
        with(|d| {
            let s = d.sheet(index as usize)?;
            let mut out = format!(
                "{{\"rows\":{},\"cols\":{},\"gridRows\":{},\"gridCols\":{},\"defaultRowHeight\":{},\"defaultColWidth\":{},\"frozenRows\":{},\"frozenCols\":{}",
                s.rows,
                s.cols,
                s.grid_rows,
                s.grid_cols,
                s.default_row_height,
                s.default_col_width,
                s.frozen_rows,
                s.frozen_cols
            );
            for (key, sizes) in [
                (",\"rowSizes\":", &s.row_sizes),
                (",\"colSizes\":", &s.col_sizes),
            ] {
                out.push_str(key);
                list(&mut out, sizes, |out, (i, px)| {
                    out.push_str(&format!("[{i},{px}]"));
                });
            }
            out.push_str(",\"comments\":");
            list(&mut out, &s.comments, |out, c| {
                out.push_str(&format!(
                    "{{\"row\":{},\"col\":{},\"author\":",
                    c.row, c.col
                ));
                string(out, &c.author);
                out.push_str(",\"text\":");
                string(out, &c.text);
                out.push('}');
            });
            out.push_str(",\"links\":");
            list(&mut out, &s.links, |out, l| {
                out.push_str(&format!(
                    "{{\"top\":{},\"left\":{},\"bottom\":{},\"right\":{}",
                    l.top, l.left, l.bottom, l.right
                ));
                for (key, value) in [(",\"url\":", &l.url), (",\"location\":", &l.location)] {
                    if let Some(value) = value {
                        out.push_str(key);
                        string(out, value);
                    }
                }
                out.push('}');
            });
            out.push_str(",\"merges\":");
            list(&mut out, &s.merges, |out, [top, left, bottom, right]| {
                out.push_str(&format!("[{top},{left},{bottom},{right}]"));
            });
            out.push('}');
            Ok(out)
        })
    }

    #[wasm_bindgen(js_name = setColumnWidth)]
    pub fn set_column_width(sheet: u32, col: u32, width: f64) -> Result<(), JsError> {
        with(|d| d.set_column_width(sheet as usize, col, width))
    }

    /// `width` x `height` pixels whose first is the sheet's point (x, y) / scale.
    /// Frozen panes are not applied.
    #[wasm_bindgen]
    pub fn draw(
        sheet: u32,
        scale: f64,
        x: f64,
        y: f64,
        width: u32,
        height: u32,
        background: u32,
    ) -> Result<Tile, JsError> {
        with(|d| {
            d.draw(sheet as usize, scale, x, y, width, height, background)
                .map(|drawn| Tile {
                    pixels: drawn.rgba,
                    gaps: drawn.gaps.join("\n"),
                })
        })
    }

    /// `[[width,height]]` in points, a pair for each page the sheet is
    /// printed on. `file`, `date` and `time` are what its headers may name.
    #[wasm_bindgen(js_name = printPages)]
    pub fn print_pages(sheet: u32, file: &str, date: &str, time: &str) -> Result<String, JsError> {
        with(|d| {
            d.set_print_fields(file, date, time);
            let pages = d.print_pages(sheet as usize)?;
            let mut out = String::new();
            list(&mut out, &pages, |out, (width, height)| {
                out.push_str(&format!("[{width},{height}]"));
            });
            Ok(out)
        })
    }

    /// `draw`, of a printed page of the sheet, `scale` in pixels a point.
    #[wasm_bindgen(js_name = drawPage)]
    pub fn draw_page(
        sheet: u32,
        page: u32,
        scale: f64,
        x: f64,
        y: f64,
        width: u32,
        height: u32,
    ) -> Result<Tile, JsError> {
        with(|d| {
            d.draw_page(sheet as usize, page as usize, scale, x, y, width, height)
                .map(|drawn| Tile {
                    pixels: drawn.rgba,
                    gaps: drawn.gaps.join("\n"),
                })
        })
    }

    /// The cells as shown, tabs between columns and newlines between rows.
    #[wasm_bindgen]
    pub fn cells(
        sheet: u32,
        top: u32,
        left: u32,
        bottom: u32,
        right: u32,
    ) -> Result<String, JsError> {
        with(|d| d.cells(sheet as usize, top, left, bottom, right))
    }

    /// `{"text":string,"formula":string?}`: what a cell holds, not only what it shows.
    #[wasm_bindgen]
    pub fn content(sheet: u32, row: u32, col: u32) -> Result<String, JsError> {
        with(|d| {
            let (text, formula) = d.content(sheet as usize, row, col)?;
            let mut out = String::from("{\"text\":");
            string(&mut out, &text);
            if let Some(formula) = formula {
                out.push_str(",\"formula\":");
                string(&mut out, &formula);
            }
            out.push('}');
            Ok(out)
        })
    }

    /// `{"matches":[[row,col]],"capped":bool}`, by rows.
    #[wasm_bindgen]
    pub fn find(sheet: u32, query: &str, max: f64) -> Result<String, JsError> {
        with(|d| {
            let found = d.find(sheet as usize, query, limit(max.min(1e9)) as usize)?;
            let mut out = String::from("{\"matches\":");
            list(&mut out, &found.cells, |out, (row, col)| {
                out.push_str(&format!("[{row},{col}]"));
            });
            out.push_str(&format!(",\"capped\":{}}}", found.capped));
            Ok(out)
        })
    }
}

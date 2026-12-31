# What the exav-render Office crates copy, and what differs

The source is BetterOffice 0.7.1 (Apache-2.0),
https://github.com/openooxml/betteroffice, as published on crates.io: the crates
`betteroffice-{docx,docx-edit,docx-layout,docx-parse,docx-raster,drawingml,fonts,metafile,ooxml-diff,ooxml-raster,ooxml-text,opc,pptx,pptx-edit,pptx-parse,pptx-raster,pptx-render,xlsx,xlsx-calc,xlsx-model,xlsx-ops,xlsx-parse,xlsx-raster,xlsx-render}`.
Each is one module of the same name, with the same files inside (`drawingml` is
`ooxml_drawingml`, `metafile` is `ooxml_metafile`, `opc` is `ooxml_opc`).

The copy is for drawing only. Editing, saving, collaboration and upstream's wasm
bindings are not wanted.

It is split over four crates, one a format and one for what they share:

| crate | modules |
|---|---|
| `exav-render-ooxml` | `fonts`, `ooxml_*` |
| `exav-render-docx` | `docx*` |
| `exav-render-xlsx` | `xlsx*` |
| `exav-render-pptx` | `pptx*` |

## Importing

`scripts/office-import.py SOURCE OUT` writes the module directories into a
directory of OUT per crate, which is then copied over that crate's `src/`. The
crate roots, every `draw.rs`, `exav-render-ooxml/src/{fallback.rs,base_latin}`,
`exav-render-ooxml/src/bold.rs` (a bold font file made from a variable one),
`exav-render-ooxml/src/device.rs` (a font file made from pictures of glyphs),
`exav-render-docx/src/{docx_pages.rs,docx_early.rs,docx_view.rs,docx_comments.rs,docx_places.rs,docx_sweeps.rs,docx_cost.rs,docx_slices.rs}`,
`exav-render-pptx/src/pptx_view.rs`, `exav-render-xlsx/src/{xlsx_view.rs,xlsx_comments.rs,xlsx_formulas.rs,xlsx_marks.rs,xlsx_print.rs}`, `exav-render-ooxml/src/view.rs`
and `exav-render-ooxml/src/shim/` are exav's own and the script does not write
them.

For a new upstream version, empty `scripts/office-import-drop.txt` of all but
its `keep` lines that end in `*`, then repeat until the list stops changing:
import, `cargo check --message-format=json`, `scripts/office-prune.py`. The
script also writes `gone` lines, for what needs something the copy leaves out;
like `keep` lines, they are checked in and stay.

To cut what a change here leaves unused, start from the checked-in list without
its `keep` lines that do not end in `*`: a run from the emptied list takes
hundreds of rounds. The checked-in list compiles but is not settled: another
prune drops more items, and not all of them can go without taking some back.

## What the script changes

Every `.rs` file is changed by it, and says so in its first line:

- `crate::` paths become module paths, and paths into another of the four crates
  name that crate.
- Paths to a crate that is replaced become `crate::shim::` paths.
- `feature = "..."` in `cfg` becomes `all()` or `any()`, for the features the
  published crates use to draw (`FEATURES` in the script). `test` becomes
  `any()`, and test-only items are left out.
- `target_arch = "wasm32"` becomes `any()`: upstream's browser branches call
  JavaScript, so wasm32 runs the native ones.
- Attributes only a crate root takes are removed, `alloc::` becomes `std::`, a
  `pub use` of a whole module becomes `pub(crate) use`, and a `macro_export`
  macro stays in its module.
- Items listed in `scripts/office-import-drop.txt` are left out: what no entry
  point reaches, and the parts of `fonts` that call a C decoder for font packs.

## Changes made to particular files

The script makes them too (`SUBSTITUTE` in it), so a new import keeps them or
stops where one no longer applies.

| file | change | why |
|---|---|---|
| `docx/document.rs` | a document opened with other than the default limits is still drawn from its model | upstream sends it through a save and a second parse, which only editing needs |
| `fonts/mod.rs`, `docx/{document,font}.rs`, `pptx/presentation.rs` | fonts embedded in a file are read without the `fonts` feature | that feature brings upstream's font manager |
| `docx/document.rs`, `docx/render_layout.rs`, `docx_edit/mod.rs`, `docx_parse/s9.rs` | the second half of opening is `from_parsed`, and a cut of a body can be forced (`cut_any_body`) | to show the first pages of a long document early |
| `ooxml_text/font_store.rs`, `docx/font.rs`, `pptx_render/layout.rs`, `xlsx_raster/{native,font_native}.rs`, `xlsx/workbook.rs` | a character the run's own faces lack is drawn from another registered face, and one no face has is listed (`office_import_glyphs.py`) | files name fonts without their characters |
| `pptx_render/layout.rs`, `pptx_raster/mod.rs` | the sizes of line ends | upstream took its values from another program's source; these are measured in PDF files PowerPoint exported, except `sm` and diamond, which are exav's own |
| `docx_layout/display_list.rs` | a link without a colour of its own is black, not blue | Word colours links through their style alone |
| `docx_layout/typed_measure.rs` | a field with no result takes no room, page numbers apart | the mark of a comment left a gap as wide as a digit |
| `docx_layout/{display_list,measure_blocks}.rs`, `docx_edit/layout_request.rs`, `docx/{font,requirements}.rs` | text no style names a font for is in Times New Roman, not Calibri | Word's own default without `docDefaults` |
| `ooxml_drawingml/media.rs` | the TIFF functions are `src/shim/tiff`'s | exav has its own TIFF decoder |
| `ooxml_text` | `echo` is left out | it is the browser editor's typing model |
| `xlsx/workbook.rs` | a sheet is rendered with the caller's faces through `xlsx_raster` | upstream needs its bundled font manager for that |
| `xlsx/{workbook,snapshot/assembly}.rs` | `mod marks`, its cache and the call that fills colour scales | `src/xlsx_marks.rs` draws colour scales, data bars and icon sets |
| `xlsx_model/numfmt.rs` | the built-in date formats 14 and 22 have a year of four digits | Excel shows them so |
| `xlsx_raster/font.rs` | the fallback face is `crate::fallback::sheet()` | fonts are the caller's, not embedded |
| `docx/render.rs`, `docx/font.rs`, `docx/mod.rs` | visibility, a `Clone`, and `mod pages` | `src/docx_pages.rs` draws every page from one layout, a block of pages at a time |
| `ooxml_text/font_store.rs` | two `unsafe` borrows of the font bytes are gone | the shaping shim's face owns what it reads |
| `ooxml_opc/source_bytes.rs` | an `assume_init` of zeroed bytes becomes zeroed bytes | no `unsafe` |
| `xlsx_ops/remap.rs`, `xlsx_parse/{write,write/views,styles}.rs` | `as_ref()` removed or spelled out | the type is ambiguous with more crates in the build |
| `pptx_render/image_effects.rs` | a comment reworded | it named another product |
| `xlsx_calc/mod.rs` | the example of the module's documentation is marked `text` | it names upstream's crates, and the crate's documentation tests run for its README |
| `docx_layout/{table_row_break,footnotes,endnote_flow,display_list,types}.rs`, `docx_edit/engine.rs`, `docx_parse/smart_art.rs`, `xlsx/conditional.rs`, `xlsx_raster/font.rs`, `ooxml_text/measure` | table rows, notes, conditional formats and long texts are looked up in one pass, a page holds only the blocks of a note it shows, and a paragraph may have 1,000,000 runs (`office_import_growth.py`) | work and memory grew with the square of the file (`tests/growth.rs`) |
| `{docx,pptx,xlsx}` module roots, `pptx/render.rs`, `{docx,pptx}_raster`, `docx/render.rs`, `xlsx_raster` | the `*_view.rs` modules, a region of a page or slide drawn on its own, and a sheet's pixels before they are encoded (`office_import_view.py`) | a viewer keeps a file open and draws tiles |
| `xlsx_render/{mod,print_page}.rs`, `xlsx/workbook.rs`, `xlsx_parse/{mod,page_setup}.rs` | a printed page takes the conditional formats, `place_command` is visible, and `parse_print_parts` reads a sheet's print setup | `src/xlsx_print.rs` draws a region of a page as the screen shows its cells; the import keeps no sheet XML |
| `docx_edit/engine.rs`, `docx_layout/display_list.rs`, `xlsx/workbook.rs` | a document is laid out once and whole, the display list reads its JSON one way, and a workbook never builds the collaboration authority (`office_import_trim.py`) | a viewer draws and edits nothing; this code was compiled and never run |
| `docx_parse`, `docx_edit/{seed,shape_styles}.rs`, `docx_edit/{bridge,projection,structured}`, `docx_layout`, `ooxml_text/measure/line_filler.rs`, `pptx_render/layout.rs`, `xlsx_raster/font_native.rs` | what a document holds is charged as its parts are read (`src/docx_cost.rs`) and its text again as pages are made of it, the pieces of a line are packed (`src/docx_slices.rs`), rarely used fields are boxed, equal attributes and formats are shared, and what only saving or an unused reader needs is not made; a character in no font is listed when no other face is registered either (`office_import_word_memory.py`) | a small file took several GB |

## Fonts

Upstream embeds fallback fonts in `betteroffice-base-latin` and
`betteroffice-xlsx-raster`. Neither is copied: `set_fallback` takes the faces.

## Licence

The copied modules are Apache-2.0 (`LICENSE-APACHE`). exav's own files are MIT
(`LICENSE`). `NOTICE` gives the notices of both and of the parts under
`src/shim/` that come from other projects.

## Packages copied

All from the 0.7.1 release on crates.io, none from the upstream repository:

| crate (`betteroffice-`) | SHA-256 of the `.crate` |
|---|---|
| `docx` | `6ab6c667c0e4a83b7f47a85b45b2c9acce2b718c1aea4b3fe162ff5c24f6676a` |
| `docx-edit` | `7256f7a868df3d372ac3815c296ce0f434462985d6adf9e4c610029547a905b5` |
| `docx-layout` | `05c14b52405376d6d390dd3db4ae7647b6fb775781faafbc1ab698d3b855f61e` |
| `docx-parse` | `23b5ab86a21652b4449eda7dd6f03a864942c8adb0f513790cc71f7e3c4e1470` |
| `docx-raster` | `cad282419a49501ce1b06ceae998ff2185de698ae77ca7a981e98b070b3ed126` |
| `drawingml` | `e1e36fcbbf6c8ec7a06cd15a53000db4469a452ed714372bac15f10af85bfac7` |
| `fonts` | `5f14018652719002e3ea71518c712e1634dbe4859833e6dac838170af131d841` |
| `metafile` | `7f5dd59c8d20ff394f6cadc737fd4ef65a57a0a6257a648337270d896c68f48a` |
| `ooxml-diff` | `c5064851f6eb4a9156acea84d1e51b98fc6b7cfd47f6ab2961267d25ec4ace85` |
| `ooxml-raster` | `18a0146035d0f84e6fefdf2cf026a471cb52551c777c6a25247033412a263687` |
| `ooxml-text` | `a3d4bf70bf06faf8d925c3f39ce0023a798c2bcfc1999b8fbe1d2db82a0dcc7e` |
| `opc` | `137b522abef9518be3452a4645b3f93c9d1932ddc1f852ea5fd2021b198986ff` |
| `pptx` | `3870da50c6ebd7152476e73494098a38f05e4d0729a80826bde742b412251685` |
| `pptx-edit` | `65371c84fc02c7bda51206f176edb1cc522b047b02ae47571b525a7ff686147e` |
| `pptx-parse` | `b5944e2c1ebe612db13211aa9eebb0adb40b44b59e1dc237d63ad30d9bae963d` |
| `pptx-raster` | `8edaf8172bbb49c0bb8adc435856755b222ee50a9d6ed127e141dbeb46d3d47f` |
| `pptx-render` | `fa3e90bf66dec83821a441192bee2c3827fc007d6a6c0df703ce732203cc63c1` |
| `xlsx` | `dd33091a5acbf1060492fa960d37dc3b08c467ea0d5a5e42527a470b1b349fd9` |
| `xlsx-calc` | `4ea564d00295279cc1d4165b608881b2ec2f84dd9abb80aa3a9fdb2391ab301c` |
| `xlsx-model` | `6327de5d136ed2517cf2ca0ccea1f1de76af4ec14e7213217d53a8b0ee0be880` |
| `xlsx-ops` | `6096c0b6c1c40ce46f7b11180200f56e85c27ffc1c107c3453ced0d417b9fbc4` |
| `xlsx-parse` | `9944090079033c408324cca4c75138053d07d382066a2b33e283c87dedba212a` |
| `xlsx-raster` | `a3203e81aa554709cec57abd5ec31bdca6606ad2bc8fdc3190ae1bf547e35fcb` |
| `xlsx-render` | `0a1828de0a7e97a4d2915d1b50f65395010cf45dc0afc21e7a9059085000c59e` |

//! Work and memory must grow with the file, whatever is repeated in it. See
//! `growth/mod.rs`; without the test harness, as each file is drawn in a process
//! of its own: `cargo test --release --test growth -- word excel-cells`.

#![forbid(unsafe_code)]

#[path = "../../exav-office-base/src/shim/guard/growth/mod.rs"]
mod growth;

use std::ops::ControlFlow;
use std::process::ExitCode;

use exav_office::{Fallback, guard, set_fallback};
use growth::{Cost, Kind};

const FONTS: [&[u8]; 4] = [
    include_bytes!("../../exav-render/fonts/pdf/Tinos-Regular.woff2"),
    include_bytes!("../../exav-render/fonts/pdf/Tinos-Italic.woff2"),
    include_bytes!("../../exav-render/fonts/pdf/Tinos-Bold.woff2"),
    include_bytes!("../../exav-render/fonts/pdf/Tinos-BoldItalic.woff2"),
];

fn draw(kind: Kind, file: &[u8]) -> Result<Cost, String> {
    let mut drawn = false;
    // What is on the pages of a document is worked out as they are drawn: every
    // one, small.
    let each_page = kind == Kind::Word;
    let scale = if each_page { 0.1 } else { 1.0 };
    let wanted = &|page: usize| each_page || page == 0;
    let each = |_: usize, _: Vec<u8>| {
        drawn = true;
        ControlFlow::Continue(())
    };
    // Those that stop a repetition from multiplying another; no budget.
    let default = guard::Limits::default();
    let limits = guard::Limits {
        word_name_chars: default.word_name_chars,
        word_tab_stops: default.word_tab_stops,
        word_shape_paths: default.word_shape_paths,
        ..guard::Limits::OFF
    };
    let (result, report) = guard::file(limits, || match kind {
        Kind::Word => exav_office::docx_pages(file, &[], scale, wanted, each),
        Kind::Excel => exav_office::xlsx_sheets(file, &[], scale, wanted, each),
        Kind::Slides => exav_office::pptx_slides(file, &[], scale, wanted, each),
    });
    result.map_err(|why| why.to_string())?;
    if !drawn || report.work == 0 {
        return Err("nothing was drawn or counted".to_owned());
    }
    Ok(Cost {
        work: report.work,
        memory: report.peak_memory,
        ..Cost::default()
    })
}

fn main() -> ExitCode {
    // Before the memory of a drawing is measured.
    let [regular, italic, bold, bold_italic] = FONTS.map(<[u8]>::to_vec);
    set_fallback(Fallback {
        sheet: regular.clone(),
        regular,
        italic,
        bold,
        bold_italic,
    })
    .expect("the fonts of the repository");
    growth::main(draw)
}

# exav-office

Draws Word, Excel and PowerPoint files (DOCX, XLSX, PPTX) to PNG pictures, in
safe Rust. It is what [`exav-render`](https://crates.io/crates/exav-render), the
exav daemon's thumbnails and [`@exav/viewer`](https://www.exav.org/viewer/)
draw these files with.

It is a render-only copy of [BetterOffice](https://github.com/openooxml/betteroffice)
0.7.1 (Apache-2.0), changed for files nobody vouches for: one budget of work and
memory for a file, and limits on what its XML, pictures and shapes may ask for.
[UPSTREAM.md](UPSTREAM.md) lists what differs.

Fonts are the caller's. `set_fallback` takes the faces for text that no other
covers, once for the process; each call takes the faces of the families the file
names.

```rust
use std::ops::ControlFlow;

let faces = [exav_office::Face { family: "Calibri", bold: false, italic: false, data: &calibri }];
exav_office::docx_pages(&file, &faces, 1.0, &|page| page < 3, |page, png| {
    std::fs::write(format!("page-{page}.png"), png).expect("writable");
    ControlFlow::Continue(())
})?;
```

`pptx_slides` and `xlsx_sheets` work the same way. Each call draws in a thread of
its own with a large stack. Set other limits by running it in
`exav_office::guard::file`, which also says what was left out. A drawing has no
time limit: to stop one, run it in a process or a worker you can end.

Features: `docx`, `pptx` and `xlsx`, all on by default.

The API follows exav's needs and changes with its releases.

License: MIT for exav's code, Apache-2.0 for BetterOffice's; see NOTICE.

# exav-render-ooxml

Internal part of exav-render-docx, -xlsx and -pptx: what the three formats
share. It reads Open XML packages, lays out text, draws shapes and pictures and
keeps the budget of work and memory. Use one of
[`exav-render-docx`](https://crates.io/crates/exav-render-docx),
[`-xlsx`](https://crates.io/crates/exav-render-xlsx) or
[`-pptx`](https://crates.io/crates/exav-render-pptx); this crate has no API of
its own to rely on.

Most of it is a render-only copy of
[BetterOffice](https://github.com/openooxml/betteroffice) 0.7.1 (Apache-2.0).
[UPSTREAM.md](UPSTREAM.md) lists what differs, in all four crates.

License: MIT for exav's code, Apache-2.0 for BetterOffice's; see NOTICE.

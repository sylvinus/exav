# exav-render-shared

Internal part of [exav-render](../exav-render): the scene of drawing operations
and its rasterizer, the image decoders, and the small readers that its other
parts share. Not a stable interface: use exav-render, which re-exports what is
meant for callers.

`#![forbid(unsafe_code)]`.

MIT. The vendored decoders keep their licences in `src/image_codecs/`; `NOTICE`
says the rest.

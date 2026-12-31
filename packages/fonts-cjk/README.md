# @exav/fonts-cjk

Chinese, Japanese and Korean fonts to draw the documents that name such fonts
and do not hold them, for `@exav/viewer` and `exav-render`. Other scripts,
symbols, emoji and the widths of Calibri and Cambria are in `@exav/fonts`, which
is much smaller.

Noto Sans and Noto Serif, regular, SC, TC, JP and KR. Each is two WOFF2 files:
`-common` (GB 2312, Big5 level 1, JIS X 0208 or all Hangul syllables, with the
characters that are neither han nor hangul) and `-rest`, fetched only when a page
needs it. `fonts.json` lists them, in the form the README of `@exav/fonts`
describes.

Serve the folder and give its address to the viewer, alone or with that of
`@exav/fonts`:

    pdf({ fonts: { url: ["/fonts/", "/fonts-cjk/"] } })

With the command line:

    exav-render file.pdf -o page.png --fonts node_modules/@exav/fonts-cjk

The files are not in the source repository: `packages/fonts/cut.py` there makes
them and says from which commits.

## Licence

SIL Open Font License 1.1: `LICENSE` has the fonts' copyright and the text. The
files are subsets, so modified versions; no Reserved Font Name is declared for
them.

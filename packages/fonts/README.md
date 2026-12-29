# @exav/fonts

Fonts to draw the documents that name fonts and do not hold them.
`@exav/viewer` does not install this package; it fetches a file when a page
lacks a character the file has.

- **Chinese, Japanese, Korean**: Noto Sans and Noto Serif, regular, SC, TC, JP
  and KR. Each is two WOFF2 files: `-common` (GB 2312, Big5 level 1,
  JIS X 0208 or all Hangul syllables, with the characters that are neither han
  nor hangul) and `-rest`, fetched only when a page needs it.
- **Calibri and Cambria**: Exav Sans C (Carlito renamed) and Caladea, four
  styles each, with the same widths. Calibri Light is drawn with Exav Sans C
  too.
- **Other scripts**: Noto Sans for Arabic, Thai and Devanagari (regular and
  bold), Bengali, Tamil, Telugu, Gujarati, Gurmukhi, Kannada, Malayalam,
  Sinhala, Lao, Khmer, Myanmar, Armenian, Georgian and Ethiopic; Noto Serif
  Tibetan. Latin, Greek, Cyrillic, Vietnamese and Hebrew are in the fonts
  `@exav/viewer` has.
- **Mathematics, symbols, emoji**: STIX Two Math (with its `MATH` table), Noto
  Sans Symbols, Noto Sans Symbols 2 and Noto Emoji. Emoji are drawn in one
  colour, the text's.

`fonts.json` lists them: `file`, `family`, `style`, `weight`, `scripts`,
`aliases`, `size` (bytes), `unpacked` (bytes of the font it holds), `sha256`,
`licence`, and where they apply `standsFor` (the families whose widths a font
has) and `ranges` (pairs of first and last code points the file is tried for,
when no family named gave the character). The files of a family, and those
whose `ranges` hold a character, are tried in the order listed.

With the command line:

    exav-render file.pdf -o page.png --fonts node_modules/@exav/fonts

Only the Exav Sans C and Caladea files are in the source repository. `cut.py`,
beside this file, makes the others and says from which commits.

## Licence

SIL Open Font License 1.1: `LICENSE` has each font's copyright and the text.
The CJK files are subsets and Noto Emoji is one weight of the variable font,
so modified versions; no Reserved Font Name is declared for them. Caladea and
the files of the other scripts, symbols and mathematics are whole fonts
converted to WOFF2; the Reserved Font Name of STIX ("TM Math") is in no name
they have. Exav Sans C derives from Carlito 1.104, by The Carlito Project
Authors: Carlito declares "Carlito" as a Reserved Font Name, so the WOFF2 files
have another name. Outlines, widths and layout tables are unchanged.

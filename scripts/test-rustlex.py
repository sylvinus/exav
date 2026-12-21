#!/usr/bin/env python3
"""Tests of scripts/rustlex.py, the reader of Rust sources that scripts/stats.py
and scripts/deps-review.py count `unsafe` with: the cases that a lexer written
with regular expressions on lines gets wrong.

    python3 -I scripts/test-rustlex.py
"""

import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.append(str(Path(__file__).resolve().parent))
import rustlex  # noqa: E402


def unsafe_lines(src):
    """The lines of the `unsafe` tokens of a source."""
    return rustlex.RustFile(src).unsafe


class LexTests(unittest.TestCase):
    def test_raw_strings_with_hashes_end_at_their_own_hashes(self):
        src = (
            'let a = r#"unsafe "quoted" unsafe"#;\n'
            'let b = r##"a "# unsafe "## ; unsafe { }\n'
            'let c = br#"unsafe"#;\n'
            'let d = r#"two\nlines unsafe\n"#; unsafe { }\n'
        )
        # The block of line 2, and the one that ends a raw string of lines 4 to 6.
        self.assertEqual(unsafe_lines(src), [2, 6])

    def test_char_and_byte_literals_are_told_from_lifetimes(self):
        src = (
            "let a = b'u'; let b = '\"'; let c = '\\''; let d = b'\\''; let e = '\\u{75}';\n"
            "fn f<'a>(x: &'a str) -> &'a str { unsafe { x } }\n"
            "let s = \"it's unsafe\"; let t = 'x'; unsafe { }\n"
            "struct S<'a, 'b: 'a>(&'a u8, &'b u8); unsafe impl Send for S<'_, '_> {}\n"
        )
        self.assertEqual(unsafe_lines(src), [2, 3, 4])

    def test_block_comments_nest(self):
        src = "/* a /* unsafe */ still a comment unsafe */ unsafe { }\n/* unsafe\nunsafe */ unsafe fn f() {}\n"
        self.assertEqual(unsafe_lines(src), [1, 3])

    def test_doc_comments_and_attribute_strings_are_not_code(self):
        src = (
            "/// unsafe\n//! unsafe\n/** unsafe */\n/*! unsafe */\n"
            '#[doc = "unsafe"]\n#[cfg(feature = "simd-unsafe")]\nlet a = "// unsafe";\nunsafe { }\n'
            'let b = "/* unsafe"; unsafe { }\n'
        )
        # A string that holds `//` or `/*` does not hide the code after it.
        self.assertEqual(unsafe_lines(src), [8, 9])

    def test_unsafe_in_a_macro_body_is_code(self):
        src = "macro_rules! call {\n    ($f:ident) => {\n        unsafe { $f() }\n    };\n}\n"
        self.assertEqual(unsafe_lines(src), [3])

    def test_a_raw_identifier_is_not_the_keyword(self):
        src = "fn r#unsafe() {}\nlet x = r#unsafe;\nunsafe { r#unsafe() }\n"
        self.assertEqual(unsafe_lines(src), [3])

    def test_what_the_lint_flags_without_the_keyword_is_listed_apart_and_counted(self):
        src = (
            '#[no_mangle]\npub extern "C" fn a() {}\n#[export_name = "b"]\npub fn b() {}\n'
            '#[link_section = ".x"]\nstatic C: u8 = 0;\ncore::arch::global_asm!("nop");\n'
            '#[unsafe(no_mangle)]\npub extern "C" fn d() {}\nlet s = "global_asm!";\n'
        )
        f = rustlex.RustFile(src)
        self.assertEqual(f.implicit, [1, 3, 5, 7])
        # `#[unsafe(no_mangle)]` has the keyword, which is counted as such.
        self.assertEqual(f.unsafe, [8])
        # The count has both: the four markers and the keyword.
        group = lambda p, t: None if t else "x"  # noqa: E731
        self.assertEqual(rustlex.count_rust({"c-1.0.0/src/lib.rs": src}, group)[1]["x"], 5)


if __name__ == "__main__":
    unittest.main()

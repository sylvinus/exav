#!/usr/bin/env python3
"""Tests of scripts/check-layers.py: a wrong reference is caught, however it is
written, and a right one is not.

    python3 -I scripts/test-check-layers.py
"""

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("check_layers", HERE / "check-layers.py")
check_layers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_layers)

LIB = """
pub mod formats;
pub mod view;
pub mod office_draw;
pub use formats::dicom;
"""

FILES = {
    "lib.rs": LIB,
    "formats/mod.rs": "pub mod dicom; pub mod invoice; pub use other::image;",
    "formats/dicom.rs": "use crate::image::Pixels; pub struct File;",
    "formats/invoice.rs": "pub struct Invoice;",
    "office_draw.rs": "use crate::formats::image::Pixels;",
    "view.rs": "use crate::dicom::File; use crate::formats::invoice::Invoice;",
}


def errors(changes, allowed=()):
    with tempfile.TemporaryDirectory() as crate:
        for name, text in {**FILES, **changes}.items():
            path = Path(crate) / "src" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return check_layers.check(crate, list(allowed))[0]


class Layers(unittest.TestCase):
    def test_the_base_uses_no_part_and_the_top_uses_all(self):
        self.assertEqual(errors({}), [])

    def test_a_wrong_reference_is_caught_however_it_is_written(self):
        for source in (
            "use crate::formats::dicom::File;",
            "use crate::dicom::File;",
            "use crate::{formats::{image, dicom as other}};",
            "use super::formats::dicom;",
            "fn f() -> crate::formats::dicom::File { todo!() }",
            "mod inner { use super::super::formats::dicom::File; }",
            '#[cfg(feature = "dicom")]\nuse crate::formats::dicom::*;',
        ):
            found = errors({"formats/mod.rs": "pub mod dicom; pub mod invoice;" + source})
            self.assertEqual(len(found), 1, f"{source}: {found}")
            self.assertIn("formats (base) uses formats::dicom (dicom)", found[0])

    def test_a_part_uses_no_other_part(self):
        found = errors({"formats/invoice.rs": "use super::dicom::File;"})
        self.assertEqual(len(found), 1, found)
        self.assertIn("formats::invoice (invoice) uses formats::dicom (dicom)", found[0])

    def test_tests_comments_and_strings_are_left_out(self):
        source = """
        // crate::formats::dicom::File
        const S: &str = "crate::formats::dicom";
        #[cfg(test)]
        mod tests { use crate::formats::dicom::File; }
        #[cfg(test)]
        use crate::formats::dicom::File;
        """
        self.assertEqual(errors({"formats/invoice.rs": source}), [])

    def test_an_exception_is_allowed_and_an_unused_one_is_not(self):
        wrong = {"formats/invoice.rs": "use crate::dicom::File;"}
        allowed = [("formats::invoice", "formats::dicom", "why")]
        self.assertEqual(errors(wrong, allowed), [])
        found = errors({}, allowed)
        self.assertEqual(len(found), 1, found)
        self.assertIn("take the entry out", found[0])

    def test_a_module_in_no_layer_is_refused(self):
        found = errors(
            {"formats/mod.rs": "pub mod dicom; pub mod invoice; pub mod new;",
             "formats/new.rs": ""}
        )
        self.assertEqual(len(found), 1, found)
        self.assertIn("in no layer", found[0])


if __name__ == "__main__":
    unittest.main()

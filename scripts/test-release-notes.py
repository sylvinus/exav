#!/usr/bin/env python3
"""Tests of scripts/release-notes.py.

    python3 -I scripts/test-release-notes.py
"""

import importlib.util
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
SCRIPT = Path(__file__).resolve().parent / "release-notes.py"
spec = importlib.util.spec_from_file_location("release_notes", SCRIPT)
notes = importlib.util.module_from_spec(spec)
spec.loader.exec_module(notes)

WRAPPED = """\
## [1.1.0] - 2026-01-02

A paragraph
on two lines.

### Added

- **One**: an item
  on two lines.
- Two
  - nested
    and wrapped

  a second paragraph
  of Two

| a | b |
|---|---|
| 1 | 2 |

```sh
exav \\
  file
```

## [1.0.0] - 2026-01-01

Before.
"""

JOINED = """\
A paragraph on two lines.

### Added

- **One**: an item on two lines.
- Two
  - nested and wrapped

  a second paragraph of Two

| a | b |
|---|---|
| 1 | 2 |

```sh
exav \\
  file
```
"""


class ReleaseNotes(unittest.TestCase):
    def test_a_section_is_unwrapped(self):
        self.assertEqual(notes.unwrap(notes.section(WRAPPED, "1.1.0")), JOINED)

    def test_the_last_section_ends_with_the_file(self):
        self.assertEqual(notes.section(WRAPPED, "1.0.0"), "Before.\n")

    def test_a_version_without_a_section_is_an_error(self):
        with self.assertRaises(SystemExit):
            notes.section(WRAPPED, "1.1")

    def test_the_changelog_keeps_its_words_and_headings(self):
        text = notes.CHANGELOG.read_text(encoding="utf-8")
        joined = notes.unwrap(text)
        self.assertEqual(joined.split(), text.split())
        headings = [line for line in text.splitlines() if line.startswith("#")]
        self.assertEqual([line for line in joined.splitlines() if line.startswith("#")], headings)


if __name__ == "__main__":
    unittest.main()

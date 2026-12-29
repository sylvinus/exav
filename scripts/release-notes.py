#!/usr/bin/env python3
"""CHANGELOG.md with each paragraph and list item on one line.

A GitHub release shows every line break of its notes, unlike a Markdown file of
the repository, so the wrapped lines of the changelog are joined for it.

    python3 -I scripts/release-notes.py                   # the whole file
    python3 -I scripts/release-notes.py --version 0.0.4   # that version's notes
"""

import argparse
import re
import sys
from pathlib import Path

CHANGELOG = Path(__file__).resolve().parent.parent / "CHANGELOG.md"
FENCE = re.compile(r"\s*(```|~~~)")
ITEM = re.compile(r"\s*([-*+]|\d+[.)])\s")
# A heading, a table row, a quote, HTML, a rule or a link definition.
ALONE = re.compile(r"\s*(#{1,6}\s|\||>|<|(-{3,}|\*{3,}|_{3,})\s*$|\[[^\]]+\]:)")


def unwrap(text):
    out = []
    joinable = False  # the last line of `out` goes on with the next one
    fenced = False
    for line in text.splitlines():
        if FENCE.match(line):
            fenced = not fenced
            joinable = False
        elif fenced or not line.strip() or ALONE.match(line):
            joinable = False
        elif joinable and not ITEM.match(line):
            out[-1] += " " + line.strip()
            continue
        else:
            joinable = True
        out.append(line if fenced else line.rstrip())
    return "\n".join(out) + "\n"


def section(text, version):
    """What follows the `## [version]` heading, up to the next one."""
    found = re.search(
        rf"^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## |\Z)", text, re.M | re.S
    )
    if not found:
        sys.exit(f"release-notes: no section for {version}")
    return found.group(1).strip() + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--version", help="only the notes of this version")
    parser.add_argument("changelog", nargs="?", type=Path, default=CHANGELOG)
    args = parser.parse_args()
    text = args.changelog.read_text(encoding="utf-8")
    if args.version:
        text = section(text, args.version)
    sys.stdout.write(unwrap(text))


if __name__ == "__main__":
    main()

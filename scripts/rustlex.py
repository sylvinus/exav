"""Reads Rust sources the way scripts/stats.py and scripts/deps-review.py count
`unsafe`: by tokens, so a comment or a string that says `unsafe` is not one, and
code compiled for tests only is told apart from the rest.

Both scripts import this module; it is not a command.
"""

import posixpath
import re
from pathlib import Path

TOKEN = re.compile(
    r"""(?P<nl>\n)|(?P<ws>[^\S\n]+)|(?P<line>//[^\n]*)|(?P<block>/\*)
    |(?P<raw>[bc]?r(?P<hashes>\#*)")|(?P<str>[bc]?")|(?P<char>b?')
    |(?P<word>(?:r\#)?[A-Za-z_\u0080-\U0010ffff][0-9A-Za-z_\u0080-\U0010ffff]*)
    |(?P<num>[0-9][0-9A-Za-z_]*(?:\.[0-9][0-9A-Za-z_]*)?)|(?P<punct>.)""",
    re.X | re.S,
)
CHAR = re.compile(r"(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,6}\}|[^\n])|[^\\'\n])'")
LIFETIME = re.compile(r"[A-Za-z_][0-9A-Za-z_]*")
STRING_END = re.compile(r'(?:[^"\\]|\\.)*"', re.S)
PAIRS = {"(": ")", "[": "]", "{": "}"}

# Attributes that the `unsafe_code` lint flags without the keyword (edition 2021
# code), and `global_asm!`.
IMPLICIT_ATTRS = ("no_mangle", "export_name", "link_section")


def lex(text):
    """The tokens of a Rust source, comments left out, as (text, first line).
    A raw identifier (`r#unsafe`) is one token."""
    toks, i, n, line = [], 0, len(text), 1
    while i < n:
        m = TOKEN.match(text, i)
        kind, start, i = m.lastgroup, i, m.end()
        if kind == "nl":
            line += 1
            continue
        if kind in ("ws", "line"):
            continue
        if kind == "block":
            depth = 1
            while i < n and depth:
                j = min((k for k in (text.find("/*", i), text.find("*/", i)) if k >= 0), default=n)
                line += text.count("\n", i, j)
                if j == n:
                    i = n
                elif text.startswith("/*", j):
                    depth, i = depth + 1, j + 2
                else:
                    depth, i = depth - 1, j + 2
            continue
        if kind == "raw":
            end = text.find('"' + m.group("hashes"), i)
            i = n if end < 0 else end + 1 + len(m.group("hashes"))
        elif kind == "str":
            e = STRING_END.match(text, i)
            i = e.end() if e else n
        elif kind == "char":
            if c := CHAR.match(text, i):
                i = c.end()
            elif text[start] == "'" and (c := LIFETIME.match(text, i)):
                i = c.end()
            elif text[start] == "b":
                i = start + 1
        tok = text[start:i]
        toks.append((tok, line))
        line += tok.count("\n")
    return toks


def closing(words, i):
    """The index of the bracket closing the one at `i`."""
    open_, close, depth = words[i], PAIRS[words[i]], 0
    for j in range(i, len(words)):
        depth += (words[j] == open_) - (words[j] == close)
        if depth == 0:
            return j
    return len(words) - 1


def cfg_test(attr):
    """`cfg(test)` or `cfg(all(test, ...))`: compiled for tests only."""
    if attr == ["cfg", "(", "test", ")"]:
        return True
    return attr[:4] == ["cfg", "(", "all", "("] and "test" in attr and not {"not", "any"} & set(attr)


class RustFile:
    """A Rust source: its code lines, those compiled for tests only, the lines
    of its `unsafe` keywords (and, apart, of what the lint flags without the
    keyword: `implicit`), its `#[test]` attributes, its inner attributes as token lists, and
    the modules it declares in other files, as (name, #[path], for tests only)."""

    def __init__(self, text):
        toks = lex(text)
        words = [t for t, _ in toks]
        self.code, self.test, self.mods, self.tests = set(), set(), [], 0
        self.all_test = False
        self.inner = []
        self.implicit = []
        for tok, line in toks:
            self.code.update(range(line, line + tok.count("\n") + 1))
        self.unsafe = [line for tok, line in toks if tok == "unsafe"]
        i, attrs = 0, []
        while i < len(words):
            w = words[i]
            if w == "#" and i + 1 < len(words):
                inner = words[i + 1] == "!"
                b = i + 2 if inner else i + 1
                if b < len(words) and words[b] == "[":
                    j = closing(words, b)
                    attr = words[b + 1 : j]
                    self.tests += attr == ["test"]
                    if inner:
                        self.all_test |= cfg_test(attr)
                        self.inner.append(attr)
                    else:
                        attrs.append((attr, toks[i][1]))
                        if attr and attr[0] in IMPLICIT_ATTRS:
                            self.implicit.append(toks[i][1])
                    i = j + 1
                    continue
            if w == "global_asm" and i + 1 < len(words) and words[i + 1] == "!":
                self.implicit.append(toks[i][1])
            if w == "mod" and i + 2 < len(words):
                test = any(cfg_test(a) for a, _ in attrs)
                path = next((a[2].strip('"') for a, _ in attrs if a[:2] == ["path", "="] and len(a) > 2), None)
                if words[i + 2] == ";":
                    self.mods.append((words[i + 1], path, test))
                elif words[i + 2] == "{" and test:
                    first = min(line for _, line in attrs)
                    self.test.update(range(first, toks[closing(words, i + 2)][1] + 1))
            if w not in ("pub", "(", ")", "crate", "super", "self", "in"):
                attrs = []
            i += 1


def mod_path(decl, name, path, files):
    """The file of `mod name;` declared in `decl`, when it is one of `files`."""
    d = posixpath.dirname(decl)
    if path:
        found = posixpath.normpath(posixpath.join(d, path))
        return found if found in files else None
    stem = posixpath.basename(decl)[:-3]
    if stem not in ("lib", "main", "mod", "build") and posixpath.basename(d) not in (
        "tests", "benches", "examples", "bin", "fuzz_targets",
    ):
        d = posixpath.join(d, stem)
    return next((f for f in (f"{d}/{name}.rs", f"{d}/{name}/mod.rs") if f in files), None)


def count_rust(files, group_of):
    """Lines, `unsafe` keywords and `#[test]` attributes of the Rust sources
    `files` ({path: text}), by group: `group_of(path, tests)` names the group
    of a file, or of its lines compiled for tests only when `tests`, or None
    to leave them out. Also the units (first path part) with an `unsafe`.
    What the `unsafe_code` lint flags without the keyword (`#[no_mangle]`,
    `#[export_name]`, `#[link_section]`, `global_asm!`) counts as one each."""
    parsed = {p: RustFile(t) for p, t in files.items()}
    tests_only = set()
    todo = [p for p, f in parsed.items() if f.all_test]
    todo += [m for p, f in parsed.items() for name, path, t in f.mods if t and (m := mod_path(p, name, path, parsed))]
    while todo:
        p = todo.pop()
        if p not in tests_only:
            tests_only.add(p)
            todo += [m for name, path, _ in parsed[p].mods if (m := mod_path(p, name, path, parsed))]
    lines, unsafe, tests, units = {}, {}, {}, set()
    for p, f in parsed.items():
        test = f.code if p in tests_only else f.code & f.test
        marks = f.unsafe + f.implicit
        for g, ls in ((group_of(p, False), f.code - test), (group_of(p, True), test)):
            if g is None or not ls:
                continue
            n = sum(1 for line in marks if line in ls)
            lines[g] = lines.get(g, 0) + len(ls)
            unsafe[g] = unsafe.get(g, 0) + n
            if n:
                units.add(p.split("/")[0])
        if (g := group_of(p, False)) is not None:
            tests[g] = tests.get(g, 0) + f.tests
    return lines, unsafe, tests, units


def dependency_group(path, tests):
    """`path` is <crate>-<version>/<path in the crate>: the code of a dependency
    that a build can link, not its tests, benches, examples or build script."""
    inner = path.split("/", 1)[1]
    if tests or inner.split("/")[0] in ("tests", "benches", "examples") or inner == "build.rs":
        return None
    return "dependencies"


def crate_sources(name, version, directory):
    """The Rust files of a crate, {<name>-<version>/<path in the crate>: text}."""
    return {
        f"{name}-{version}/{f.relative_to(directory).as_posix()}": f.read_text("utf-8", "replace")
        for f in sorted(Path(directory).rglob("*.rs"))
    }

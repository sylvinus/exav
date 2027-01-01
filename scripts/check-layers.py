#!/usr/bin/env python3
"""Fails when a module of exav-render refers to one it may not.

The crate has three layers: the shared base, which uses no part; the parts,
each of which uses the base and no other part; and the top, which may use all
of them. So a part can move to a crate of its own as a move of folders. The
drawing, image, PDF and CAD layers are crates of their own already, which cargo
keeps apart.

The references are the paths that begin with `crate`, `self` or `super`, `use`
groups included, in the code of every feature but not in tests.

usage: scripts/check-layers.py [--list] [CRATE_DIR]
"""

import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.append(str(Path(__file__).resolve().parent))
from rustlex import RustFile, cfg_test, closing, lex, mod_path  # noqa: E402

BASE = "base"
TOP = "top"

# The layer of a module is that of the longest prefix of its path listed here.
LAYERS = {
    "": TOP,
    "view": TOP,
    "thumbnail": TOP,
    # Puts the built-in fonts and those of folders together for each part.
    "fonts": TOP,
    # The text and the QR codes of a file of any format.
    "formats::text": TOP,
    "formats::qr": TOP,
    "formats::drawable": TOP,
    # `formats` itself and what it re-exports of exav-render-shared.
    "formats": BASE,
    "draw": BASE,
    "image": BASE,
    "image_codecs": BASE,
    "formats::office": "office",
    "office_draw": "office",
    "formats::dicom": "dicom",
    "formats::invoice": "invoice",
    "formats::markdown": "markdown",
    "formats::text_view": "text_view",
}

# References that stay, as (from, to, why): prefixes of module paths.
ALLOWED = []


def within(path, prefix):
    return prefix == "" or path == prefix or path.startswith(prefix + "::")


def layer(path):
    best = max((p for p in LAYERS if within(path, p)), key=len)
    return LAYERS[best]


def declared(path):
    """A module under `formats` or the root that no prefix names is not placed."""
    parts = path.split("::")
    top = "::".join(parts[:2] if parts[0] == "formats" else parts[:1])
    return top in LAYERS or parts[0] == "main"


def modules(src):
    """The files of the crate's library as {module path: file}."""
    files = {p.as_posix() for p in src.rglob("*.rs")}
    found, todo = {}, [("", (src / "lib.rs").as_posix())]
    while todo:
        module, file = todo.pop()
        found[module] = file
        for name, path, test in RustFile(Path(file).read_text()).mods:
            child = mod_path(file, name, path, files)
            if child and not test:
                todo.append((f"{module}::{name}".lstrip(":"), child))
    return found


def without_tests(toks):
    """The tokens left once every item compiled for tests only is taken out."""
    words = [t for t, _ in toks]
    out, i = [], 0
    while i < len(words):
        if words[i] == "#" and i + 1 < len(words) and words[i + 1] == "[":
            j = closing(words, i + 1)
            if cfg_test(words[i + 2 : j]):
                i = item_end(words, j + 1)
                continue
        out.append(toks[i])
        i += 1
    return out


def item_end(words, i):
    """One past the item, field or arm that begins at `i`."""
    while i < len(words):
        if words[i] == "{":
            return closing(words, i) + 1
        if words[i] in "([":
            i = closing(words, i) + 1
            continue
        if words[i] in (";", ","):
            return i + 1
        i += 1
    return i


def tree(words, i, prefix, out):
    """Reads a path or a `use` group at `i`, gives the paths it names to `out`
    and returns the index past it."""
    path = list(prefix)
    while i < len(words):
        if words[i] == "{":
            end = closing(words, i)
            j = i + 1
            while j < end:
                j = tree(words, j, path, out)
                # Past `as name` to the next entry.
                while j < end and words[j] != ",":
                    j += 1
                j += 1
            return end + 1
        if words[i] == "*":
            out.append(path)
            return i + 1
        path.append(words[i])
        if words[i + 1 : i + 3] != [":", ":"]:
            i += 1
            break
        i += 3
        if words[i] == "<":
            break
    out.append(path)
    return i


def references(module, text):
    """(line, target module path as a list) for each reference in `text`."""
    toks = without_tests(lex(text))
    words = [t for t, _ in toks]
    stack, depth, i = [], 0, 0
    while i < len(words):
        w = words[i]
        if w == "mod" and i + 2 < len(words) and words[i + 2] == "{":
            stack.append((words[i + 1], depth))
            depth += 1
            i += 3
            continue
        if w == "{":
            depth += 1
        elif w == "}":
            depth -= 1
            if stack and stack[-1][1] == depth:
                stack.pop()
        if w in ("crate", "super", "self") and words[i + 1 : i + 3] == [":", ":"]:
            if i >= 2 and words[i - 2 : i] == [":", ":"]:
                i += 1
                continue
            here = [s for s in module.split("::") if s] + [name for name, _ in stack]
            j = i
            if w == "crate":
                here = []
                j += 3
            elif w == "self":
                j += 3
            while words[j : j + 3] == ["super", ":", ":"]:
                here = here[:-1]
                j += 3
            found = []
            end = tree(words, j, here, found)
            for path in found:
                yield toks[i][1], path
            i = end
            continue
        i += 1


def target(path, mods, aliases):
    """The module a path ends in: its longest prefix that is one."""
    for alias, real in aliases.items():
        if path[: 1] == [alias]:
            path = real + path[1:]
    for n in range(len(path), -1, -1):
        name = "::".join(path[:n])
        if name in mods:
            return name


def aliases_of(lib):
    """`pub use formats::image;` in lib.rs: `crate::image` is that module."""
    words = [t for t, _ in lex(lib)]
    found = {}
    for i, w in enumerate(words):
        if w == "use" and words[i + 1] == "formats":
            paths = []
            tree(words, i + 1, [], paths)
            for path in paths:
                found[path[-1]] = path
    return found


def check(crate, allowed):
    """(errors, every reference across modules as (file, line, from, to))."""
    src = Path(crate) / "src"
    mods = modules(src)
    aliases = aliases_of(Path(mods[""]).read_text())
    errors, refs, used = [], [], set()
    for module, file in sorted(mods.items()):
        if not declared(module or "lib") and module:
            errors.append(f"{file}: module {module} is in no layer: add it to LAYERS")
            continue
        seen = set()
        for line, path in references(module, Path(file).read_text()):
            to = target(path, mods, aliases)
            if to is None or (line, to) in seen:
                continue
            seen.add((line, to))
            mine, theirs = layer(module), layer(to)
            # The root of the crate and `formats/mod.rs` hold what is common.
            if to in ("", "formats") or mine == theirs:
                continue
            refs.append((file, line, module, to))
            if mine == TOP or theirs == BASE:
                continue
            for n, (frm, dest, _) in enumerate(allowed):
                if within(module, frm) and within(to, dest):
                    used.add(n)
                    break
            else:
                errors.append(f"{file}:{line}: {module or 'lib'} ({mine}) uses {to} ({theirs})")
    errors += [
        f"ALLOWED: {frm} no longer uses {dest}: take the entry out"
        for n, (frm, dest, _) in enumerate(allowed)
        if n not in used
    ]
    return errors, refs


def main(argv):
    listing = "--list" in argv
    argv = [a for a in argv if a != "--list"]
    crate = argv[0] if argv else Path(__file__).parent.parent / "crates" / "exav-render"
    errors, refs = check(crate, ALLOWED)
    if listing:
        for file, line, module, to in refs:
            print(f"{file}:{line}: {module or 'lib'} ({layer(module)}) -> {to} ({layer(to)})")
    for error in errors:
        print(error, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

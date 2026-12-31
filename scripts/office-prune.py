#!/usr/bin/env python3
"""Grow scripts/office-import-drop.txt from the compiler's findings.

    office-prune.py MESSAGES TREE

TREE is the output of office-import.py with the current list, and MESSAGES the
output of `cargo check --message-format=json` of a crate built from it. Items
reported as dead are added. A dropped item that turns out to be needed is taken
back and kept (the lines `keep` of the list), so run import, check and prune
again until the list stops changing. A line `keep <tab> file <tab> *`, written by
hand, keeps a whole file that no entry point reaches yet.
"""

import collections
import importlib.util
import json
import pathlib
import re
import sys

spec = importlib.util.spec_from_file_location(
    "office_import", pathlib.Path(__file__).with_name("office-import.py")
)
tree_of = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tree_of)

HEADER = """\
# What scripts/office-import.py leaves out of the BetterOffice sources.
# file <tab> item: added by scripts/office-prune.py, or by hand.
# keep <tab> file <tab> item: needed after all, never add it again.
# back <tab> file <tab> item: taken back once.
# gone <tab> file <tab> item: names what the copy does not have, never take it back.
"""

# "Cannot find" errors: what they name is not there to be found.
NOT_FOUND = {"E0405", "E0407", "E0412", "E0422", "E0423", "E0425", "E0432", "E0433", "E0560", "E0599", "E0609"}


def read(path):
    drops, marks = collections.defaultdict(set), {"keep": set(), "back": set(), "gone": set()}
    if path.exists():
        for line in path.read_text().splitlines():
            if not line or line.startswith("#"):
                continue
            fields = line.split("\t")
            if fields[0] in marks:
                marks[fields[0]].add((fields[1], fields[2]))
            else:
                drops[fields[0]].add(fields[1])
    for file, key in marks["gone"]:
        drops[file].add(key)
    return drops, marks["keep"], marks["back"], marks["gone"]


def write(path, drops, keep, back, gone):
    lines = [f"{file}\t{key}" for file in sorted(drops) for key in sorted(drops[file])]
    lines += [f"keep\t{file}\t{key}" for file, key in sorted(keep)]
    lines += [f"back\t{file}\t{key}" for file, key in sorted(back - keep)]
    lines += [f"gone\t{file}\t{key}" for file, key in sorted(gone)]
    path.write_text(HEADER + "".join(line + "\n" for line in lines))


def bound_name(key):
    """The name an item's key introduces, or None."""
    last = key.rsplit(" / ", 1)[-1]
    if last.startswith("use:"):
        return last[4:]
    m = re.match(r"(?:fn|struct|enum|union|type|trait|mod|static|const|macro_rules!) (\w+)$", last)
    return m[1] if m else None


def words_outside_uses(text):
    text = re.sub(r"//.*", "", text)
    text = re.sub(r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?use\s[^;]*;", "", text)
    return set(re.findall(r"\w+", text))


class Tree:
    def __init__(self, root):
        self.root = root
        self.cache = {}
        self.words = None
        self.defined = None

    def types(self):
        """The names of the types the tree defines."""
        if self.defined is None:
            item = r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|union|type) (\w+)"
            self.defined = {n for p in self.root.rglob("*.rs") for n in re.findall(item, p.read_text())}
        return self.defined

    def file(self, name):
        """(relative path, text, items) of a file a diagnostic names."""
        if name not in self.cache:
            rel = name.split("src/", 1)[-1]
            # One directory per crate; a module is in only one of them.
            path = next((p for p in self.root.glob(f"*/{rel}") if p.is_file()), None)
            if path is None:
                self.cache[name] = None
            else:
                text = path.read_text()
                self.cache[name] = (rel, text, list(tree_of.items(text)))
        return self.cache[name]

    def uses(self, name, word, start):
        """Whether `word` of the import at `start`, in the file a diagnostic
        names, is used: in that file, or anywhere if it is passed on."""
        own = self.file(name)[1]
        if not own[start:].lstrip().startswith("pub"):
            return word in words_outside_uses(own)
        if self.words is None:
            self.words = set().union(*(words_outside_uses(p.read_text()) for p in self.root.rglob("*.rs")))
        return word in self.words

    def at(self, span):
        """The file of `span`, its offset in characters, and the items holding it."""
        found = self.file(span["file_name"])
        if not found:
            return None
        rel, text, items = found
        offset = len(text.encode()[: span["byte_start"]].decode())
        return rel, offset, [i for i in items if i[2] <= offset < i[3]]


def missing(code, message):
    """The names a "cannot find" error says are not there."""
    quoted = re.findall(r"`([^`]*)`", message)
    if code != "E0432":
        quoted = quoted[:1]
    return {words[-1] for q in quoted if (words := re.findall(r"[A-Za-z_]\w*", q))}


def of_types(definers, types):
    """Of the dropped items of one name, those of a type the error names,
    or all if none is."""
    return {(f, k) for f, k in definers if any(re.search(rf"\b{t}\b", k) for t in types)} or definers


def narrow(definers, message, rel):
    """Of the dropped items of one name, those the error is likeliest about:
    of the module it names, else of the file it is in, else all."""
    paths = re.findall(r"\bin (?:module )?`([\w:]+)`", message)
    if message.startswith("unresolved import"):
        paths = [p.rsplit("::", 1)[0] for p in re.findall(r"`([\w:]+)`", message) if "::" in p]
    for path in paths:
        module = path.removeprefix("crate::").replace("::", "/")
        ends = (f"{module}.rs", f"{module}/mod.rs")
        of_module = {(f, k) for f, k in definers if f in ends or f.endswith(tuple("/" + e for e in ends))}
        if of_module:
            return of_module
    # An import of another file is that file's own affair.
    definers = {(f, k) for f, k in definers if f == rel or not k.startswith("use:")}
    return {(f, k) for f, k in definers if f == rel} or definers


def self_type(key):
    """The name of the type that implementation `key` is for."""
    head, count = key.rsplit(" / ", 1)[-1], 1
    while count:
        head, count = re.subn(r"<[^<>]*>", "", head)
    return re.findall(r"\w+", head)[-1]


def still_named(tree, added, candidates):
    """Of `candidates`, the items whose name code that stays still has. The
    compiler calls dead a type it never sees built, whatever signatures it is
    in, and says nothing of dead code that itself names a dead item."""
    kind = re.compile(r"(?:fn|struct|enum|union|type|trait|static|const|macro_rules!) (\w+)$")
    named = {(f, k): m[1] for f, k in candidates if (m := kind.match(k.rsplit(" / ", 1)[-1]))}
    names = set(named.values())
    # name -> for each use of it, the items around it, and the type whose impl it is in.
    uses = collections.defaultdict(list)
    for path in tree.root.rglob("*.rs"):
        rel = path.relative_to(tree.root).as_posix().split("/", 1)[1]
        text = path.read_text()
        items = list(tree_of.items(text))
        # Strings stay: an attribute names its function in one.
        code = re.sub(r"(?m)(?<![:\"])//.*", lambda m: " " * len(m[0]), text)
        code = re.sub(r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?use\s[^;]*;", lambda m: " " * len(m[0]), code)
        for word in re.finditer(r"\w+", code):
            if word[0] not in names:
                continue
            around = [(key, keyword) for key, keyword, start, stop, _ in items if start <= word.start() < stop]
            owners = {self_type(key) for key, keyword in around if keyword == "impl"}
            uses[word[0]].append(([(rel, key) for key, _ in around], owners))
    needed = set()
    while True:
        gone = {name for item, name in named.items() if item not in needed}
        newly = {
            item for item, name in named.items()
            if item not in needed and any(
                not (owners & gone or any(a in added and a not in needed for a in around))
                for around, owners in uses[name]
            )
        }
        if not newly:
            return needed
        needed |= newly


def orphan(key, tree, drops):
    """Whether the type that implementation `key` is for is dropped, with no
    namesake left."""
    name = self_type(key)
    lines = {f"{kind} {name}" for kind in ("struct", "enum", "union")}
    return any(lines & keys for keys in drops.values()) and name not in tree.types()


def holding(holders):
    """The item to drop with something it cannot do without: the innermost,
    but an implementation of a trait whole."""
    found = None
    for holder in holders:
        key, keyword = holder[0], holder[1]
        if keyword == "mod":
            continue
        found = holder
        if keyword == "impl" and " for " in key.rsplit(" / ", 1)[-1]:
            break
    return found


def primary(message):
    """The primary spans, followed out of macro expansions into the files."""
    for span in message["spans"]:
        if span["is_primary"]:
            while span["expansion"] and not span["file_name"].startswith("src/"):
                span = span["expansion"]["span"]
            yield span


def main():
    messages, tree = pathlib.Path(sys.argv[1]), Tree(pathlib.Path(sys.argv[2]))
    path = tree_of.DROP_LIST
    drops, keep, back, gone = read(path)
    dropped_names = collections.defaultdict(set)
    for file, keys in drops.items():
        for key in keys:
            if bound_name(key):
                dropped_names[bound_name(key)].add((file, key))
            # A whole impl goes with the type it is for.
            last = key.rsplit(" / ", 1)[-1]
            if last.startswith("impl"):
                for name in set(re.findall(r"\b[A-Z]\w*[a-z]\w*", last)):
                    dropped_names[name].add((file, key))

    added, restored, sure, unknown = set(), set(), set(), []
    for line in messages.read_text().splitlines():
        if not line.startswith("{"):
            continue
        record = json.loads(line)
        if record.get("reason") != "compiler-message":
            continue
        message = record["message"]
        code = (message["code"] or {}).get("code")
        if code == "dead_code":
            for span in primary(message):
                found = tree.at(span)
                if not found:
                    continue
                rel, offset, holders = found
                # The item named here, not one that merely contains it.
                for key, keyword, _, _, name in holders:
                    if name == offset and keyword not in ("impl", "use"):
                        if not (" / trait " in f" / {key}" or "impl " in key and " for " in key.rsplit(" / ", 1)[0]):
                            added.add((rel, key))
        elif message["level"] == "error":
            quoted = [message["message"]] + [s.get("label") or "" for s in message["spans"]]
            names = {
                word
                for text in quoted
                for code_span in re.findall(r"`([^`]*)`", text)
                for word in re.findall(r"[A-Za-z_]\w*", code_span)
            }
            types = {n for n in names if n[:1].isupper()}
            names &= dropped_names.keys()
            # Only a type that is gone takes the impls written for it.
            gone_type = code in ("E0405", "E0412", "E0433") or "cannot find type" in message["message"]
            lacked = missing(code, message["message"]) if code in NOT_FOUND else set()
            # What the import itself left out, or what needed that: nothing to take back.
            here = next(filter(None, map(tree.at, primary(message))), (None,))[0]
            lacked = {
                n for n in lacked
                if narrow(of_types(dropped_names.get(n, set()), types - {n}), message["message"], here) <= gone
            }
            if lacked:
                for span in primary(message):
                    found = tree.at(span)
                    holder = found and holding(found[2])
                    if not found or not holder:
                        unknown.append(message["rendered"])
                        continue
                    rel = found[0]
                    if holder[1] == "use":
                        gone.update((rel, f"use:{n}") for n in lacked)
                    elif (rel, "*") not in keep and (rel, holder[0]) not in keep:
                        gone.add((rel, holder[0]))
                continue
            if not names:
                unknown.append(message["rendered"])
                continue
            for span in primary(message):
                found = tree.at(span)
                if not found:
                    # One of exav's own files: what it names is needed.
                    for name in names:
                        restored |= narrow(dropped_names.get(name, set()), message["message"], None)
                    continue
                rel, offset, holders = found
                if (rel, "*") in keep:
                    # A file kept whole: what it names is needed.
                    for name in names:
                        restored |= narrow(dropped_names[name], message["message"], rel)
                    continue
                outer = [h for h in holders if h[1] in ("impl", "use")]
                dead = [h[0] for h in outer if h[1] == "impl" and orphan(h[0], tree, drops)]
                if dead:
                    # What the implementation of a dropped type needs does not count.
                    added.add((rel, dead[0]))
                    continue
                for name in names:
                    in_use = outer and outer[-1][1] == "use"
                    if in_use and not tree.uses(span["file_name"], name, outer[-1][2]):
                        added.add((rel, f"use:{name}"))
                    elif gone_type and outer and re.search(rf"\b{name}\b", outer[-1][0].rsplit(" / ", 1)[-1]):
                        added.add((rel, outer[-1][0]))
                    else:
                        # Of namesakes, those of a type the message names.
                        found = narrow(of_types(dropped_names[name], types - {name}), message["message"], rel)
                        restored |= found
                        if len(found) == 1:
                            sure |= found

    added |= gone
    added -= still_named(tree, added, added - gone)
    # Drop first: what still needs a dropped item after that needs it.
    if any(k not in drops[f] and (f, k) not in keep and (f, "*") not in keep for f, k in added):
        restored = set()
    for file, key in restored - gone:
        drops[file].discard(key)
        # An impl goes and comes with its type, and a namesake by itself.
        if (file, key) in sure and not key.startswith(("use:", "impl")):
            # Needed once by a test of ours is chance; twice and it stays.
            (keep if (file, key) in back else back).add((file, key))
    new = {
        (f, k) for f, k in added
        if (f, k) not in keep and (f, "*") not in keep and k not in drops[f]
    }
    for file, key in new:
        drops[file].add(key)
    write(path, {f: k for f, k in drops.items() if k}, keep, back, gone)
    total = sum(len(k) for k in drops.values())
    print(f"added {len(new)}, restored {len(restored)}, list {total}, keep {len(keep)}, "
          f"errors not explained {len(unknown)}")
    for text in unknown[:8]:
        print("\n".join(text.splitlines()[:8]))


if __name__ == "__main__":
    main()

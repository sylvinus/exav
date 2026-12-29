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
"""


def read(path):
    drops, marks = collections.defaultdict(set), {"keep": set(), "back": set()}
    if path.exists():
        for line in path.read_text().splitlines():
            if not line or line.startswith("#"):
                continue
            fields = line.split("\t")
            if fields[0] in marks:
                marks[fields[0]].add((fields[1], fields[2]))
            else:
                drops[fields[0]].add(fields[1])
    return drops, marks["keep"], marks["back"]


def write(path, drops, keep, back):
    lines = [f"{file}\t{key}" for file in sorted(drops) for key in sorted(drops[file])]
    lines += [f"keep\t{file}\t{key}" for file, key in sorted(keep)]
    lines += [f"back\t{file}\t{key}" for file, key in sorted(back - keep)]
    path.write_text(HEADER + "".join(line + "\n" for line in lines))


def bound_name(key):
    """The name an item's key introduces, or None."""
    last = key.rsplit(" / ", 1)[-1]
    if last.startswith("use:"):
        return last[4:]
    m = re.match(r"(?:fn|struct|enum|union|type|trait|mod|static|const|macro_rules!) (\w+)$", last)
    return m[1] if m else None


class Tree:
    def __init__(self, root):
        self.root = root
        self.cache = {}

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

    def at(self, span):
        """The file of `span`, its offset in characters, and the items holding it."""
        found = self.file(span["file_name"])
        if not found:
            return None
        rel, text, items = found
        offset = len(text.encode()[: span["byte_start"]].decode())
        return rel, offset, [i for i in items if i[2] <= offset < i[3]]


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
    drops, keep, back = read(path)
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

    added, restored, unknown = set(), set(), []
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
                for word in re.findall(r"[A-Za-z_]\w+", code_span)
            }
            types = {n for n in names if n[:1].isupper()}
            names &= dropped_names.keys()
            # Only a type that is gone takes the impls written for it.
            gone_type = code in ("E0405", "E0412", "E0433") or "cannot find type" in message["message"]
            if not names:
                unknown.append(message["rendered"])
                continue
            for span in primary(message):
                found = tree.at(span)
                if not found:
                    continue
                rel, offset, holders = found
                outer = [h for h in holders if h[1] in ("impl", "use")]
                for name in names:
                    if outer and outer[-1][1] == "use":
                        added.add((rel, f"use:{name}"))
                    elif gone_type and outer and re.search(rf"\b{name}\b", outer[-1][0].rsplit(" / ", 1)[-1]):
                        added.add((rel, outer[-1][0]))
                    else:
                        # Of namesakes, those of a type the message names.
                        of_type = {
                            (f, k) for f, k in dropped_names[name]
                            if any(re.search(rf"\b{t}\b", k) for t in types - {name})
                        }
                        restored |= of_type or dropped_names[name]

    for file, key in restored:
        drops[file].discard(key)
        if not key.startswith("use:"):
            # Once by a namesake is chance; twice and it stays.
            (keep if (file, key) in back else back).add((file, key))
    new = {
        (f, k) for f, k in added
        if (f, k) not in keep and (f, "*") not in keep and k not in drops[f]
    }
    for file, key in new:
        drops[file].add(key)
    write(path, {f: k for f, k in drops.items() if k}, keep, back)
    total = sum(len(k) for k in drops.values())
    print(f"added {len(new)}, restored {len(restored)}, list {total}, keep {len(keep)}, "
          f"errors not explained {len(unknown)}")
    for text in unknown[:8]:
        print("\n".join(text.splitlines()[:8]))


if __name__ == "__main__":
    main()

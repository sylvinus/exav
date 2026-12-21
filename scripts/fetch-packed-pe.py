#!/usr/bin/env python3
"""Fetch the packed PE files of the corpus test, and the programs they were
built from, at the commit crates/exav-unpack/tests/packers/samples.txt pins.

The files are ordinary Windows utilities packed with each tool (not malware),
from github.com/packing-box/dataset-packed-pe. They go to corpus/packers/ and
corpus/packers-original/, which are gitignored: the dataset states no licence.
Every file is checked against its SHA-256 in the list. One that does not match
is refused and the script fails; a file already there is checked again and left
where it is.

    scripts/fetch-packed-pe.py [DIR]            fetch into DIR (default: corpus/)
    scripts/fetch-packed-pe.py --pin COMMIT     print the list for another commit

--pin keeps the files of the current list and takes the hashes from COMMIT, so a
refresh is `scripts/fetch-packed-pe.py --pin <commit> > new-list`, a look at its
diff, and the new file in place of samples.txt. A file missing at COMMIT stops it.
"""
import hashlib
import os
import sys
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mb_common import ROOT, corpus_dir

REPO = "packing-box/dataset-packed-pe"
LIST = os.path.join(ROOT, "crates", "exav-unpack", "tests", "packers", "samples.txt")


def read_list():
    """The commit and the files: (kind, sha256, original, path) in list order."""
    commit, files = None, []
    with open(LIST) as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            if line.startswith("commit "):
                commit = line.split()[1]
                continue
            kind, sha, original, path = line.split(" ", 3)
            files.append((kind, sha, original, path))
    if commit is None:
        sys.exit(f"{LIST}: no commit line")
    return commit, files


def get(commit, path):
    url = f"https://raw.githubusercontent.com/{REPO}/{commit}/{urllib.parse.quote(path)}"
    req = urllib.request.Request(url, headers={"User-Agent": "exav-fetch"})
    return urllib.request.urlopen(req, timeout=60).read()


def destination(root, kind, path):
    """Where a file of the list goes: packed/<Packer>/<name> to
    packers/<Packer, spaces as "-">/<name>, not-packed/<name> to
    packers-original/<name>."""
    parts = path.split("/")
    if kind == "packed":
        return os.path.join(root, "packers", parts[1].replace(" ", "-"), parts[2])
    return os.path.join(root, "packers-original", parts[1])


def fetch(root):
    commit, files = read_list()
    refused = fetched = checked = 0
    for kind, want, _, path in files:
        dest = destination(root, kind, path)
        if os.path.exists(dest):
            with open(dest, "rb") as fh:
                data = fh.read()
            checked += 1
        else:
            try:
                data = get(commit, path)
            except Exception as err:  # noqa: BLE001 - reported, then the run fails
                print(f"failed: {path}: {err}", file=sys.stderr)
                refused += 1
                continue
            fetched += 1
            if hashlib.sha256(data).hexdigest() == want:
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                with open(dest + ".part", "wb") as fh:
                    fh.write(data)
                os.replace(dest + ".part", dest)
        got = hashlib.sha256(data).hexdigest()
        if got != want:
            print(f"refused: {path}: SHA-256 is {got}, the list says {want}", file=sys.stderr)
            refused += 1
    print(f"{len(files)} files: {checked} already there, {fetched} fetched, {refused} refused")
    return 1 if refused else 0


def pin(commit):
    """The list with its commit and hashes replaced, comments as they are."""
    with open(LIST) as fh:
        for line in fh.read().splitlines():
            if line.startswith("commit "):
                print(f"commit {commit}")
            elif line and not line.startswith("#"):
                kind, _, original, path = line.split(" ", 3)
                print(f"{kind} {hashlib.sha256(get(commit, path)).hexdigest()} {original} {path}")
            else:
                print(line)
    return 0


def main():
    args = sys.argv[1:]
    if args[:1] == ["--pin"] and len(args) == 2:
        return pin(args[1])
    if len(args) > 1 or args[:1] == ["--pin"]:
        sys.exit(__doc__)
    return fetch(args[0] if args else corpus_dir())


if __name__ == "__main__":
    sys.exit(main())

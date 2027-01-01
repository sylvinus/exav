#!/usr/bin/env python3
"""The figures of the site's Stats page (www/src/data/stats/).

    python3 -I scripts/stats.py release 0.0.3   # writes 0.0.3.json
    python3 -I scripts/stats.py bench           # writes bench.json
    python3 -I scripts/stats.py candidate       # the new version against the releases
    python3 -I scripts/stats.py tree            # the working tree against the last release
    python3 -I scripts/stats.py dataset         # writes scripts/stats-dataset.txt

`release` describes one release, once its tag, its GitHub release and its npm
packages are all published:
  - lines of Rust, blank lines and comments left out, in groups: the crates'
    code, their tests (tests/, benches/, fuzz/, `#[cfg(test)]` modules), the
    other programs (examples, tools), the vendored crates, and the crates the
    `exav` binary is built from (default features, x86_64 Linux, procedural
    macros left out); the tests of vendored and other crates are left out;
  - the `unsafe` keywords in each group, and the four markers that the
    `unsafe_code` lint flags without the keyword (`#[no_mangle]`,
    `#[export_name]`, `#[link_section]`, `global_asm!`);
  - for `exav` and `exav-unpack`, the third-party crates each is built from,
    the ones our crates name, their lines and their `unsafe` keywords, less
    those behind a feature the binary leaves off, as the `[[switch]]` entries
    of docs/dependencies.toml record them (`make deps-review` takes them off
    the same way);
  - every third-party crate of what is published (the workspace and the crates
    of both npm packages, for every system and feature), the third-party
    packages of Cargo.lock, the npm packages the viewer asks for;
  - the formats of formats/registry.json; a release older than the registry
    is counted from its code against the first registry;
  - `#[test]` functions, JavaScript tests, end-to-end tests, fuzz targets;
  - the size of each binary of the release and of each .wasm of its npm
    packages.

`bench` times the exav of the latest release, of the one before and clamscan,
on this machine, over the files of scripts/stats-dataset.txt, all with one
copy of the signatures freshclam keeps, and their peak memory: scanning the
files, and with the signatures loaded (raw, and from the .exavdb) and one
small file. Each timing is the median of several runs made in rounds, each
round once for every engine in turn and starting one engine further
(`--rounds` of the start, of `--build-db` and of the load from the .exavdb;
`--runs` of the scan), so that the load of the machine reaches every engine
alike; the start, build and load also print their user and system CPU time
beside the wall time, and every run but the scans is in runs/timings.tsv of
the work directory.

In bench.json, the previous release keeps its figures. Each figure of the
latest release, and of clamscan, is the previous release's stored one times
its ratio to the previous release's in this run, so that it compares with the
older releases' without timing them again. A figure with no stored one of the
previous release to place it by is written as measured, and named in the
output. `--versions` times exactly the releases named instead, and writes what
was measured, those releases and no other.

The files, the signatures and the binaries are copied into `--work` first,
which has to be on a local disk: from a network mount, the timings would be the
mount's. A release whose run is stopped (by the kernel, out of memory) is not
run again: it gets an estimate, its time on the files it got through scaled to
the bytes of all of them, and its memory no figure.

`candidate`, before a release, does the same for HEAD: it builds what the
release workflow builds (each binary for this machine's musl target, the WASI
module, both npm packages, whose dependencies `npm ci` has to have installed
on this machine), counts HEAD, times its exav with the previous release's
(`--against`) and clamscan, writes it all into target/stats-candidate/ (not the
site's) and prints every figure of each release and of the new version side by
side; `compare` prints that again.

The build uses the rustc the previous release was built with, read from the
.comment section of that release's exav, when rustup has that toolchain (with the
musl target, and the two wasm targets for the full build): a size or a time
only compares with the release's when the same compiler made both. With
another rustc the figures are printed marked NOT COMPARABLE, with the command
that installs the toolchain, and the exit status is 1.

`tree` is the same for the files as they are on disk, with any changes: the
tracked and the untracked files that git does not ignore (`git ls-files -co
--exclude-standard`), a deleted file left out. Alone it counts (lines, `unsafe`,
crates, formats, tests): fast. `--build` also builds and sizes what the release
publishes, `--bench` also times its exav against the previous release's and
clamscan (`--versions` for other releases). It writes tree.json and
tree-bench.json into target/stats-candidate/.

`tree`, `candidate` and `compare` end by printing each figure of the new
version beside the previous release's (the latest file of www/src/data/stats,
or `--against VERSION`), with the change, and marking each one that got worse:
more `unsafe`, third-party crates, lines of dependencies or vendored code,
bytes, seconds, or MB; fewer formats, tests, fuzz targets or files found. The
project's own lines of Rust are shown, never marked. They list the worse
figures at the end and exit with status 1 if there is one, so that a release
can be gated on it. A measured time or memory is worse only when it rises by
more than `--tolerance PCT` percent of the release's figure (default 2);
counts, sizes and the files found are exact, any growth is worse.
`--tolerance 0` makes the times exact too.

`dataset` lists those files: the MalwareBazaar samples of the corpus up to
1 MiB (the corpus has to stay in the page cache) and the files of
exav-samples' viewer/ at its latest commit. Rewriting it changes the
benchmark, so it is not part of a release.

REQUIREMENTS: git and cargo for `release`; clamscan and the corpus for
`bench`. Both download from GitHub, and `release` from npm.
"""

import argparse
import hashlib
import importlib.util
import io
import json
import os
import platform
import posixpath
import re
import shutil
import signal
import statistics
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import NamedTuple

# `python3 -I` leaves the script's directory out of the path: add it last, so that
# only rustlex is found there.
sys.path.append(str(Path(__file__).resolve().parent))
from rustlex import count_rust, crate_sources, dependency_group  # noqa: E402

# The `[[switch]]` entries are read as `make deps-review` reads them.
_spec = importlib.util.spec_from_file_location("deps_review", Path(__file__).resolve().with_name("deps-review.py"))
deps_review = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(deps_review)

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "www" / "src" / "data" / "stats"
DATASET = ROOT / "scripts" / "stats-dataset.txt"
CANDIDATE = ROOT / "target" / "stats-candidate"
WORK = Path.home() / ".cache" / "exav-stats"
REPO = "sylvinus/exav"
SAMPLES = "sylvinus/exav-samples"
NPM = ("@exav/unpack-wasm", "@exav/viewer")
LINUX = "x86_64-unknown-linux-musl"
GROUPS = ("code", "tests", "tools", "vendored", "dependencies")
# The binaries whose third-party crates are counted (built_from).
BINARIES = ("exav", "exav-unpack")


def run(*cmd, cwd=None):
    return subprocess.run(cmd, cwd=cwd, check=True, capture_output=True, text=True).stdout


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "exav-stats"})
    with urllib.request.urlopen(req, timeout=300) as r:
        return r.read()


def version_key(v):
    return tuple(int(x) for x in v.split("."))


# Rust sources: read by scripts/rustlex.py, which scripts/deps-review.py shares

def repo_group(path, tests):
    parts = path.split("/")
    if "vendor" in parts:
        rest = parts[parts.index("vendor") + 2 :]
        if tests or not rest or rest[0] in ("tests", "benches", "examples"):
            return None
        return "vendored"
    if tests or parts[0] == "fuzz":
        return "tests"
    if parts[0] == "crates" and len(parts) > 2:
        if parts[2] in ("src", "build.rs"):
            return "code"
        if parts[2] in ("tests", "benches"):
            return "tests"
    return "tools"


# A release


class Tree:
    """What the counts read of a tag, or of the working tree when `tag` is
    None, written out for cargo."""

    KEEP = re.compile(r"(\.rs|/Cargo\.toml|/Cargo\.lock|/package\.json|\.(test|spec)\.(ts|tsx|js|mjs))$")
    ALSO = ("formats/registry.json", "crates/exav-viewer/ts/core/formats.ts", "docs/dependencies.toml")

    def __init__(self, tag, into):
        self.dir = Path(into)
        self.files = {}
        if tag is None:
            self.from_disk()
            return
        blobs = {}
        for entry in filter(None, run("git", "ls-tree", "-r", "-z", tag, cwd=ROOT).split("\0")):
            meta, path = entry.split("\t", 1)
            _, kind, sha = meta.split()
            if kind == "blob" and (self.KEEP.search("/" + path) or path in self.ALSO):
                blobs[path] = sha
        cat = subprocess.Popen(["git", "cat-file", "--batch"], cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        for path, sha in blobs.items():
            cat.stdin.write(sha.encode() + b"\n")
            cat.stdin.flush()
            data = cat.stdout.read(int(cat.stdout.readline().split()[2]))
            cat.stdout.read(1)
            self.files[path] = data
            out = self.dir / path
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(data)
        cat.stdin.close()
        cat.wait()

    def from_disk(self):
        """The files as they are: tracked and untracked ones that git does not
        ignore, a tracked file that was deleted left out."""
        listing = run("git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", cwd=ROOT)
        for path in sorted(set(filter(None, listing.split("\0")))):
            source = ROOT / path
            if (self.KEEP.search("/" + path) or path in self.ALSO) and source.is_file():
                data = source.read_bytes()
                self.files[path] = data
                out = self.dir / path
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(data)

    def text(self, path):
        return self.files[path].decode("utf-8", "replace") if path in self.files else None


def crates(tree, binary):
    """The third-party crates of the Linux `binary`, {(name, version):
    directory}, how many of them our crates name, and {(name, version):
    features} as the binary has them on; None when the tree has no such
    binary."""
    meta = json.loads(run("cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", LINUX, cwd=tree))
    members = set(meta["workspace_members"])
    ours = {(p["name"], p["version"]) for p in meta["packages"] if p["id"] in members}
    dirs = {(p["name"], p["version"]): Path(p["manifest_path"]).parent for p in meta["packages"]}
    owner = next(
        ((p, t) for p in meta["packages"] if p["id"] in members for t in p["targets"] if "bin" in t["kind"] and t["name"] == binary),
        None,
    )
    if owner is None:
        return None
    package, target = owner
    features = ["--features", ",".join(target["required-features"])] if target.get("required-features") else []
    out = run(
        "cargo", "tree", "--locked", "--target", LINUX, "-p", package["name"], *features,
        "-e", "normal,no-proc-macro", "--prefix", "depth", "-f", "{p}|{f}", cwd=tree,
    )
    stack, found, direct, linked = [], set(), set(), {}
    for line in out.splitlines():
        if not (m := re.match(r"(\d+)(\S+) v([^\s|]+)", line)):
            continue
        depth, key = int(m.group(1)), (m.group(2), m.group(3))
        on = line.rpartition("|")[2].removesuffix(" (*)")
        linked.setdefault(key, set()).update(filter(None, on.split(",")))
        del stack[depth:]
        if key not in ours:
            found.add(key)
            if stack and stack[-1] in ours:
                direct.add(key)
        stack.append(key)
    return {k: dirs[k] for k in sorted(found)}, len(direct), linked


def built_from(tree, binary, switches):
    """The figures of the third-party crates of `binary`, or None when the tree
    has no such binary. Their `unsafe` is counted as `make deps-review` counts
    it: without what `switches` record for a feature the binary leaves off."""
    found = crates(tree, binary)
    if found is None:
        return None
    deps, direct, linked = found
    sources = {k: v for (name, ver), d in deps.items() for k, v in crate_sources(name, ver, d).items()}
    lines, unsafe, _, with_unsafe = count_rust(sources, dependency_group)
    states = deps_review.switch_states(switches, {binary: linked})
    off, _ = deps_review.switch_removed(switches, states, deps.keys(), [binary])
    return {
        "crates": len(deps),
        "direct": direct,
        "lines": lines.get("dependencies", 0),
        "unsafe": unsafe.get("dependencies", 0) - off,
        "unsafe_crates": len(with_unsafe),
    }


WORKSPACES = (".", "crates/exav-unpack-wasm", "crates/exav-viewer")


def all_crates(tree):
    """Every third-party crate of what is published, {(name, version):
    directory}: the workspace's and the two npm packages' (their own
    workspaces), for every system and feature, tests' and tools' included."""
    found = {}
    for ws in WORKSPACES:
        if not (tree / ws / "Cargo.lock").exists():
            continue
        meta = json.loads(run("cargo", "metadata", "--format-version", "1", "--locked", "--all-features", cwd=tree / ws))
        for p in meta["packages"]:
            if p["source"]:
                found[(p["name"], p["version"])] = Path(p["manifest_path"]).parent
    return dict(sorted(found.items()))


def format_counts(tree, ref):
    """All the formats of formats/registry.json, those the extractor takes
    apart, those the viewer shows. A release older than the registry gets the
    entries of the first registry that its own code already handled: an
    extractor variant it had, a scanner type it named, an extension its viewer
    listed."""
    def count(formats, extracted, shown, typed):
        return {
            "registry": sum(1 for f in formats if extracted(f) or shown(f) or typed(f)),
            "extractor": sum(1 for f in formats if extracted(f) and f["unpack"].get("read") not in (None, "reported")),
            "viewer": sum(1 for f in formats if shown(f)),
        }

    if reg := tree.text("formats/registry.json"):
        formats = json.loads(reg)["formats"]
        return count(formats, lambda f: bool(f.get("unpack")), lambda f: bool(f.get("viewer")), lambda f: True)
    later = [v for v in released() if ref and ref.startswith("v") and version_key(v) > version_key(ref[1:])]
    first = next((v for v in later if subprocess.run(
        ["git", "cat-file", "-e", f"v{v}:formats/registry.json"], cwd=ROOT, capture_output=True).returncode == 0), None)
    if first is None:
        return None
    formats = json.loads(run("git", "show", f"v{first}:formats/registry.json", cwd=ROOT))["formats"]
    enum = re.search(r"^pub enum Format \{(.*?)^\}", tree.text("crates/exav-unpack/src/lib.rs") or "", re.M | re.S)
    variants = set(re.findall(r"^    ([A-Z][A-Za-z0-9]*)", enum.group(1), re.M)) if enum else set()
    names = re.search(r"fn as_str.*?^    \}$", tree.text("crates/exav-core/src/filetype.rs") or "", re.M | re.S)
    types = set(re.findall(r'=> "([^"]+)"', names.group(0))) if names else set()
    extensions = set(re.findall(r'"(\.[a-z0-9.]+)"', tree.text("crates/exav-viewer/ts/core/formats.ts") or ""))
    return count(
        formats,
        lambda f: (f.get("unpack") or {}).get("format") in variants,
        lambda f: bool(f.get("viewer")) and any(e in extensions for e in f["ext"]),
        lambda f: (f.get("scan") or {}).get("type") in types,
    ) | {"from": first}


def js_tests(tree):
    unit = e2e = 0
    call = re.compile(r"^\s*(?:it|test)(?:\.each\(.*?\))?(?:\.(?:only|concurrent))?\(", re.M)
    for path in tree.files:
        if re.search(r"\.(test|spec)\.(ts|tsx|js|mjs)$", path):
            n = len(call.findall(tree.text(path)))
            if "/e2e/" in path:
                e2e += n
            else:
                unit += n
    return unit, e2e


def binaries(tag):
    """The size of each binary of the GitHub release by target, and of the
    WASI module."""
    api = json.loads(fetch(f"https://api.github.com/repos/{REPO}/releases/tags/{tag}"))
    sizes, wasi = {}, None
    for asset in api["assets"]:
        name = asset["name"]
        if name.endswith(".wasm"):
            wasi = asset["size"]
        elif m := re.fullmatch(rf"(exav[a-z0-9-]*)-{re.escape(tag)}-(.+)\.(tar\.gz|zip)", name):
            data, names = fetch(asset["browser_download_url"]), (m.group(1), m.group(1) + ".exe")
            if m.group(3) == "zip":
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    size = next(i.file_size for i in z.infolist() if posixpath.basename(i.filename) in names)
            else:
                with tarfile.open(fileobj=io.BytesIO(data)) as t:
                    size = next(i.size for i in t.getmembers() if i.isfile() and posixpath.basename(i.name) in names)
            sizes.setdefault(m.group(2), {})[m.group(1)] = size
    return {t: dict(sorted(b.items())) for t, b in sorted(sizes.items())}, wasi


def npm(version):
    """Each npm package of the release: its sizes, and each .wasm in it."""
    out = {}
    for name in NPM:
        try:
            meta = json.loads(fetch(f"https://registry.npmjs.org/{name}/{version}"))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                continue
            raise
        data = fetch(meta["dist"]["tarball"])
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            wasm = {i.name.removeprefix("package/"): i.size for i in t.getmembers() if i.isfile() and i.name.endswith(".wasm")}
        out[name] = {"tarball": len(data), "unpacked": meta["dist"].get("unpackedSize"), "wasm": dict(sorted(wasm.items()))}
    return out


def counts(ref):
    """What the tree of `ref` holds (the working tree when None): lines of
    Rust, `unsafe`, crates, formats and tests."""
    with tempfile.TemporaryDirectory(prefix="exav-stats-") as tmp:
        tree = Tree(ref, tmp)
        lines, unsafe, tests, _ = count_rust({p: tree.text(p) for p in tree.files if p.endswith(".rs")}, repo_group)
        switches = tomllib.loads(tree.text("docs/dependencies.toml") or "").get("switch", [])
        built = {binary: built_from(tree.dir, binary, switches) for binary in BINARIES}
        every = all_crates(tree.dir)
        lock = tree.text("Cargo.lock")
        unit, e2e = js_tests(tree)
        fuzz = (tree.text("fuzz/Cargo.toml") or "").count("[[bin]]")
        viewer = tree.text("crates/exav-viewer/package.json")
        viewer = viewer and json.loads(viewer)
        formats = format_counts(tree, ref)
    lines["dependencies"] = built["exav"]["lines"]
    return {
        "rust_lines": {g: lines.get(g, 0) for g in GROUPS},
        "unsafe": {g: unsafe.get(g, 0) for g in GROUPS if g != "dependencies"},
        "built_from": built,
        "dependencies": {
            "all": len(every),
            "lockfile": len(set(re.findall(r'\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"\nsource =', lock))),
            "viewer_npm": viewer and {
                "required": len(viewer.get("dependencies") or {}),
                "optional": len(viewer.get("peerDependencies") or {}),
            },
        },
        "formats": formats,
        "tests": {
            "rust": sum(n for g, n in tests.items() if g != "vendored"),
            "js": unit,
            "e2e": e2e,
            "fuzz_targets": fuzz,
        },
    }


def release(version):
    tag = f"v{version}"
    bins, wasi = binaries(tag)
    return {
        "version": version,
        "date": run("git", "for-each-ref", "--format=%(creatordate:short)", f"refs/tags/{tag}", cwd=ROOT).strip(),
        **counts(tag),
        "sizes": {"binaries": bins, "wasi": wasi, "npm": npm(version)},
    }


# The new version, before its release


def release_builds():
    """What the release workflow builds: each binary as (name, features), and
    the command and output of the WASI module."""
    yml = (ROOT / ".github" / "workflows" / "release.yml").read_text()
    # Step by step: a binary has two, its trial build and its upload.
    bins = {}
    for step in re.split(r"^\s+- ", yml, flags=re.M):
        if name := re.search(r"^\s+bin: (\S+)$", step, re.M):
            features = re.search(r"^\s+features: (\S+)$", step, re.M)
            bins[name.group(1)] = features.group(1) if features else ""
    bins = list(bins.items())
    wasi = re.search(r"run: (cargo build .*--target wasm32-wasip1.*)", yml).group(1).split()
    out = re.search(r"cp (target/wasm32-wasip1/release/\S+\.wasm)", yml).group(1)
    return bins, wasi, out


def build_candidate(target, only=None, toolchain=None):
    """Builds what the release publishes, as the release workflow does, and
    returns its sizes. With `only`, a list of binary names: builds just those
    and returns only their sizes. With `toolchain`, a rustup toolchain, builds
    with it (the cargo and the npm steps alike), not the default one."""
    bins, wasi, wasi_out = release_builds()
    if only:
        bins = [b for b in bins if b[0] in only]
    # As the workflow: the checkout and the cargo home mapped to fixed names.
    env = {**os.environ, "RUSTFLAGS": run(str(ROOT / "scripts" / "build-flags.sh")).strip()}
    if toolchain:
        env["RUSTUP_TOOLCHAIN"] = toolchain
    meta = json.loads(run("cargo", "metadata", "--no-deps", "--format-version", "1", "--locked", cwd=ROOT))
    owner = {t["name"]: p["name"] for p in meta["packages"] for t in p["targets"] if "bin" in t["kind"]}
    sizes = {}
    for name, features in bins:
        # One binary at a time, as each upload step does: the features of one
        # do not reach the others.
        cmd = ["cargo", "build", "--release", "--locked", "--target", target, "-p", owner[name], "--bin", name]
        subprocess.run(cmd + (["--features", features] if features else []), cwd=ROOT, env=env, check=True)
        sizes[name] = (ROOT / "target" / target / "release" / name).stat().st_size
    if only:
        return {"binaries": {target: dict(sorted(sizes.items()))}}
    subprocess.run(wasi, cwd=ROOT, env=env, check=True)
    packages = {}
    # With the dependencies already installed for this machine (`npm ci`):
    # installing them here would replace those of another machine that shares
    # the checkout.
    for package, path, steps in (
        ("@exav/unpack-wasm", "crates/exav-unpack-wasm", [["npm", "run", "build"]]),
        ("@exav/viewer", "crates/exav-viewer", [["npm", "run", "build:wasm"], ["npm", "run", "build"]]),
    ):
        for step in steps:
            subprocess.run(step, cwd=ROOT / path, env=env, check=True)
        packed = json.loads(run("npm", "pack", "--dry-run", "--json", "--ignore-scripts", cwd=ROOT / path))[0]
        packages[package] = {
            "tarball": packed["size"],
            "unpacked": packed["unpackedSize"],
            "wasm": {f["path"]: f["size"] for f in sorted(packed["files"], key=lambda f: f["path"]) if f["path"].endswith(".wasm")},
        }
    # What the candidate would publish holds no path of this machine.
    built = [ROOT / "target" / target / "release" / name for name in sizes] + [ROOT / wasi_out]
    built += [ROOT / "crates" / "exav-unpack-wasm" / "pkg", ROOT / "crates" / "exav-viewer" / "wasm", ROOT / "crates" / "exav-viewer" / "dist"]
    subprocess.run([sys.executable, "-I", str(ROOT / "scripts" / "check-build-paths.py"), *map(str, built)], check=True)
    return {"binaries": {target: dict(sorted(sizes.items()))}, "wasi": (ROOT / wasi_out).stat().st_size, "npm": packages}


def workspace_version():
    return re.search(r'^\[workspace\.package\]\nversion = "([^"]+)"', (ROOT / "Cargo.toml").read_text(), re.M).group(1)


def musl_target():
    target = f"{host_arch()}-unknown-linux-musl"
    if target not in run("rustup", "target", "list", "--installed").split():
        sys.exit(f"stats: the release binaries are built for {target}: rustup target add {target}")
    return target


# The compiler: a size or a speed only compares with the previous release's
# when the same rustc built both.


def rustc_of(path):
    """The `rustc version ...` line in the .comment section of an ELF binary,
    or None."""
    data = Path(path).read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 2:
        return None
    end = "<" if data[5] == 1 else ">"
    (shoff,) = struct.unpack_from(end + "Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from(end + "HHH", data, 0x3A)
    sections = []
    for i in range(shnum):
        at = shoff + i * shentsize
        (name,) = struct.unpack_from(end + "I", data, at)
        offset, size = struct.unpack_from(end + "QQ", data, at + 0x18)
        sections.append((name, offset, size))
    names = sections[shstrndx][1]
    for name, offset, size in sections:
        at = names + name
        if data[at : data.index(b"\0", at)] == b".comment":
            for line in data[offset : offset + size].split(b"\0"):
                if line.startswith(b"rustc version "):
                    return line.decode()
    return None


def rustc_number(line):
    """`1.100.0` of `rustc version 1.100.0 (0ef1bc386 2026-11-09)`."""
    return re.match(r"rustc version (\d+\.\d+\.\d+)", line).group(1)


def release_toolchain(version, target, targets, work):
    """What to build the candidate with, so that its sizes and times compare
    with release `version`'s: that release's rustc (read from the .comment of
    its exav for `target`) when rustup has the toolchain with `targets`.
    Returns (the release's `rustc version ...` line, the toolchain to build
    with or None for the default, what to run to install it when it is missing
    or None)."""
    try:
        release = rustc_of(exav_binary(work, version, target))
    except (urllib.error.URLError, OSError) as e:
        print(f"stats: the release {version} cannot be read for its rustc: {e}", file=sys.stderr)
        return None, None, None
    if release is None:
        print(f"stats: the release {version} does not say which rustc built it", file=sys.stderr)
        return None, None, None
    toolchain = rustc_number(release)
    # The default toolchain may be that very rustc under another name (`stable`).
    if run("rustc", "--version").strip() == release.replace("rustc version ", "rustc ", 1):
        return release, None, None
    have = [line.split()[0] for line in run("rustup", "toolchain", "list").splitlines() if line.strip()]
    if not any(t == toolchain or t.startswith(toolchain + "-") for t in have):
        return release, None, f"rustup toolchain install {toolchain} --profile minimal --target {','.join(targets)}"
    installed = run("rustup", "target", "list", "--installed", "--toolchain", toolchain).split()
    missing = [t for t in targets if t not in installed]
    if missing:
        return release, None, f"rustup target add {' '.join(missing)} --toolchain {toolchain}"
    return release, toolchain, None


def build_with_release_toolchain(args, target, previous, only=None):
    """`build_candidate`, with the rustc the previous release was built with
    when rustup has it, else with the default one, saying so. Returns the
    sizes and the toolchain figures: the release's and the candidate's `rustc
    version` lines (read from the binaries), and what to run to install the
    toolchain when it is missing. The sizes and speeds of a candidate built by
    another rustc do not compare with the release's: `report` prints both
    versions and marks them."""
    targets = [target] + ([] if only else ["wasm32-wasip1", "wasm32-unknown-unknown"])
    release, toolchain, install = release_toolchain(previous["version"], target, targets, Path(args.work))
    if install:
        print(f"stats: the rustc of the release {previous['version']} ({release}) is not usable here, so the new "
              f"version is built with the default one and its sizes and times will not compare.\n  to install it: {install}", flush=True)
    sizes = build_candidate(target, only, toolchain)
    figures = {"release": release, "candidate": rustc_of(ROOT / "target" / target / "release" / "exav")}
    if install:
        figures["install"] = install
    return sizes, figures


def candidate(args):
    target = musl_target()
    if run("git", "status", "--porcelain", cwd=ROOT).strip():
        sys.exit("stats: the new version is HEAD: commit or set aside the changes first")
    version = workspace_version()
    sizes, toolchain = build_with_release_toolchain(args, target, previous_release(args.against))
    figures = {
        "version": version,
        "date": time.strftime("%Y-%m-%d"),
        "candidate": True,
        **counts("HEAD"),
        "sizes": sizes,
        "toolchain": toolchain,
    }
    CANDIDATE.mkdir(parents=True, exist_ok=True)
    (CANDIDATE / "release.json").write_text(json.dumps(figures, indent=2) + "\n")
    measured = bench(args, (version, ROOT / "target" / target / "release" / "exav"))
    (CANDIDATE / "bench.json").write_text(json.dumps(measured, indent=2) + "\n")
    return compare(args)


def tree(args):
    """The working tree as it is on disk, against the previous release: its
    counts always; with --build the sizes of what the release publishes, with
    --bench its exav against the previous release's and clamscan."""
    previous = previous_release(args.against)
    figures = {"version": workspace_version(), "date": time.strftime("%Y-%m-%d"), "candidate": True, "tree": True, **counts(None)}
    measured = None
    if args.build or args.bench:
        target = musl_target()
        if args.build:
            figures["sizes"], figures["toolchain"] = build_with_release_toolchain(args, target, previous)
        else:
            figures["toolchain"] = build_with_release_toolchain(args, target, previous, only=["exav"])[1]
        if args.bench:
            measured = bench(args, (figures["version"], ROOT / "target" / target / "release" / "exav"))
    CANDIDATE.mkdir(parents=True, exist_ok=True)
    (CANDIDATE / "tree.json").write_text(json.dumps(figures, indent=2) + "\n")
    bench_file = CANDIDATE / "tree-bench.json"
    bench_file.unlink(missing_ok=True)
    if measured:
        bench_file.write_text(json.dumps(measured, indent=2) + "\n")
    return report(figures, measured, previous, args.tolerance)


def flatten(d, prefix=""):
    for k, v in d.items():
        if isinstance(v, dict):
            yield from flatten(v, f"{prefix}{k}.")
        elif isinstance(v, (int, float)) and not isinstance(v, bool):
            yield f"{prefix}{k}", v


def compare(args):
    """Prints every figure of each release and of the new version, then the
    new version against the previous release (see `report`)."""
    old = sorted(
        (json.loads(p.read_text()) for p in OUT.glob("*.json") if re.fullmatch(r"\d+\.\d+\.\d+\.json", p.name)),
        key=lambda r: version_key(r["version"]),
    )
    new = json.loads((CANDIDATE / "release.json").read_text())
    measured = json.loads((CANDIDATE / "bench.json").read_text())
    engines = measured["engines"]
    tables = [
        ([r["version"] for r in old] + [f"{new['version']} (new)"], [dict(flatten(r)) for r in old + [new]]),
        (
            [f"{e['name']} {e['version']}" + (" (new)" if e.get("candidate") else "") for e in engines],
            [dict(flatten({k: v for k, v in e.items() if k not in ("exit",)})) for e in engines],
        ),
    ]
    for heads, columns in tables:
        # Each figure beside its neighbours: the first ones in the order they
        # come, the rest by name.
        first = list(dict.fromkeys(k.split(".")[0] for c in columns for k in c))
        keys = sorted({k for c in columns for k in c}, key=lambda k: (first.index(k.split(".")[0]), k))
        names = [k if len(k) <= 60 else f"{k[:26]}…{k[-33:]}" for k in keys]
        width = max(map(len, names)) + 2
        sizes = [max(14, len(h)) + 2 for h in heads]
        print("\n" + " " * width + "".join(f"{h:>{w}}" for h, w in zip(heads, sizes)) + f"{'change':>10}")
        for k, label in zip(keys, names):
            vals = [c.get(k) for c in columns]
            cells = "".join(
                f"{'' if v is None else (f'{v:,}' if isinstance(v, int) else f'{v:,.2f}'):>{w}}" for v, w in zip(vals, sizes)
            )
            last, now = vals[-2] if len(vals) > 1 else None, vals[-1]
            change = f"{(now - last) / last:+.1%}" if last and now is not None else ""
            print(f"{label:<{width}}{cells}{change:>10}")
    return report(new, measured, previous_release(args.against), args.tolerance)


# The new version against the previous release


# Which way is better, by figure: -1 fewer or smaller, 1 more, 0 neither (the
# figure is shown, never marked). The first rule that matches is the one used.
# The project's own lines of Rust are neutral: they grow with every feature and
# test, so a direction would flag each release; the dependencies' and vendored
# lines are ours to reduce.
DIRECTIONS = (
    (r"rust_lines\.(code|tests|tools)", 0),
    (r"rust_lines\.", -1),
    (r"unsafe\.", -1),
    (r"built_from\.", -1),
    (r"dependencies\.", -1),
    (r"formats\.", 1),
    (r"tests\.", 1),
    (r"sizes\.", -1),
    (r"bench\.found", 1),
    (r"bench\.", -1),
)
# The figures of an engine of the benchmark that are compared.
MEASURED = ("start", "build_exavdb", "start_exavdb", "scan", "cpu", "memory_loaded", "memory_exavdb", "memory_scan", "found")


def direction(key):
    return next((d for pattern, d in DIRECTIONS if re.fullmatch(pattern + ".*", key)), 0)


def previous_release(version=None):
    """The figures of a release written in OUT: `version`, or the latest."""
    found = {p.name[:-5]: p for p in OUT.glob("*.json") if re.fullmatch(r"\d+\.\d+\.\d+\.json", p.name)}
    if version is None:
        version = max(found, key=version_key, default=None)
    if version not in found:
        sys.exit(f"stats: no {OUT.relative_to(ROOT)}/{version or '<version>'}.json")
    return json.loads(found[version].read_text())


def shown(v):
    return f"{v:,}" if isinstance(v, int) else f"{v:,.2f}"


def report(new, measured, previous, tolerance):
    """Prints each figure of the new version beside the previous release's,
    with the change, and marks each one that got worse. Returns the exit
    status: 1 when there is one. `tolerance` is the percentage by which a
    measured time or memory may rise without counting as worse; counts and
    sizes are exact, whatever it is."""
    old_flat, new_flat = dict(flatten(previous)), dict(flatten(new))
    if measured:
        engines = measured["engines"]
        before = next((e for e in engines if e["name"] == "exav" and e["version"] == previous["version"] and not e.get("candidate")), None)
        after = next((e for e in engines if e.get("candidate")), None)
        if before and after:
            old_flat |= {f"bench.{k}": before[k] for k in MEASURED if k in before}
            new_flat |= {f"bench.{k}": after[k] for k in MEASURED if k in after}
    keys = [k for k in new_flat if k in old_flat]
    label = lambda k: k if len(k) <= 60 else f"{k[:26]}…{k[-33:]}"
    width = max((len(label(k)) for k in keys), default=10) + 2
    print(f"\nthe new version {new['version']} against the release {previous['version']}")
    # Built by another rustc, the sizes and speeds do not compare.
    toolchain = new.get("toolchain")
    differs = bool(toolchain) and (toolchain.get("release") is None or toolchain.get("release") != toolchain.get("candidate"))
    if toolchain:
        print(f"the release {previous['version']} was built with {toolchain.get('release') or 'an unknown rustc'}")
        print(f"the new version is built with {toolchain.get('candidate') or 'an unknown rustc'}")
    print("better is lower for unsafe, crates, dependency lines, sizes, time and memory; higher for formats, tests and found")
    print(f"{'':<{width}}{previous['version']:>16}{'new':>16}{'change':>10}")
    worse, incomparable = [], []
    for k in keys:
        last, now, way = old_flat[k], new_flat[k], direction(k)
        delta = now - last
        slack = tolerance / 100 * abs(last) if k.startswith("bench.") and k != "bench.found" else 0
        other = differs and k.startswith(("sizes.", "bench.")) and k != "bench.found"
        bad = not other and way * delta < 0 and abs(delta) > slack
        change = (f"{delta / last:+.2%}" if last else f"{delta:+,}") if delta else ""
        mark = "  NOT COMPARABLE" if other and delta else "  WORSE" if bad else ("  better" if way * delta > 0 and not other else "")
        print(f"{label(k):<{width}}{shown(last):>16}{shown(now):>16}{change:>10}{mark}")
        if bad:
            worse.append(f"{k}: {shown(last)} -> {shown(now)} ({change})")
        elif other and delta:
            incomparable.append(k)
    if not any(k.startswith("sizes.") for k in new_flat):
        print("\nnot measured: sizes (--build)")
    if not any(k.startswith("bench.") for k in new_flat):
        print("not measured: time and memory (--bench)")
    for k in old_flat:
        if k not in new_flat and not k.startswith(("sizes.", "bench.")):
            print(f"only in {previous['version']}: {k}")
    print()
    if differs:
        print(f"{len(incomparable)} size and speed figure(s) not comparable with {previous['version']}'s: another rustc built them.")
        print("Build the new version with the release's toolchain and run again" + (f": {toolchain['install']}" if toolchain.get("install") else "."))
    if worse:
        print(f"{len(worse)} figure(s) worse than {previous['version']}, each needs a decision:")
        for line in worse:
            print(f"  {line}")
        return 1
    if differs:
        return 1
    print(f"no figure is worse than {previous['version']}")
    return 0


# The speed benchmark


def released():
    tags = run("git", "tag", "--list", "v*", cwd=ROOT).split()
    return sorted((t[1:] for t in tags if re.fullmatch(r"v\d+\.\d+\.\d+", t)), key=version_key)


def exav_binary(work, version, target):
    path = work / "bin" / version / "exav"
    if not path.exists():
        data = fetch(f"https://github.com/{REPO}/releases/download/v{version}/exav-v{version}-{target}.tar.gz")
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            member = next(i for i in t.getmembers() if i.isfile() and posixpath.basename(i.name) == "exav")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(t.extractfile(member).read())
        path.chmod(0o755)
    return path


def sample(commit, path):
    """A file of the samples repository."""
    return fetch(f"https://raw.githubusercontent.com/{SAMPLES}/{commit}/{urllib.parse.quote(path)}")


def excluded():
    """The samples an `exclude` line of the dataset keeps out."""
    if not DATASET.exists():
        return []
    return [line.split()[1] for line in DATASET.read_text().splitlines() if line.startswith("exclude ")]


def write_dataset(args):
    commit = json.loads(fetch(f"https://api.github.com/repos/{SAMPLES}/commits/HEAD"))["sha"]
    tree = json.loads(fetch(f"https://api.github.com/repos/{SAMPLES}/git/trees/{commit}?recursive=1"))
    corpus = Path(args.corpus)
    out = excluded()
    malware = sorted({
        hashlib.sha256(p.read_bytes()).hexdigest()
        for p in corpus.rglob("*.bin")
        if "control" not in p.relative_to(corpus).parts and p.stat().st_size <= args.max_size
    } - set(out))
    other = [
        (hashlib.sha256(sample(commit, e["path"])).hexdigest(), e["path"])
        for e in sorted(tree["tree"], key=lambda e: e["path"])
        if e["type"] == "blob" and e["path"].startswith("viewer/")
    ]
    DATASET.write_text(
        "# The files of the speed benchmark of the Stats page, by SHA-256, written\n"
        "# by `scripts/stats.py dataset`. A line with a path is that file of\n"
        f"# github.com/{SAMPLES} at the commit of the `samples` line;\n"
        "# one without is a MalwareBazaar sample, read from the corpus as\n"
        "# <sha256>.bin. An `exclude` line keeps a sample out: one that stops a\n"
        "# release, which would then have no figure.\n"
        f"samples {commit}\n"
        + "".join(f"exclude {s}\n" for s in out)
        + "".join(f"{s}\n" for s in malware)
        + "".join(f"{s} {p}\n" for s, p in other)
    )
    print(f"{len(malware)} samples of the corpus, {len(other)} files of {SAMPLES}")


def dataset(work, corpus):
    """The benchmark's files, copied once into `work` under their own names
    (exav reads some formats by extension), as (path, is malware). Each is
    checked against its SHA-256 at every run."""
    commit, entries = None, []
    for line in DATASET.read_text().splitlines():
        if line.startswith("samples "):
            commit = line.split()[1]
        elif line and not line.startswith(("#", "exclude ")):
            sha, _, path = line.partition(" ")
            entries.append((sha, path))
    found, files, missing = None, [], []
    for sha, path in entries:
        local = work / "data" / sha / (posixpath.basename(path) if path else f"{sha}.bin")
        if local.exists():
            data = local.read_bytes()
        elif path:
            data = sample(commit, path)
        else:
            if found is None:
                found = {p.stem: p for p in Path(corpus).rglob("*.bin")}
            if sha not in found:
                missing.append(sha)
                continue
            data = found[sha].read_bytes()
        if hashlib.sha256(data).hexdigest() != sha:
            sys.exit(f"stats: {local} is not the file {sha} of the dataset")
        if not local.exists():
            local.parent.mkdir(parents=True, exist_ok=True)
            part = local.with_name(local.name + ".part")
            part.write_bytes(data)
            part.rename(local)
        files.append((local, not path))
    if missing:
        sys.exit(f"stats: {len(missing)} samples of the dataset are not in {corpus}, {missing[0]} first")
    return files


def oom_first():
    """Makes the engine the first process the kernel's out-of-memory killer
    stops, not one of the machine's."""
    with open("/proc/self/oom_score_adj", "w") as f:
        f.write("1000")


class Timing(NamedTuple):
    """One run: wall, user and system seconds, peak resident bytes and exit
    code (minus the signal that stopped it)."""

    wall: float
    user: float
    sys: float
    rss: int
    code: int

    @property
    def cpu(self):
        return self.user + self.sys

    def __str__(self):
        return f"{self.wall:.2f} s (user {self.user:.2f}, sys {self.sys:.2f})"


def timed(cmd, out):
    with open(out, "wb") as f:
        start = time.monotonic()
        p = subprocess.Popen(cmd, stdout=f, stderr=subprocess.STDOUT, preexec_fn=oom_first)
        _, status, ru = os.wait4(p.pid, 0)
        wall = time.monotonic() - start
    p.returncode = os.waitstatus_to_exitcode(status)
    return Timing(wall, ru.ru_utime, ru.ru_stime, ru.ru_maxrss * 1024, p.returncode)


def median(timings, field="wall"):
    return statistics.median(getattr(t, field) for t in timings)


def median_timing(timings):
    """The medians of some runs, field by field, as a Timing."""
    return Timing(*(median(timings, f) for f in ("wall", "user", "sys", "rss")), 0)


def in_rounds(items, rounds, measure):
    """`rounds` rounds of `measure(item, round)`, each round measuring every
    item once, the first one a place further each round: the load of the
    machine, which drifts, reaches each item alike, which one block per item
    would not do. Returns the list of each item's results."""
    out = [[] for _ in items]
    for n in range(rounds):
        for k in range(len(items)):
            i = (n + k) % len(items)
            out[i].append(measure(items[i], n))
    return out


def host_arch():
    return {"arm64": "aarch64", "amd64": "x86_64"}.get(platform.machine(), platform.machine())


def machine():
    try:
        info = dict(l.split(":", 1) for l in run("lscpu").splitlines() if ":" in l)
    except (OSError, subprocess.CalledProcessError):
        info = {}
    cpu = info.get("Model name", "-").strip()
    if cpu == "-":
        cpu = info.get("Vendor ID", "").strip()
    mem = next(int(l.split()[1]) for l in Path("/proc/meminfo").read_text().splitlines() if l.startswith("MemTotal:"))
    return {"cpu": cpu, "arch": platform.machine(), "cores": os.cpu_count(), "memory": mem * 1024, "kernel": platform.release()}


def releases_to_time(args, candidate):
    """Those of --versions; by default the previous release of `candidate`, or
    without one the latest release and the one before."""
    if args.versions is not None:
        return args.versions
    if candidate:
        return [previous_release(args.against)["version"]]
    return released()[-2:]


def place(measured, stored, previous):
    """The engines to write, from those of this run and those of bench.json:
    `previous`, the previous release, keeps its stored figures; each figure of
    the others of the run is the stored one of `previous` times the ratio to
    `previous` in the run. Without both, a figure is the measured one. The
    other releases of `stored` are kept."""
    is_previous = lambda e: e["name"] == "exav" and e["version"] == previous and not e.get("candidate")
    ran = next(e for e in measured if is_previous(e))
    kept = next((e for e in stored if is_previous(e)), None)
    base = dict(kept or ran)
    if "failed" not in base:
        base |= {k: ran[k] for k in MEASURED if k in ran and k not in base}
    as_measured = set()

    def scaled(k, value):
        if not (kept and k in kept and ran.get(k)):
            as_measured.add(k)
            return value
        v = kept[k] * value / ran[k]
        return round(v) if k == "found" or k.startswith("memory_") else round(v, 2)

    others = []
    for e in measured:
        if e is ran:
            continue
        placed = {k: scaled(k, v) if k in MEASURED else v for k, v in e.items()}
        if "estimate" in e:
            placed["estimate"] = {k: scaled(k, v) for k, v in e["estimate"].items()}
        others.append(placed)
    if not kept:
        print(f"\nstats: no stored figure of the previous release {previous}: the figures are written as measured")
    elif as_measured:
        keys = ", ".join(k for k in MEASURED if k in as_measured)
        print(f"\nstats: no figure of {previous} to place these by, written as measured: {keys}")
    new = [e for e in others if e["name"] == "exav" and not e.get("candidate")]
    replaced = {previous} | {e["version"] for e in new}
    releases = [e for e in stored if e["name"] == "exav" and e["version"] not in replaced] + [base] + new
    return (
        [e for e in others if e["name"] == "clamscan"]
        + sorted(releases, key=lambda e: version_key(e["version"]))
        + [e for e in others if e.get("candidate")]
    )


def bench(args, candidate=None):
    """The exav of releases_to_time against clamscan, and `candidate`, a
    (version, binary) of the new version, when given. Without --versions, the
    figures are placed on the scale of bench.json (see `place`)."""
    versions = releases_to_time(args, candidate)
    previous = None
    if args.versions is None and (candidate or len(versions) > 1):
        previous = versions[0]
    arch = host_arch()
    clamscan = shutil.which(args.clamscan) or sys.exit(f"stats: {args.clamscan} not found")
    work = Path(args.work)
    files = dataset(work, args.corpus)
    listing, one, eicar = work / "files.txt", work / "one.txt", work / "eicar.com"
    listing.write_text("".join(f"{f}\n" for f, _ in files))
    # Two halves the script normaliser does not join, so that exav's scan of
    # its own tree finds nothing here.
    half = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-"
    eicar.write_text(half + "TEST-FILE!$H+H*")
    one.write_text(f"{eicar}\n")
    # One copy of the signatures, so that freshclam cannot change them halfway.
    db = work / "db"
    shutil.rmtree(db, ignore_errors=True)
    db.mkdir()
    sigs = {}
    for f in sorted(Path(args.db).iterdir()):
        if f.suffix in (".cvd", ".cld", ".cud"):
            shutil.copy2(f, db / f.name)
            fields = f.open("rb").read(512).decode("ascii", "replace").split(":")
            sigs[f.stem] = {"version": int(fields[2]), "signatures": int(fields[3])}
    engines = [("clamscan", run(clamscan, "--version").split("/")[0].removeprefix("ClamAV ").strip(),
                [clamscan, "-d", str(db), "--no-summary"], "-f")]
    for v in versions:
        engines.append(("exav", v, [str(exav_binary(work, v, f"{arch}-unknown-linux-musl")), "-d", str(db)], "--files-from"))
    if candidate:
        engines.append(("exav", f"{candidate[0]}-new", [str(candidate[1]), "-d", str(db)], "--files-from"))
    runs = work / "runs"
    shutil.rmtree(runs, ignore_errors=True)
    runs.mkdir()
    # The hash check read every file into the page cache; once more, so that
    # the first engine reads no disk either.
    for f, _ in files:
        f.read_bytes()

    # The start, the --build-db and the load of the .exavdb are timed in
    # rounds, each round once per engine in turn (as the scans below are), so
    # that the load of the machine reaches every engine alike. A block per
    # engine would give each the load of its own window.
    def label_of(engine):
        return f"{engine[0]}-{engine[1]}"

    def measured(engine, what, n, cmd):
        t = timed(cmd, runs / f"{label_of(engine)}.{what}")
        print(f"{label_of(engine)} {what} round {n + 1}: {t}", flush=True)
        return t

    starts = in_rounds(engines, args.rounds, lambda e, n: measured(e, "start", n, e[2] + [e[3], str(one)]))
    for e in engines:
        if " FOUND" not in (runs / f"{label_of(e)}.start").read_text("utf-8", "replace"):
            sys.exit(f"stats: {label_of(e)} did not find EICAR with the signatures, see {runs / label_of(e)}.start")
    ours = [e for e in engines if e[0] == "exav"]
    exavdb = lambda e: work / f"{label_of(e)}.exavdb"
    builds = in_rounds(ours, args.rounds, lambda e, n: measured(e, "build", n, e[2] + ["--build-db", str(exavdb(e))]))
    for e, b in zip(ours, builds):
        if any(t.code for t in b):
            sys.exit(f"stats: {label_of(e)} --build-db failed, see {runs / label_of(e)}.build")
    loads = in_rounds(ours, args.rounds, lambda e, n: measured(e, "exavdb", n, [e[2][0], "-d", str(exavdb(e)), e[3], str(one)]))
    for e in ours:
        exavdb(e).unlink()
    # Every run of the three blocks, for a look at the spread.
    by = {what: {label_of(e): ts for e, ts in zip(group, found)} for what, group, found in
          (("start", engines, starts), ("build", ours, builds), ("exavdb", ours, loads))}
    with (runs / "timings.tsv").open("w") as f:
        f.write("engine\tblock\tround\twall\tuser\tsys\tmax_rss\n")
        for what, per_engine in by.items():
            for label, ts in per_engine.items():
                for n, t in enumerate(ts):
                    f.write(f"{label}\t{what}\t{n + 1}\t{t.wall:.3f}\t{t.user:.3f}\t{t.sys:.3f}\t{t.rss}\n")
    print(f"\nmedian of {args.rounds} rounds, wall with user and system CPU time:")
    results = []
    for e in engines:
        label, name, version = label_of(e), e[0], e[1]
        st = by["start"][label]
        r = {"name": name, "version": version.removesuffix("-new"), "start": median(st)}
        if version.endswith("-new"):
            r["candidate"] = True
        r["start_cpu"] = median(st, "cpu")
        # What it holds once the signatures are loaded, one small file scanned.
        r["memory_loaded"] = median(st, "rss")
        parts = [f"start {median_timing(st)}"]
        if name == "exav":
            r["build_exavdb"] = median(by["build"][label])
            r["start_exavdb"] = median(by["exavdb"][label])
            r["memory_exavdb"] = median(by["exavdb"][label], "rss")
            parts += [f"build {median_timing(by['build'][label])}", f"from the .exavdb {median_timing(by['exavdb'][label])}"]
        results.append(r)
        print(f"{label}: " + ", ".join(parts), flush=True)
    sizes = {str(f): f.stat().st_size for f, _ in files}
    def scanned(pair, n):
        (name, version, cmd, flag), r = pair
        if "failed" in r:
            return None
        out = runs / f"{name}-{version}.{n}.out"
        t = timed(cmd + [flag, str(listing)], out)
        print(f"{name} {version} run {n + 1}: {t}", flush=True)
        if t.code < 0:
            # A release that does not get to the end of the files gets an
            # estimate instead: its time on the files it went through, scaled
            # to the bytes of all of them.
            lines = out.read_text("utf-8", "replace").splitlines()
            done = [line.split(": ", 1)[0] for line in lines if line.startswith(f"{work}/data/")]
            read = sum(sizes[p] for p in done if p in sizes)
            share = sum(sizes.values()) / max(read, 1)
            r["failed"] = {"signal": signal.Signals(-t.code).name, "files": len(done), "bytes": read}
            r["estimate"] = {"scan": (t.wall - r["start"]) * share, "cpu": (t.cpu - r["start_cpu"]) * share}
            print(f"{name} {version} stopped by {r['failed']['signal']} after {len(done)} files", flush=True)
        return t

    samples = in_rounds(list(zip(engines, results)), args.runs, scanned)
    samples = [[t for t in s if t] for s in samples]
    for (name, version, _, _), r, s in zip(engines, results, samples):
        start_cpu = r.pop("start_cpu")
        if "failed" not in r:
            out = (runs / f"{name}-{version}.0.out").read_text("utf-8", "replace")
            r["scan"] = median(s) - r["start"]
            r["cpu"] = statistics.median(x.cpu for x in s) - start_cpu
            # The peak of the whole run: the signatures loaded, then every file.
            r["memory_scan"] = median(s, "rss")
            r["found"] = sum(1 for line in out.splitlines() if line.endswith(" FOUND"))
            r["exit"] = sorted({x.code for x in s})
        for k in ("start", "build_exavdb", "start_exavdb", "scan", "cpu"):
            if k in r:
                r[k] = round(r[k], 2)
        if "estimate" in r:
            r["estimate"] = {k: round(v, 2) for k, v in r["estimate"].items()}
    if previous:
        site = OUT / "bench.json"
        stored = json.loads(site.read_text())["engines"] if site.exists() else []
        results = place(results, stored, previous)
    return {
        "date": time.strftime("%Y-%m-%d"),
        "machine": machine(),
        "signatures": sigs,
        "dataset": {
            "files": len(files),
            "bytes": sum(f.stat().st_size for f, _ in files),
            "malware": sum(1 for _, m in files if m),
        },
        "runs": args.runs,
        "engines": results,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("release", help="write <version>.json")
    r.add_argument("version")
    measuring = argparse.ArgumentParser(add_help=False)
    measuring.add_argument("--corpus", default=str(ROOT / "corpus" / "samples"))
    measuring.add_argument("--db", default="/var/lib/clamav")
    measuring.add_argument("--clamscan", default="clamscan")
    measuring.add_argument("--runs", type=int, default=9, help="the scans of the dataset, per engine (default: %(default)s)")
    measuring.add_argument(
        "--rounds", type=int, default=9, help="the rounds of the start, --build-db and .exavdb load timings (default: %(default)s)"
    )
    measuring.add_argument("--work", default=str(WORK), help="a directory on a local disk (default: %(default)s)")
    gating = argparse.ArgumentParser(add_help=False)
    gating.add_argument("--against", metavar="VERSION", help="the release to compare with (default: the latest in www/src/data/stats)")
    gating.add_argument(
        "--tolerance", type=float, default=2, metavar="PCT",
        help="a measured time or memory may rise by this many percent without counting as worse; "
        "sizes and counts are exact (default: %(default)s)",
    )
    b = sub.add_parser("bench", parents=[measuring], help="write bench.json")
    b.add_argument("--versions", nargs="+", help="time exactly these (default: the latest release and the one before)")
    c = sub.add_parser(
        "candidate",
        parents=[measuring, gating],
        help=f"the new version against the previous release, into {CANDIDATE.relative_to(ROOT)}",
    )
    c.add_argument("--versions", nargs="+", help="time exactly these beside it (default: the previous release)")
    sub.add_parser("compare", parents=[gating], help="print again what `candidate` printed")
    t = sub.add_parser(
        "tree",
        parents=[measuring, gating],
        help=f"the working tree against the previous release, into {CANDIDATE.relative_to(ROOT)}",
    )
    t.add_argument("--build", action="store_true", help="also build and size what the release publishes")
    t.add_argument("--bench", action="store_true", help="also time its exav against the previous release's and clamscan")
    t.add_argument("--versions", nargs="+", help="the releases --bench measures beside it (default: the previous one)")
    d = sub.add_parser("dataset", help="write scripts/stats-dataset.txt")
    d.add_argument("--corpus", default=str(ROOT / "corpus" / "samples"))
    d.add_argument("--max-size", type=int, default=1 << 20)
    args = ap.parse_args()
    if args.cmd == "dataset":
        return write_dataset(args)
    if args.cmd == "candidate":
        return candidate(args)
    if args.cmd == "compare":
        return compare(args)
    if args.cmd == "tree":
        return tree(args)
    data, name = (release(args.version), f"{args.version}.json") if args.cmd == "release" else (bench(args), "bench.json")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / name).write_text(json.dumps(data, indent=2) + "\n")
    print(f"wrote {(OUT / name).relative_to(ROOT)}")


if __name__ == "__main__":
    sys.exit(main())

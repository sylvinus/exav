#!/usr/bin/env python3
"""Tests of scripts/deps-review.py, on `cargo tree` output and tag lists written
out here: no cargo, no network.

    python3 -I scripts/test-deps-review.py
"""

import contextlib
import importlib.util
import io
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
SCRIPT = Path(__file__).resolve().parent / "deps-review.py"
sys.path.append(str(SCRIPT.parent))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


dr = load("deps_review", SCRIPT)
stats = load("stats", SCRIPT.with_name("stats.py"))

BASE64 = {"crate": "base64", "version": "0.23.1", "off": {"simd-unsafe": 48}}
DELHARC = {"crate": "delharc", "version": "0.8.0", "on": {"no-unsafe-assertions": 8}}
REGEX = {"crate": "regex-automata", "version": "0.4.18", "off": {"dfa-search": 27}}

# What `cargo tree -e normal,no-proc-macro --prefix none --format "{p}|{f}"`
# prints for a build.
LINKED = """\
exav v0.0.3 (/src/crates/exav)|default
base64 v0.23.1|alloc,std
delharc v0.8.0|default,no-unsafe-assertions,std
"""

# bstr turns `dfa-search` on, and regex reuses that copy.
TURNED_ON = """\
exav v0.0.3 (/src/crates/exav)|default
bstr v1.13.1|alloc,default,std,unicode
regex-automata v0.4.18|alloc,dfa-search,std,syntax
regex v1.12.2|default
regex-automata v0.4.18|alloc,dfa-search,std,syntax (*)
"""

# A build without bstr (exav-grep).
ALONE = """\
exav-grep v0.0.3 (/src/crates/exav-grep)|default
regex-automata v0.4.18|alloc,std,syntax
"""


def states_of(switches, **builds):
    return dr.switch_states(switches, {label: dr.parse_tree(text) for label, text in builds.items()})


def graph_of(*pkgs):
    """A Graph with the packages (name, version, registry or not) of a
    workspace member and what it depends on, without running cargo."""
    g = dr.Graph.__new__(dr.Graph)
    g.members = {"m"}
    g.pkgs = {"m": {"name": "exav", "version": "0.0.3", "source": None}}
    for name, version, source in pkgs:
        g.pkgs[f"{name} {version}"] = {"name": name, "version": version, "source": source}
    return g


def keys(pkgs):
    return [(p["name"], p["version"]) for p in pkgs]


class OrderTests(unittest.TestCase):
    """Two runs of the script print the same report."""

    def test_packages_are_listed_by_name_and_version_whatever_the_order_of_the_ids(self):
        reg = "registry+https://github.com/rust-lang/crates.io-index"
        g = graph_of(("rustc-hash", "2.1.3", reg), ("rustc-hash", "1.1.0", reg), ("aho-corasick", "1.1.4", reg),
                     ("zenjxl-decoder", "0.3.10", None), ("zenjxl-decoder-macros", "0.3.9", None))
        ids = list(g.pkgs)
        external = [("aho-corasick", "1.1.4"), ("rustc-hash", "1.1.0"), ("rustc-hash", "2.1.3")]
        local = [("zenjxl-decoder", "0.3.10"), ("zenjxl-decoder-macros", "0.3.9")]
        for order in (ids, ids[::-1]):
            self.assertEqual(keys(g.external(order)), external)
            self.assertEqual(keys(g.local(order)), local)

    def test_equal_counts_of_unsafe_are_listed_by_name_and_version(self):
        a, b, c = ({"name": n, "version": v} for n, v in (("a", "1.0.0"), ("b", "1.0.0"), ("b", "2.0.0")))
        counted = [(2, c), (9, b), (2, a), (2, b)]
        want = [(9, b), (2, a), (2, b), (2, c)]
        self.assertEqual(dr.by_unsafe(counted), want)
        self.assertEqual(dr.by_unsafe(counted[::-1]), want)


# A crate as rustlex.crate_sources reads it: what a build links (3 tokens), and
# what it does not: a module declared for tests, an inline test module, tests/,
# benches/, build.rs, a comment, and strings that say `unsafe` or hold `//`.
CRATE = {
    "c-1.0.0/src/lib.rs": (
        "// unsafe\n#[cfg(test)]\nmod tests;\nmod inner;\nfn a() { unsafe { x() } }\n"
        'const F: &str = "simd-unsafe";\nlet s = "http://x"; unsafe { y() }\n'
        "#[cfg(test)]\nmod more { fn z() { unsafe { } } }\n"
    ),
    "c-1.0.0/src/tests.rs": "fn t() { unsafe { } }\n",
    "c-1.0.0/src/inner.rs": "unsafe fn b() {}\n",
    "c-1.0.0/tests/it.rs": "fn t() { unsafe { } }\n",
    "c-1.0.0/benches/b.rs": "fn t() { unsafe { } }\n",
    "c-1.0.0/build.rs": "fn main() { unsafe { } }\n",
}


def root_of(src):
    return {"c-1.0.0/src/lib.rs": src}


class CountTests(unittest.TestCase):
    """deps-review counts `unsafe` as stats.py does."""

    def test_the_two_scripts_count_the_same_tokens_and_leave_out_the_same_code(self):
        n, _ = dr.count_unsafe(CRATE)
        self.assertEqual(n, 3)
        self.assertEqual(stats.count_rust(CRATE, stats.dependency_group)[1]["dependencies"], 3)

    def test_the_two_scripts_count_a_marker_the_lint_flags_without_the_keyword_alike(self):
        src = '#[no_mangle]\npub extern "C" fn f() {}\ncore::arch::global_asm!("");\nunsafe { }\n'
        self.assertEqual(dr.count_unsafe(root_of(src))[0], 3)
        self.assertEqual(stats.count_rust(root_of(src), stats.dependency_group)[1]["dependencies"], 3)

    def test_how_a_crate_forbids_unsafe_code_is_read_from_its_attributes(self):
        gated = '#![cfg_attr(not(feature = "simd-unsafe"), forbid(unsafe_code))]\n'
        for src, note in (
            ("#![forbid(unsafe_code)]\n", "forbid"),
            ("#![deny(unsafe_code)]\n", "deny"),
            (gated + '#![cfg_attr(feature = "simd-unsafe", deny(unsafe_code))]\n',
             'forbid when not(feature = "simd-unsafe")'),
            ('#![cfg_attr(not(any(feature = "avx", feature = "sse")), forbid(unsafe_code))]\n',
             'forbid when not(any(feature = "avx", feature = "sse"))'),
            ('// #![forbid(unsafe_code)]\nlet s = "#![forbid(unsafe_code)]";\n', ""),
        ):
            self.assertEqual(dr.count_unsafe(root_of(src))[1], note, src)


class PinTests(unittest.TestCase):
    def test_a_requirement_that_holds_a_version_back_is_a_pin(self):
        manifest = mock.Mock()
        manifest.read_text.return_value = (
            '[dependencies]\nexact = "=1.2.3"\ntilde = { version = "~5.0" }\nbelow = ">=1, <3"\n'
            'open = "1.2"\n[dev-dependencies]\nlocal = { path = "../x" }\n'
        )
        self.assertEqual(sorted(dr.declared_pins([manifest])), ["below", "exact", "tilde"])


class SwitchTests(unittest.TestCase):
    def test_a_feature_really_off_is_subtracted(self):
        switches = [BASE64, DELHARC]
        states = states_of(switches, exav=LINKED)
        shipped = {("base64", "0.23.1"), ("delharc", "0.8.0")}
        removed, notes = dr.switch_removed(switches, states, shipped, ["exav"])
        self.assertEqual(removed, 48 + 8)
        self.assertEqual(notes, ["`base64` -48", "`delharc` -8"])
        rows, flags = dr.switch_rows("root", switches, states, {"base64": ["0.23.1"], "delharc": ["0.8.0"]})
        self.assertEqual(flags, [])
        self.assertEqual([r[-1] for r in rows], ["", ""])

    def test_a_feature_turned_on_by_another_crate_is_flagged_and_kept(self):
        states = states_of([REGEX], exav=TURNED_ON, **{"exav-grep": ALONE})
        shipped = {("regex-automata", "0.4.18")}
        self.assertEqual(dr.switch_removed([REGEX], states, shipped, ["exav"]), (0, []))
        self.assertEqual(dr.switch_removed([REGEX], states, shipped, ["exav-grep"]), (27, ["`regex-automata` -27"]))
        rows, flags = dr.switch_rows("root", [REGEX], states, {"regex-automata": ["0.4.18"]})
        self.assertEqual(len(flags), 1)
        self.assertIn("is on in exav ", flags[0])
        self.assertNotIn("exav-grep", flags[0])
        self.assertEqual(rows[0][4:], ("exav-grep", "exav", "**on in exav**"))

    def test_a_changed_version_is_flagged_and_not_subtracted(self):
        locks = {"root": {"base64": ["0.23.2"]}, "fuzz": {"base64": ["0.23.1"]}}
        flags = dr.switch_flags(BASE64, locks)
        self.assertEqual(flags, ["locked 0.23.2 in root, counted on 0.23.1"])
        self.assertEqual(dr.switch_flags(BASE64, {"root": {"base64": ["0.23.1"]}}), [])
        # The same crate, locked at 0.23.2 and built without the feature.
        moved = LINKED.replace("base64 v0.23.1", "base64 v0.23.2")
        states = states_of([BASE64], exav=moved)
        self.assertEqual(dr.switch_removed([BASE64], states, {("base64", "0.23.2")}, ["exav"]), (0, []))
        rows, _ = dr.switch_rows("root", [BASE64], states, {"base64": ["0.23.2"]})
        self.assertEqual(rows[0][-1], "**locked 0.23.2, counted on 0.23.1: not taken off**")


class Tags(unittest.TestCase):
    """The newest version of a repository that publishes no release."""

    def test_a_version_recorded_with_its_v_has_not_moved(self):
        entry = {"path": "scripts", "upstream": "kichik/nsis", "track": "github", "version": "v313", "kind": "reference"}
        out = io.StringIO()
        with (
            mock.patch.object(dr, "manifest_files", return_value=[]),
            mock.patch.object(dr, "upstream_latest", return_value="v313"),
            contextlib.redirect_stdout(out),
        ):
            dr.report_register(None, {"vendored": [entry]}, [])
        self.assertIn("kichik/nsis", out.getvalue())
        self.assertNotIn("upstream moved", out.getvalue())

    def highest(self, repo, names):
        class Net:
            def get(self, url):
                if url.endswith("/releases/latest"):
                    return None
                page = int(url.rsplit("=", 1)[1])
                return [{"name": n} for n in names[100 * (page - 1) : 100 * page]]

        return dr.upstream_latest(Net(), {"track": "github", "upstream": repo})

    def test_nsis_tags_carry_no_dots(self):
        names = ["v3061", "v3021", "v313", "v30", "v30rc2", "v251", "v207b0", "alpha2"]
        self.assertEqual(self.highest("kichik/nsis", names), "v313")
        self.assertEqual(self.highest("kichik/nsis", names + ["v3131"]), "v3131")
        self.assertEqual(self.highest("kichik/nsis", ["v30rc2", "v30", "v251"]), "v30")

    def test_the_highest_version_is_taken_from_every_page(self):
        names = [f"v1.{n}.0" for n in range(120)] + ["v2.0.0-beta.1"]
        self.assertEqual(self.highest("nwaples/rardecode", names), "v1.119.0")


if __name__ == "__main__":
    unittest.main()

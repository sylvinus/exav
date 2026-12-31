#!/usr/bin/env python3
"""Tests of the comparison with the previous release in scripts/stats.py, and
of the benchmark's figures placed beside the stored ones, on figures written
out here: no cargo, no network.

    python3 -I scripts/test-stats.py
"""

import argparse
import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
SCRIPT = Path(__file__).resolve().parent / "stats.py"
spec = importlib.util.spec_from_file_location("stats", SCRIPT)
stats = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stats)

PREVIOUS = {"version": "0.0.3", "sizes": {"exav": 1000}, "tests": {"unit": 10}}


def engines(scan, memory):
    return {
        "engines": [
            {"name": "exav", "version": "0.0.3", "scan": 100.0, "memory_scan": 1000},
            {"name": "exav", "version": "0.0.4", "candidate": True, "scan": scan, "memory_scan": memory},
        ]
    }


def status(new, measured, tolerance=2):
    """What `report` returns for the new figures, and what it prints."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = stats.report(new, measured, PREVIOUS, tolerance)
    return code, out.getvalue()


class ToleranceTests(unittest.TestCase):
    def test_the_margin_is_two_percent_when_none_is_given(self):
        seen = []
        original = stats.compare
        stats.compare = lambda args: seen.append(args.tolerance) or 0
        argv = sys.argv
        sys.argv = ["stats.py", "compare"]
        try:
            stats.main()
        finally:
            stats.compare, sys.argv = original, argv
        self.assertEqual(seen, [2])

    def test_a_time_or_a_memory_within_the_margin_is_not_worse(self):
        new = {"version": "0.0.4", "sizes": {"exav": 1000}, "tests": {"unit": 10}}
        code, _ = status(new, engines(scan=102.0, memory=1020))
        self.assertEqual(code, 0)

    def test_a_time_past_the_margin_is_worse(self):
        new = {"version": "0.0.4", "sizes": {"exav": 1000}, "tests": {"unit": 10}}
        code, text = status(new, engines(scan=102.5, memory=1000))
        self.assertEqual(code, 1)
        self.assertIn("bench.scan", text)

    def test_a_memory_past_the_margin_is_worse(self):
        new = {"version": "0.0.4", "sizes": {"exav": 1000}, "tests": {"unit": 10}}
        code, text = status(new, engines(scan=100.0, memory=1021))
        self.assertEqual(code, 1)
        self.assertIn("bench.memory_scan", text)

    def test_a_size_that_grows_by_a_byte_is_worse(self):
        new = {"version": "0.0.4", "sizes": {"exav": 1001}, "tests": {"unit": 10}}
        code, text = status(new, engines(scan=100.0, memory=1000))
        self.assertEqual(code, 1)
        self.assertIn("sizes.exav", text)

    def test_a_count_that_falls_by_one_is_worse(self):
        new = {"version": "0.0.4", "sizes": {"exav": 1000}, "tests": {"unit": 9}}
        code, text = status(new, engines(scan=100.0, memory=1000))
        self.assertEqual(code, 1)
        self.assertIn("tests.unit", text)

    def test_no_margin_makes_the_times_exact(self):
        new = {"version": "0.0.4", "sizes": {"exav": 1000}, "tests": {"unit": 10}}
        code, _ = status(new, engines(scan=100.5, memory=1000), tolerance=0)
        self.assertEqual(code, 1)


def engine(name, version, scan, memory, **rest):
    return {"name": name, "version": version, "scan": scan, "memory_scan": memory, "found": 100, **rest}


# bench.json as stored, and a run on a machine twice as slow.
STORED = [
    engine("clamscan", "1.4", 1000.0, 3000),
    engine("exav", "0.0.2", 300.0, 2000),
    engine("exav", "0.0.3", 100.0, 1000),
]


def placed(measured, stored=STORED):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        engines = stats.place(measured, stored, "0.0.3")
    return {(e["name"], e["version"]): e for e in engines}, out.getvalue()


RUN = [
    engine("clamscan", "1.4", 2200.0, 3300),
    engine("exav", "0.0.3", 200.0, 1100),
    engine("exav", "0.0.4", 210.0, 1210, candidate=True),
]


class PlaceTests(unittest.TestCase):
    def test_the_new_version_and_clamscan_are_placed_by_their_ratio_to_the_previous(self):
        engines, text = placed(RUN)
        new, clamscan = engines["exav", "0.0.4"], engines["clamscan", "1.4"]
        self.assertEqual((new["scan"], new["memory_scan"], new["found"]), (105.0, 1100, 100))
        self.assertEqual((clamscan["scan"], clamscan["memory_scan"]), (1100.0, 3000))
        self.assertEqual(engines["exav", "0.0.3"], STORED[2])
        self.assertEqual(engines["exav", "0.0.2"], STORED[1])
        self.assertEqual(list(engines), [("clamscan", "1.4"), ("exav", "0.0.2"), ("exav", "0.0.3"), ("exav", "0.0.4")])
        self.assertEqual(text, "")

    def test_a_latest_release_takes_the_place_of_its_stored_figures(self):
        run = [*RUN[:2], engine("exav", "0.0.4", 210.0, 1210)]
        engines = stats.place(run, [*STORED, engine("exav", "0.0.4", 1.0, 1)], "0.0.3")
        self.assertEqual([e["version"] for e in engines], ["1.4", "0.0.2", "0.0.3", "0.0.4"])
        self.assertEqual(engines[-1]["scan"], 105.0)

    def test_without_stored_figures_of_the_previous_they_are_as_measured(self):
        engines, text = placed(RUN, STORED[:2])
        self.assertEqual(engines["exav", "0.0.3"], RUN[1])
        self.assertEqual(engines["exav", "0.0.4"], RUN[2])
        self.assertEqual(engines["clamscan", "1.4"], RUN[0])
        self.assertIn("no stored figure of the previous release 0.0.3", text)

    def test_a_figure_the_previous_has_not_stored_is_as_measured_for_both(self):
        run = [dict(e, memory_loaded=m) for e, m in zip(RUN, (30, 10, 12))]
        engines, text = placed(run)
        self.assertEqual(engines["exav", "0.0.3"]["memory_loaded"], 10)
        self.assertEqual(engines["exav", "0.0.4"]["memory_loaded"], 12)
        self.assertEqual(engines["clamscan", "1.4"]["memory_loaded"], 30)
        self.assertIn("written as measured: memory_loaded", text)

    def test_the_estimate_of_a_stopped_run_is_placed(self):
        stopped = {"name": "exav", "version": "0.0.4", "candidate": True, "estimate": {"scan": 400.0}}
        engines, _ = placed([*RUN[:2], stopped])
        self.assertEqual(engines["exav", "0.0.4"]["estimate"], {"scan": 200.0})


class SwitchTests(unittest.TestCase):
    def test_the_unsafe_of_a_feature_left_off_is_not_counted(self):
        switches = [{"crate": "dep", "version": "1.0.0", "off": {"fast": 2}}]
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "src").mkdir()
            (Path(tmp) / "src" / "lib.rs").write_text("fn f() { unsafe {} unsafe {} unsafe {} }\n")
            meta = {
                "workspace_members": ["ours"],
                "packages": [
                    {"id": "ours", "name": "exav", "version": "0.0.0", "manifest_path": f"{tmp}/Cargo.toml",
                     "targets": [{"name": "exav", "kind": ["bin"]}]},
                    {"id": "dep", "name": "dep", "version": "1.0.0", "manifest_path": f"{tmp}/Cargo.toml",
                     "targets": []},
                ],
            }
            counted = {}
            original = stats.run
            try:
                for features in ("std", "std,fast"):
                    tree = f"0exav v0.0.0 (/x)|\n1dep v1.0.0|{features}\n"
                    stats.run = lambda *cmd, **_: json.dumps(meta) if cmd[1] == "metadata" else tree
                    counted[features] = stats.built_from(tmp, "exav", switches)["unsafe"]
            finally:
                stats.run = original
        self.assertEqual(counted, {"std": 1, "std,fast": 3})


class ReleaseBuildsTests(unittest.TestCase):
    def test_each_binary_of_the_workflow_is_built_once_with_its_features(self):
        bins, wasi, out = stats.release_builds()
        names = [name for name, _ in bins]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(dict(bins)["exav"], "")
        self.assertEqual(dict(bins)["exav-render"], "cli")
        self.assertEqual(wasi[:2], ["cargo", "build"])
        self.assertTrue(out.endswith(".wasm"))


class VersionsTests(unittest.TestCase):
    def times(self, versions, candidate):
        args = argparse.Namespace(versions=versions, against=None)
        originals = stats.released, stats.previous_release
        stats.released = lambda: ["0.0.1", "0.0.2", "0.0.3"]
        stats.previous_release = lambda version: {"version": "0.0.3"}
        try:
            return stats.releases_to_time(args, candidate)
        finally:
            stats.released, stats.previous_release = originals

    def test_the_releases_timed(self):
        self.assertEqual(self.times(None, None), ["0.0.2", "0.0.3"])
        self.assertEqual(self.times(None, ("0.0.4", None)), ["0.0.3"])
        self.assertEqual(self.times(["0.0.1", "0.0.3"], ("0.0.4", None)), ["0.0.1", "0.0.3"])


if __name__ == "__main__":
    unittest.main()

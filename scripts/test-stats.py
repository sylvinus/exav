#!/usr/bin/env python3
"""Tests of the comparison with the previous release in scripts/stats.py, on
figures written out here: no cargo, no network.

    python3 -I scripts/test-stats.py
"""

import contextlib
import importlib.util
import io
import sys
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


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Tests of docker-latest.py, run as the workflow runs it."""

import pathlib
import subprocess
import sys
import unittest

SCRIPT = pathlib.Path(__file__).with_name("docker-latest.py")
TAGS = ["v0.0.2", "v0.0.9", "v0.0.10", "v0.1.0-rc.1", "vendor"]


def run(tag, tags=TAGS):
    listing = "".join(f"0123abc\trefs/tags/{t}\n" for t in tags)
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT), tag], input=listing, capture_output=True, text=True
    )


class DockerLatest(unittest.TestCase):
    def test_which_tag_moves_latest(self):
        # v0.0.10 is above v0.0.9, and a pre-release of a higher version does
        # not count; an old version's job run again leaves `latest`.
        for tag, moves in [("v0.0.10", "true"), ("v0.0.9", "false"), ("v0.1.0-rc.1", "false")]:
            result = run(tag)
            self.assertEqual((result.returncode, result.stdout.split()[0]), (0, f"latest={moves}"), tag)

    def test_which_tag_moves_the_short_tag(self):
        # Its own X.Y alone: v0.1.0 does not hold `0.0` back, v0.0.10 does.
        tags = ["v0.0.9", "v0.0.10", "v0.1.0"]
        for tag, latest, minor in [("v0.0.10", "false", "true"), ("v0.0.9", "false", "false")]:
            self.assertEqual(run(tag, tags).stdout, f"latest={latest}\nminor={minor}\n", tag)

    def test_a_list_without_the_tag_fails(self):
        for tags in [[], ["v0.0.1"]]:
            result = run("v0.0.10", tags)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()

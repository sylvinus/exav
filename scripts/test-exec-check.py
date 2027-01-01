#!/usr/bin/env python3
"""Tests of exec-check.py, on programs built here with rustc."""

import pathlib
import subprocess
import sys
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).with_name("exec-check.py")

QUIET = 'fn main() { println!("{}", std::process::id()); std::process::exit(0) }'
COMMAND = 'fn main() { std::process::Command::new("true").status().unwrap(); }'
FORK = 'unsafe extern "C" { fn fork() -> i32; }\nfn main() { println!("{}", unsafe { fork() }); }'


@unittest.skipUnless(sys.platform == "linux", "reads ELF binaries")
class ExecCheck(unittest.TestCase):
    def check(self, name, source, *flags):
        with tempfile.TemporaryDirectory() as folder:
            binary = pathlib.Path(folder, name)
            source_file = pathlib.Path(folder, "main.rs")
            source_file.write_text(source)
            build = ["rustc", "--edition=2024", "-O", *flags, "-o", str(binary), str(source_file)]
            subprocess.run(build, check=True, cwd=folder)
            return subprocess.run(
                [sys.executable, "-I", str(SCRIPT), str(binary)], capture_output=True, text=True
            )

    def test_a_program_that_starts_none_passes(self):
        result = self.check("quiet", QUIET)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_command_fails_the_check_even_in_exav(self):
        result = self.check("exav", COMMAND)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("posix_spawnp", result.stdout)
        self.assertIn("std::sys::process::", result.stdout)

    def test_fork_is_allowed_in_exav_alone(self):
        self.assertEqual(self.check("exav", FORK).returncode, 0)
        result = self.check("exav-unpack", FORK)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("fork", result.stdout)

    def test_a_stripped_binary_is_not_passed(self):
        result = self.check("quiet", QUIET, "-Cstrip=symbols")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cannot be checked", result.stderr)


if __name__ == "__main__":
    unittest.main()

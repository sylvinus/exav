#!/usr/bin/env python3
"""Fails when a release binary holds a call that starts a program.

    scripts/exec-check.py target/release/exav target/release/exav-unpack ...

exav reads hostile files and has no reason to run another program. std can,
and the linker leaves that code out while nothing calls it, so the symbols of
a release binary show whether something does: the functions of the C library
(`execve`, `posix_spawn`, `system`, `fork` and their like), imported or linked
in, and what `std::process::Command` brings. ALLOWED lists what is expected,
with the reason.

What it does not see: a system call made by number (`syscall()`, assembly),
and code loaded at run time. It is a check on what gets built, not a sandbox.

Reads ELF binaries with `nm` (binutils), which must still have their symbol
table: a stripped one fails, as it cannot be checked.
"""

import os.path
import re
import subprocess
import sys

C_CALLS = frozenset(
    """
    execl execle execlp execv execve execveat execvp execvpe fexecve
    __execve __execvpe posix_spawn posix_spawnp __posix_spawn pidfd_spawn
    pidfd_spawnp system popen wordexp fork _Fork __libc_fork __fork vfork
    __vfork forkpty daemon
    """.split()
)

# `std::process::exit` and `abort` are in every program and start nothing.
STD = re.compile(
    r"std::process::(?:Command|Child)\b"
    r"|std::sys::(?:pal::\w+::)?process::"
)

# What a binary may hold, by its name, each with the reason.
FORK = "the daemon's workers are copies of the process: no other program is run"
ALLOWED = {"exav": {"fork": FORK, "_Fork": FORK, "__libc_fork": FORK, "__fork": FORK}}


def nm(path, *flags):
    """The names of the functions and imports of one symbol table, without
    their glibc version."""
    out = subprocess.run(
        ["nm", "--demangle", *flags, "--", path],
        capture_output=True,
        text=True,
        errors="replace",
    )
    if out.returncode:
        sys.exit(f"{path}: nm failed: {out.stderr.strip()}")
    names = []
    for line in out.stdout.splitlines():
        # `<value> <type> <name>`, the value left blank for an import. A
        # demangled name has spaces of its own.
        parts = line.split(None, 1 if line[:1] == " " else 2)
        # Code and imports only: std keeps a flag of `Command`'s in every
        # program, as data.
        if len(parts) >= 2 and parts[-2] in "TtWwUi":
            names.append(parts[-1].split("@")[0])
    return names


def is_dynamic(path):
    out = subprocess.run(["nm", "-D", "--", path], capture_output=True)
    return out.returncode == 0 and bool(out.stdout.strip())


def starts_programs(path):
    """The names in the binary that start a program and are not allowed."""
    names = nm(path)
    if not names:
        sys.exit(f"{path}: no symbol table, so it cannot be checked (stripped?)")
    if is_dynamic(path):
        names += nm(path, "-D")
    allowed = ALLOWED.get(os.path.basename(path), {})
    found = {n for n in names if (n in C_CALLS or STD.search(n)) and n not in allowed}
    # The C calls first: they are few and say the most.
    return sorted(found, key=lambda n: (n not in C_CALLS, n))


def main(paths):
    if not paths:
        sys.exit("usage: exec-check.py <binary>...")
    failed = False
    for path in paths:
        found = starts_programs(path)
        if not found:
            print(f"{path}: starts no program")
            continue
        failed = True
        print(f"{path}: {len(found)} symbols that start a program:")
        for name in found[:20]:
            print(f"  {name}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main(sys.argv[1:])

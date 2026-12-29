#!/usr/bin/env python3
"""Says which short tags the image built from a release tag may move.

    git ls-remote --tags --refs origin 'v*' | scripts/docker-latest.py v1.2.3

Prints `latest=true|false` and `minor=true|false`. `latest` is true when the tag
is a release (`vX.Y.Z`) and no release tag on standard input is higher, `minor`
(the `X.Y` tag) when none of the same `X.Y` is. A pre-release moves neither, and
neither does a new run of an old version's job. Fails when the tag itself is
not among those read, as then the list is not the repository's.
"""

import re
import sys

RELEASE = re.compile(r"v(\d+)\.(\d+)\.(\d+)")


def version(tag):
    """The numbers of a release tag, or None for any other tag."""
    found = RELEASE.fullmatch(tag)
    return tuple(int(n) for n in found.groups()) if found else None


def moves(tag, tags):
    """Whether `latest` and `X.Y` move to this tag."""
    mine = version(tag)
    if mine is None:
        return False, False
    releases = [other for other in map(version, tags) if other]
    return (
        mine >= max(releases, default=mine),
        mine >= max((other for other in releases if other[:2] == mine[:2]), default=mine),
    )


def main(argv, lines):
    if len(argv) != 2:
        sys.exit(f"usage: {argv[0]} <tag>")
    tag = argv[1]
    # `<object>\trefs/tags/<name>`, or the name alone.
    tags = [line.split()[-1].removeprefix("refs/tags/") for line in lines if line.strip()]
    if tag not in tags:
        sys.exit(f"{tag} is not among the {len(tags)} tags read")
    for name, move in zip(("latest", "minor"), moves(tag, tags)):
        print(f"{name}={'true' if move else 'false'}")


if __name__ == "__main__":
    main(sys.argv, sys.stdin)

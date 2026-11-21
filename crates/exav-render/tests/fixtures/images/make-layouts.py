#!/usr/bin/env python3
"""Writes the JPEG 2000 codestreams of tests/jpeg2000_jbig2.rs whose
components are not the usual one to three at the image's size: two components,
five, and components stored at a lower resolution (YCC 4:2:0, a single
component at half the size, one at half the width, with and without an image
area offset).

Each component is a plane of 8-bit samples, v(c, x, y), where x and y count
from the plane's own corner:

    v(c, x, y) = (x * 13 + y * 7 + c * 50 + (x * y) % 11) % 256

opj_compress (OpenJPEG, Debian's libopenjp2-tools) runs as a black box in its
default lossless mode, so that decoding gives these samples back exactly.

    python3 crates/exav-render/tests/fixtures/images/make-layouts.py
"""
import os
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
WIDTH, HEIGHT = 32, 24


def v(c, x, y):
    return (x * 13 + y * 7 + c * 50 + (x * y) % 11) % 256


def ceil_div(a, b):
    return -(-a // b)


# name: (components as (dx, dy), image area offset)
LAYOUTS = {
    "layout-2comps.j2k": ([(1, 1)] * 2, (0, 0)),
    "layout-5comps.j2k": ([(1, 1)] * 5, (0, 0)),
    "layout-sub-all.j2k": ([(2, 2)], (0, 0)),
    "layout-ycc420.j2k": ([(1, 1), (2, 2), (2, 2)], (0, 0)),
    "layout-sub-mixed.j2k": ([(1, 1), (2, 1)], (0, 0)),
    "layout-ycc420-offset.j2k": ([(1, 1), (2, 2), (2, 2)], (1, 1)),
}

with tempfile.TemporaryDirectory() as work:
    for name, (components, (x0, y0)) in LAYOUTS.items():
        raw = os.path.join(work, "planes.raw")
        out = os.path.join(work, name)
        x1, y1 = x0 + WIDTH, y0 + HEIGHT
        with open(raw, "wb") as f:
            for c, (dx, dy) in enumerate(components):
                # The component's samples on the reference grid: from
                # ceil(x0 / dx) up to, not including, ceil(x1 / dx).
                w = ceil_div(x1, dx) - ceil_div(x0, dx)
                h = ceil_div(y1, dy) - ceil_div(y0, dy)
                f.write(bytes(v(c, x, y) for y in range(h) for x in range(w)))
        sub = ":".join(f"{dx}x{dy}" for dx, dy in components)
        args = ["opj_compress", "-n", "3", "-F", f"{WIDTH},{HEIGHT},{len(components)},8,u@{sub}", "-i", raw, "-o", out]
        if (x0, y0) != (0, 0):
            args += ["-d", f"{x0},{y0}"]
        subprocess.run(args, check=True, capture_output=True)
        with open(out, "rb") as f, open(os.path.join(HERE, name), "wb") as g:
            g.write(f.read())

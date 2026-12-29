#!/usr/bin/env python3
"""Seeds of the `pdf_ops` target: one per piece of fuzz/support/src/pdf.rs,
with a small count, so that large ones are the fuzzer's to reach.

    python3 fuzz/seeds/pdf_ops/make.py
"""

from pathlib import Path

HERE = Path(__file__).parent

# The first byte: the usual limits. Then records of kind, count, argument.
SEEDS = {
    "path": [(0, 8, 0), (1, 0, 2)],
    "path_clip": [(0, 8, 1), (1, 0, 7), (1, 0, 0)],
    "clips": [(2, 8, 0), (1, 0, 0)],
    "text": [(3, 4, 0)],
    "text_clip": [(3, 4, 7), (1, 0, 0)],
    "text_array": [(4, 8, 0)],
    "text_long": [(5, 12, 0)],
    "text_type3": [(10, 0, 7), (1, 0, 0), (10, 0, 0), (3, 0, 8)],
    "state": [(6, 8, 0), (7, 8, 0), (6, 8, 1)],
    "blend": [(8, 0, 0), (8, 0, 1), (0, 4, 2), (1, 0, 0)],
    "soft_mask": [(10, 0, 1), (0, 4, 2), (1, 0, 0), (10, 0, 0), (8, 0, 2), (0, 0, 2), (1, 0, 0)],
    "form": [(10, 0, 1), (3, 0, 0), (10, 0, 0), (9, 4, 0)],
    "pattern": [(10, 0, 1), (0, 0, 2), (1, 0, 0), (10, 0, 0), (11, 0, 0)],
    "shading": [(12, 4, 0)],
    "functions": [(13, 4, 16)],
    "dash": [(14, 8, 0)],
    "inline_image": [(15, 4, 8)],
    "marked": [(16, 4, 0), (16, 4, 1)],
    "chain": [(10, 0, 1), (3, 4, 0), (10, 0, 0), (17, 4, 1)],
}

for name, records in SEEDS.items():
    (HERE / f"{name}.bin").write_bytes(bytes([0, *(b for r in records for b in r)]))

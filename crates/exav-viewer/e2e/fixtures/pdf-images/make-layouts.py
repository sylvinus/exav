#!/usr/bin/env python3
"""Writes the PDFs on which this package's JPXDecode decoder is compared with
pdf.js 6.5's own for the component layouts pdf.js 6.4's decoder gives no
pixels for (e2e/pdfjs-versions.spec.ts, ts/pdf/decoders.test.ts): two
components, five, more asked than the image has, and components stored at a
lower resolution. Their codestreams are exav-render's
(crates/exav-render/tests/fixtures/images/make-layouts.py), copied here with
`grey.j2k` of make.py; one page shows one image across it.

    python3 crates/exav-viewer/e2e/fixtures/pdf-images/make-layouts.py
"""
import glob
import json
import os
import shutil

HERE = os.path.dirname(os.path.abspath(__file__))
LAYOUTS = os.path.join(HERE, "..", "..", "..", "..", "exav-render", "tests", "fixtures", "images")
W, H = 32, 24

for f in glob.glob(os.path.join(LAYOUTS, "layout-*.j2k")):
    shutil.copyfile(f, os.path.join(HERE, os.path.basename(f)))


def pdf(name, image_dict, data, extra_objects=()):
    """One page, 8 points a pixel, showing the image. `image_dict` may refer
    to objects 6 and up, given in `extra_objects` (dictionary, data)."""
    objects = []

    def stream_obj(d, data):
        return f"<< {d} /Length {len(data)} >>\nstream\n".encode() + data + b"\nendstream"

    content = f"q {W * 8} 0 0 {H * 8} 0 0 cm /Im0 Do Q".encode()
    entries = " ".join(f"/{k} {v}" for k, v in image_dict.items())
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objects.append(b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
    objects.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {W * 8} {H * 8}] /Resources << /XObject << /Im0 5 0 R >> >> /Contents 4 0 R >>".encode())
    objects.append(stream_obj("", content))
    objects.append(stream_obj(f"/Type /XObject /Subtype /Image {entries}", data))
    for d, body in extra_objects:
        objects.append(stream_obj(d, body))
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
    for o in offsets:
        out += f"{o:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    with open(os.path.join(HERE, name), "wb") as f:
        f.write(out)


def read(name):
    with open(os.path.join(HERE, name), "rb") as f:
        return f.read()


cases = []


def case(name, stream, colour_space, components, tint=None):
    """A PDF with the image `stream` under `colour_space`, which has
    `components` components (pdf.js's `numComponents`). `tint` is the body of
    the PostScript function of a DeviceN colour space."""
    d = {"Width": W, "Height": H, "BitsPerComponent": 8, "Filter": "/JPXDecode", "ColorSpace": colour_space}
    extra = []
    if tint:
        n = components
        extra = [(f"/FunctionType 4 /Domain [{' '.join(['0 1'] * n)}] /Range [0 1 0 1 0 1]", tint.encode())]
    pdf(f"{name}.pdf", d, read(stream), extra)
    cases.append({"pdf": f"{name}.pdf", "stream": stream, "filter": "jpx", "numComponents": components, "isIndexedColormap": False, "smaskInData": False})


def device_n(names):
    return f"[/DeviceN [{' '.join('/' + n for n in names)}] /DeviceRGB 6 0 R]"


case("jpx-2comps-devicen", "layout-2comps.j2k", device_n("AB"), 2, "{ 0 }")
# Four asked of an image of two: the last two are zero.
case("jpx-2comps-asked-4", "layout-2comps.j2k", device_n("ABCD"), 4, "{ pop }")
case("jpx-5comps-devicen", "layout-5comps.j2k", device_n("ABCDE"), 5, "{ pop pop }")
# Three asked of an image of one.
case("jpx-grey-devicergb", "grey.j2k", "/DeviceRGB", 3)
case("jpx-sub-all", "layout-sub-all.j2k", "/DeviceGray", 1)
case("jpx-sub-mixed", "layout-sub-mixed.j2k", device_n("AB"), 2, "{ 0 }")
case("jpx-ycc420", "layout-ycc420.j2k", "/DeviceRGB", 3)
case("jpx-ycc420-offset", "layout-ycc420-offset.j2k", "/DeviceRGB", 3)

with open(os.path.join(HERE, "cases-layouts.json"), "w") as f:
    json.dump(cases, f, indent=1)
    f.write("\n")

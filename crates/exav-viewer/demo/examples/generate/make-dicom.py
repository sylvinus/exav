#!/usr/bin/env python3
"""Writes the demo's DICOM example into ../files/dicom/, and exav-render's
compressed DICOM test files into its tests/fixtures/dicom/.

    python3 -I make-dicom.py [OUT_DIR [TEST_DIR]]

Output: CC0-1.0, a public domain dedication by the exav project. The pictures
are drawn here and the files written element by element, with no DICOM library.
Nothing in them is a patient: the names say so.

Needs: Python 3 and Pillow (for the JPEG and JPEG 2000 streams).

phantom-ct.dcm: six slices of a drawn chest, 16-bit signed with a rescale to
Hounsfield units and two windows.
"""
import io
import math
import os
import struct
import sys

from PIL import Image

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(HERE, "..", "files", "dicom")
TESTS = os.path.abspath(sys.argv[2]) if len(sys.argv) > 2 else os.path.join(
    HERE, "..", "..", "..", "..", "exav-render", "tests", "fixtures", "dicom")

EXPLICIT = "1.2.840.10008.1.2.1"
JPEG = "1.2.840.10008.1.2.4.50"
LOSSLESS = "1.2.840.10008.1.2.4.70"
J2K = "1.2.840.10008.1.2.4.90"
SECONDARY = "1.2.840.10008.5.1.4.1.1.7"
CT = "1.2.840.10008.5.1.4.1.1.2"
# A UID root for files made up here (`2.25.` and a number).
UID = "2.25.1"


def element(group, number, vr, value):
    if isinstance(value, str):
        value = value.encode("ascii")
    if len(value) % 2:
        value += b"\0" if vr in ("UI", "OB") else b" "
    head = struct.pack("<HH2s", group, number, vr.encode())
    if vr in ("OB", "OW", "SQ", "UN"):
        return head + struct.pack("<HI", 0, len(value)) + value
    return head + struct.pack("<H", len(value)) + value


def us(group, number, value):
    return element(group, number, "US", struct.pack("<H", value))


def file_of(syntax, elements, pixels):
    meta = element(2, 0x10, "UI", syntax)
    meta = element(2, 0, "UL", struct.pack("<I", len(meta))) + meta
    elements = sorted(elements, key=lambda e: struct.unpack("<HH", e[:4]))
    return b"\0" * 128 + b"DICM" + meta + b"".join(elements) + pixels


def encapsulated(fragments):
    out = struct.pack("<HH2sHI", 0x7FE0, 0x0010, b"OB", 0, 0xFFFFFFFF)
    out += struct.pack("<HHI", 0xFFFE, 0xE000, 0)
    for f in fragments:
        f += b"\0" * (len(f) % 2)
        out += struct.pack("<HHI", 0xFFFE, 0xE000, len(f)) + f
    return out + struct.pack("<HHI", 0xFFFE, 0xE0DD, 0)


def picture(rows, cols, samples, photometric, allocated, stored, signed):
    planar = [us(0x28, 6, 0)] if samples > 1 else []
    return planar + [
        element(8, 0x16, "UI", SECONDARY),
        element(0x10, 0x10, "PN", "Phantom^Not A Patient"),
        us(0x28, 2, samples),
        element(0x28, 4, "CS", photometric),
        us(0x28, 0x10, rows),
        us(0x28, 0x11, cols),
        us(0x28, 0x100, allocated),
        us(0x28, 0x101, stored),
        us(0x28, 0x102, stored - 1),
        us(0x28, 0x103, signed),
    ]


def chest(size, k, slices):
    """One slice, in Hounsfield units."""
    lift = math.sin(math.pi * (k + 1) / (slices + 1))
    out = []
    for y in range(size):
        for x in range(size):
            u, v = (x - size / 2) / (size / 2), (y - size / 2) / (size / 2)
            body = (u / 0.9) ** 2 + (v / 0.7) ** 2
            left = ((u + 0.4) / (0.28 * lift + 0.05)) ** 2 + (v / (0.4 * lift + 0.05)) ** 2
            right = ((u - 0.4) / (0.28 * lift + 0.05)) ** 2 + (v / (0.4 * lift + 0.05)) ** 2
            spine = (u / 0.13) ** 2 + ((v - 0.45) / 0.12) ** 2
            if body > 1:
                hu = -1000
            elif spine < 1:
                hu = 700
            elif left < 1 or right < 1:
                hu = -750 + int(40 * math.sin(x / 3) * math.sin(y / 3))
            elif body > 0.86:
                hu = -100
            else:
                hu = 40
            out.append(hu)
    return out


def phantom():
    size, slices = 192, 6
    raw = bytearray()
    for k in range(slices):
        raw += struct.pack("<%dh" % (size * size), *(hu + 1024 for hu in chest(size, k, slices)))
    elements = picture(size, size, 1, "MONOCHROME2", 16, 16, 1)
    elements = [e for e in elements if e[:4] != struct.pack("<HH", 8, 0x16)]
    elements += [
        element(8, 0x16, "UI", CT),
        element(8, 0x60, "CS", "CT"),
        element(8, 0x20, "DA", "20260101"),
        element(8, 0x70, "LO", "exav"),
        element(8, 0x103E, "LO", "Drawn chest"),
        element(0x10, 0x20, "LO", "PHANTOM"),
        element(0x18, 0x15, "CS", "CHEST"),
        element(0x18, 0x50, "DS", "5"),
        element(0x28, 8, "IS", str(slices)),
        element(0x28, 0x30, "DS", "1.8\\1.8"),
        element(0x28, 0x1050, "DS", "40\\-600"),
        element(0x28, 0x1051, "DS", "400\\1500"),
        element(0x28, 0x1052, "DS", "-1024"),
        element(0x28, 0x1053, "DS", "1"),
        element(0x28, 0x1054, "LO", "HU"),
    ]
    return file_of(EXPLICIT, elements, element(0x7FE0, 0x10, "OW", bytes(raw)))


COLOURS = [(230, 20, 20), (20, 200, 40), (30, 40, 220), (128, 128, 128)]


def blocks():
    """A 16x16 picture of four flat 8x8 blocks."""
    image = Image.new("RGB", (16, 16))
    for i, c in enumerate(COLOURS):
        image.paste(c, (8 * (i % 2), 8 * (i // 2), 8 * (i % 2) + 8, 8 * (i // 2) + 8))
    return image


def jpeg_ybr():
    b = io.BytesIO()
    blocks().save(b, "JPEG", quality=100, subsampling=1)
    stream = b.getvalue()
    # Without the JFIF marker, as most DICOM JPEG: the data set alone says
    # that the components are not RGB.
    assert stream[2:4] == b"\xff\xe0"
    stream = stream[:2] + stream[4 + struct.unpack(">H", stream[4:6])[0]:]
    return file_of(JPEG, picture(16, 16, 3, "YBR_FULL_422", 8, 8, 0), encapsulated([stream]))


def jpeg_rgb():
    """Components stored as RGB, with the Adobe marker that says so."""
    b = io.BytesIO()
    blocks().save(b, "JPEG", quality=100, subsampling=0, keep_rgb=True)
    stream = bytearray(b.getvalue())
    # Components numbered 0 to 2, as GDCM writes them, where Pillow names
    # them R, G and B: a decoder then has the marker alone to go by.
    frame, scan = stream.index(b"\xff\xc0") + 10, stream.index(b"\xff\xda") + 5
    for i in range(3):
        stream[frame + 3 * i] = i
        stream[scan + 2 * i] = i
    return file_of(JPEG, picture(16, 16, 3, "RGB", 8, 8, 0), encapsulated([bytes(stream)]))


def words16():
    """16 values a row, the second half high enough to be negative as signed."""
    return [(i * 997) % 4096 for i in range(16 * 16)]


def j2k_signed_reading():
    """An unsigned stream in a data set that says the values are signed."""
    image = Image.new("I;16", (16, 16))
    image.putdata([(i * 4999) % 65536 for i in range(16 * 16)])
    b = io.BytesIO()
    image.save(b, "JPEG2000", irreversible=False, no_jp2=True)
    return file_of(J2K, picture(16, 16, 1, "MONOCHROME2", 16, 16, 1), encapsulated([b.getvalue()]))


def lossless_jpeg(width, height, values, precision):
    """T.81 process 14, predictor 1: one Huffman table with a code of 5 bits
    for each of the 17 difference categories."""
    out = bytearray(b"\xff\xd8")
    out += b"\xff\xc3" + struct.pack(">HBHHB", 11, precision, height, width, 1) + b"\x01\x11\x00"
    counts = [0] * 16
    counts[4] = 17
    out += b"\xff\xc4" + struct.pack(">HB", 2 + 1 + 16 + 17, 0) + bytes(counts) + bytes(range(17))
    out += b"\xff\xda" + struct.pack(">HB", 8, 1) + b"\x01\x00\x01\x00\x00"
    bits, n = 0, 0
    entropy = bytearray()

    def put(value, length):
        nonlocal bits, n
        bits = bits << length | value
        n += length
        while n >= 8:
            byte = bits >> (n - 8) & 0xFF
            entropy.append(byte)
            if byte == 0xFF:
                entropy.append(0)
            n -= 8

    for y in range(height):
        for x in range(width):
            if x:
                predicted = values[y * width + x - 1]
            elif y:
                predicted = values[(y - 1) * width]
            else:
                predicted = 1 << (precision - 1)
            d = (values[y * width + x] - predicted) & 0xFFFF
            if d > 32768:
                d -= 65536
            category = abs(d).bit_length()
            put(category, 5)
            if 0 < category < 16:
                put((d if d >= 0 else d + (1 << category) - 1) & ((1 << category) - 1), category)
    if n:
        put((1 << (8 - n)) - 1, 8 - n)
    return bytes(out + entropy + b"\xff\xd9")


def lossless():
    stream = lossless_jpeg(16, 16, words16(), 12)
    return file_of(LOSSLESS, picture(16, 16, 1, "MONOCHROME2", 16, 12, 0), encapsulated([stream]))


def write(folder, name, data):
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, name), "wb") as f:
        f.write(data)
    print(name, len(data))


write(OUT, "phantom-ct.dcm", phantom())
write(TESTS, "jpeg-ybr.dcm", jpeg_ybr())
write(TESTS, "jpeg-rgb.dcm", jpeg_rgb())
write(TESTS, "j2k-signed.dcm", j2k_signed_reading())
write(TESTS, "lossless.dcm", lossless())

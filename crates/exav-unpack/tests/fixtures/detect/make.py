#!/usr/bin/env python3
"""Writes the files of this directory that no tool here makes (see README.md).

    python3 -I make.py <output directory>
"""
import io
import json
import pickle
import struct
import sys
import zipfile
import zlib
from pathlib import Path


def tnef():
    """A TNEF stream (MS-OXTNEF): signature, key, and two message attributes."""
    out = struct.pack("<IH", 0x223E9F78, 0x1234)
    for attr_id, data in [(0x00089006, b"\x00\x00\x01\x00"), (0x00018004, b"test\0")]:
        out += struct.pack("<BII", 1, attr_id, len(data)) + data
        out += struct.pack("<H", sum(data) & 0xFFFF)
    return out


def stuffit():
    """The 22-byte header of a classic StuffIt archive with no entry."""
    return b"SIT!" + struct.pack(">HI", 0, 22) + b"rLau" + b"\x01" + bytes(7)


def cryptff():
    """The magic, 8 bytes the decoding ignores, and a text with every bit flipped."""
    magic = bytes([0xB6, 0xB9, 0xAC, 0xAE, 0xFE, 0xFF, 0xFF, 0xFF])
    return magic + bytes(8) + bytes(b ^ 0xFF for b in b"hello\n")


def ishield_msi():
    """A stub, the installer header of 2009 to 2011, and the record of one file
    coded as the installer does (a key made from its name, then inflated)."""
    name, mix = "Setup.ini", [0x13, 0x35, 0x86, 0x07]
    key = [ord(c) ^ mix[i % 4] for i, c in enumerate(name)]
    inflated = zlib.compress(b"[Startup]\r\n", 9)
    body = bytearray()
    for i, b in enumerate(inflated):
        x = key[(i % 1024) % len(key)] ^ (~b & 0xFF)
        body.append(((x << 4) | (x >> 4)) & 0xFF)
    body = bytes(body)
    record = bytearray(312)
    record[: len(name)] = name.encode()
    record[260:264] = struct.pack("<I", 6)
    record[268:272] = struct.pack("<I", len(body))
    record[280] = 1
    out = bytearray(b"MZ")
    out += b"\x90" * (0x1000 - len(out))
    out += b"InstallShield\0" + struct.pack("<H", 1)
    out += bytes(0x1000 + 46 - len(out))
    return bytes(out + record + body)


def autoit():
    """The script GUID, the marker of a compiled script, and bytes that are no record."""
    guid = bytes.fromhex("a3484bbe986c4aa9994c530a86d6487d")
    return guid + b"AU3!EA06" + bytes(range(64))


def safetensors():
    """The format's layout: the length of a JSON header, the header, the data."""
    header = json.dumps(
        {"w": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]}}, separators=(",", ":")
    ).encode()
    return struct.pack("<Q", len(header)) + header + bytes(8)


def screnc():
    """An encoded script (a `.vbe`): `Set s = CreateObject("WScript.Shell")`,
    `s.Run "calc.exe"` and an `eval`, as the published table encodes them."""
    return (
        b'#@~^AAAAAA==j\x7fY~kP{PZM+mO+}4%+1YcEq?mMrwDR?4nsVr#@#@&dR];\tPEmmsmc+anr@#@&n-mVcJ8Q8Jb@#@&BBBBBB==^#~@'
    )


def masked(data):
    """The bytes XORed with 0x5A, as the fixtures a scanner reacts to are kept."""
    return bytes(b ^ 0x5A for b in data)


def pickled():
    return pickle.dumps({"w": [1.0, 2.0]}, protocol=2)


def threemf():
    """A 3MF package: the three parts the specification requires, one triangle."""
    types = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="model" ContentType="application/vnd.ms-package.3dmanufacturing-3dmodel+xml"/>'
        "</Types>"
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Target="/3D/3dmodel.model" Id="rel0" '
        'Type="http://schemas.microsoft.com/3dmanufacturing/2013/01/3dmodel"/>'
        "</Relationships>"
    )
    model = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<model unit="millimeter" xml:lang="en-US" xmlns="http://schemas.microsoft.com/3dmanufacturing/core/2015/02">'
        '<resources><object id="1" type="model"><mesh><vertices>'
        '<vertex x="0" y="0" z="0"/><vertex x="10" y="0" z="0"/><vertex x="0" y="10" z="0"/>'
        '</vertices><triangles><triangle v1="0" v2="1" v3="2"/></triangles></mesh></object></resources>'
        '<build><item objectid="1"/></build></model>'
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in [("[Content_Types].xml", types), ("_rels/.rels", rels), ("3D/3dmodel.model", model)]:
            z.writestr(zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0)), text, zipfile.ZIP_DEFLATED)
    return buf.getvalue()


def fat(slices):
    """A Mach-O universal binary of `slices` (cputype, cpusubtype, bytes)."""
    align = 4
    out = struct.pack(">II", 0xCAFEBABE, len(slices))
    offset = 8 + 20 * len(slices)
    body = b""
    for cpu, sub, data in slices:
        pad = -(offset + len(body)) % (1 << align)
        body += bytes(pad)
        out += struct.pack(">IIIII", cpu, sub, offset + len(body), len(data), align)
        body += data
    return out + bytes(offset - len(out)) + body


FILES = {
    "tiny.tnef": tnef,
    "tiny.sit": stuffit,
    "tiny.cryptff": cryptff,
    "ishield_msi.exe": ishield_msi,
    "autoit_script.bin": autoit,
    "tiny.safetensors": safetensors,
    "tiny.pkl": pickled,
    "tiny.3mf": threemf,
    "tiny.vbe.xor": lambda: masked(screnc()),
}

if __name__ == "__main__":
    out = Path(sys.argv[1])
    for name, make in FILES.items():
        (out / name).write_bytes(make())
    # The two slices of the universal binary are the objects of README.md.
    objects = [(0x01000007, 3, out / "x86_64.o"), (0x0100000C, 0, out / "arm64.o")]
    if all(p.exists() for _, _, p in objects):
        (out / "tiny.fat").write_bytes(fat([(c, s, p.read_bytes()) for c, s, p in objects]))

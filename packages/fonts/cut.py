#!/usr/bin/env python3
"""Makes the font files of @exav/fonts (`fonts`) or of @exav/fonts-cjk
(`fonts-cjk`) that are not in the repository, and writes its fonts.json.

The sources are pinned by commit in this file and checked against their
sha256. From an empty directory, for each package:

    python3 cut.py fonts --urls | xargs -n 1 curl -fsSLO
    python3 cut.py fonts . PACKAGE_DIR

Needs fontTools 4.57 and brotli. Each CJK font becomes two WOFF2 files: the
common characters, and the rest. Each font of another script, of symbols, of
mathematics or of emoji becomes one WOFF2 file of the whole font, the emoji
one at weight 400. Exav Sans C and Caladea, which `exav-render` builds in, are in
the repository beside this file: they are checked and listed, not made.
"""

import hashlib
import json
import os
import shutil
import struct
import sys

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer

CJK = "https://raw.githubusercontent.com/notofonts/noto-cjk/f8d157532fbfaeda587e826d4cd5b21a49186f7c"
NOTO = "https://raw.githubusercontent.com/notofonts/notofonts.github.io/08a5a5754f1c3f50860e46818dcc46c8f0878099/fonts"
GOOGLE = "https://raw.githubusercontent.com/google/fonts/d50d12f162efc7bde4ce60f64b03949c56c9f317/ofl"

SOURCES = {
    "NotoSansSC": "faa6c9df652116dde789d351359f3d7e5d2285a2b2a1f04a2d7244df706d5ea9",
    "NotoSerifSC": "e8f396decc1f0963a016a989c3d8852e863d1350996f573860a80767c83a1cd3",
    "NotoSansTC": "5bab0cb3c1cf89dde07c4a95a4054b195afbcfe784d69d75c340780712237537",
    "NotoSerifTC": "63515eb0622d589a2f4062e8757c598b3da3bffd053f69abd181c210158ef10c",
    "NotoSansJP": "dff723ba59d57d136764a04b9b2d03205544f7cd785a711442d6d2d085ac5073",
    "NotoSerifJP": "2c9a12dbd4f2408c4610c7ee84a108b62d7236c3775baed618c64d9cb44b2f04",
    "NotoSansKR": "69975a0ac8472717870aefeab0a4d52739308d90856b9955313b2ad5e0148d68",
    "NotoSerifKR": "5ea012e15cb7eacc1f680aee1703f3b164791b1443ea3e52b65080cca5d179cf",
}
# The codec whose characters are the common han ones, and the language tags.
LANGUAGES = {
    "SC": ("gb2312", ["zh-Hans"]),
    "TC": ("big5", ["zh-Hant"]),
    "JP": ("shift_jis", ["ja"]),
    "KR": (None, ["ko"]),
}

# The blocks a font of a script is fetched for, by ISO 15924 code.
BLOCKS = {
    "Arab": [(0x600, 0x6FF), (0x750, 0x77F), (0x870, 0x8FF), (0xFB50, 0xFDFF), (0xFE70, 0xFEFF)],
    "Thai": [(0xE00, 0xE7F)],
    "Laoo": [(0xE80, 0xEFF)],
    "Khmr": [(0x1780, 0x17FF), (0x19E0, 0x19FF)],
    "Mymr": [(0x1000, 0x109F), (0xA9E0, 0xA9FF), (0xAA60, 0xAA7F)],
    "Deva": [(0x900, 0x97F), (0x1CD0, 0x1CFF), (0xA8E0, 0xA8FF)],
    "Beng": [(0x980, 0x9FF)],
    "Taml": [(0xB80, 0xBFF), (0x11FC0, 0x11FFF)],
    "Telu": [(0xC00, 0xC7F)],
    "Gujr": [(0xA80, 0xAFF)],
    "Guru": [(0xA00, 0xA7F)],
    "Knda": [(0xC80, 0xCFF)],
    "Mlym": [(0xD00, 0xD7F)],
    "Sinh": [(0xD80, 0xDFF)],
    "Armn": [(0x530, 0x58F), (0xFB13, 0xFB17)],
    "Geor": [(0x10A0, 0x10FF), (0x1C90, 0x1CBF), (0x2D00, 0x2D2F)],
    "Ethi": [(0x1200, 0x139F), (0x2D80, 0x2DDF), (0xAB00, 0xAB2F)],
    "Tibt": [(0xF00, 0xFFF)],
}
# Symbols, mathematics and emoji: whatever the font has above the general
# punctuation and outside the CJK blocks.
SYMBOLS = [(0x2070, 0x2E7F), (0xA000, 0xF8FF), (0x10000, 0x1FFFF)]
BLOCKS |= {"Zmth": SYMBOLS, "Zsym": SYMBOLS, "Zsye": SYMBOLS}


def noto(stem, family, script, sha256, weight=400):
    name = f"{stem}-{'Bold' if weight == 700 else 'Regular'}"
    url = f"{NOTO}/{stem}/unhinted/ttf/{name}.ttf"
    return (url, sha256, f"{name}.woff2", family, weight, script)


# URL, sha256, file made, family, weight, script. Of two fonts with a
# character, the first listed is tried first.
FALLBACKS = [
    noto("NotoSansArabic", "Noto Sans Arabic", "Arab", "bd86ca02f087d7f3c3788ba458fb6b73744c7639ed276b8d870dba6def6c40d0"),
    noto("NotoSansArabic", "Noto Sans Arabic", "Arab", "f4cb79f842a07d1bcf597879574358fb7010f73761396d1d0f2445dfedb4d2ca", 700),
    noto("NotoSansThai", "Noto Sans Thai", "Thai", "d4303fe9c63ebb72759ca8b6d2040c8ae81689f7d08d7b91c656154382b49313"),
    noto("NotoSansThai", "Noto Sans Thai", "Thai", "5227602d7f9108252cfb7d75d6f7b2a26bdb2fc2fa89a702f9063758fb2f86c7", 700),
    noto("NotoSansDevanagari", "Noto Sans Devanagari", "Deva", "9c7d935139ea6a1e6ad9dbac4f6d27ece1e04bca8123c8888d00a0f9df4724cd"),
    noto("NotoSansDevanagari", "Noto Sans Devanagari", "Deva", "ff2f76a23aad41e0608c2d7dbc4bacd247ff3bec78f0ec2a8fb106b561636e58", 700),
    noto("NotoSansBengali", "Noto Sans Bengali", "Beng", "5dceda02816fece18ea6796f474f5d3170f1d862f21b1e809cdc94b1caa4b6ec"),
    noto("NotoSansTamil", "Noto Sans Tamil", "Taml", "6634d9cc97a726e670df41281dd32b167a6b9b71f2036e19671ff08fdde0c292"),
    noto("NotoSansTelugu", "Noto Sans Telugu", "Telu", "dcb86a5da09365a2d73d725e429403dca988e6d50c1b1d564579a25dbc18bd29"),
    noto("NotoSansGujarati", "Noto Sans Gujarati", "Gujr", "18727143b8eadade0a59dca80959ef784bf8d55e07285d1b4096594dbf829f0a"),
    noto("NotoSansGurmukhi", "Noto Sans Gurmukhi", "Guru", "2454c944fda799d2861f11c03e492c453e33083dd1e8d99bd6baac8de71ad0f0"),
    noto("NotoSansKannada", "Noto Sans Kannada", "Knda", "2870274619c2a4abe5d6b11fcb7c4a372eba765b6b7881d459b0eb0a609a68eb"),
    noto("NotoSansMalayalam", "Noto Sans Malayalam", "Mlym", "cc39bb1f7d63b582a2aec1abf2469a43b805a3523a27e0a0eee8cd32702541d5"),
    noto("NotoSansSinhala", "Noto Sans Sinhala", "Sinh", "46d5b54952a624e6e3981e0968aecc5464f3b1081131dd7a1fcd42fbf7966471"),
    noto("NotoSansLao", "Noto Sans Lao", "Laoo", "d3976b0ac08702c54999ff42eae295d1597fd73b44e0c57d7f4917524e18afbe"),
    noto("NotoSansKhmer", "Noto Sans Khmer", "Khmr", "60c10dbfae33a44f1897cd939789bd173aedb7c7dc0a9af389a737e33cb7e548"),
    noto("NotoSansMyanmar", "Noto Sans Myanmar", "Mymr", "f4be6ef43871516d8347c5217a2033991b8ecda2dd1200007c2fb431a66d64db"),
    noto("NotoSansArmenian", "Noto Sans Armenian", "Armn", "73bde9f3c63aa5ed39236e8a2837224605210a98b54d65724676c0119fcaa24c"),
    noto("NotoSansGeorgian", "Noto Sans Georgian", "Geor", "f4b229b126859725b75031dd8c051335d20c85e4eb6d525af28f3e83e471baa4"),
    noto("NotoSansEthiopic", "Noto Sans Ethiopic", "Ethi", "86b9c07c049e68438388d00a34033fa28cabeef91b26e1bbed67512d360166d4"),
    noto("NotoSerifTibetan", "Noto Serif Tibetan", "Tibt", "7292b2c76cf5c9b81e5362d88e0cb0a16b9d92827f86f945203014b049fd2fc5"),
    (
        f"{GOOGLE}/stixtwomath/STIXTwoMath-Regular.ttf",
        "562551b15b836e6e01d1b7350909baf3c8c8d83260c1190fbf4544333e6936de",
        "STIXTwoMath-Regular.woff2",
        "STIX Two Math",
        400,
        "Zmth",
    ),
    noto("NotoSansSymbols", "Noto Sans Symbols", "Zsym", "6eea9cb4cd39269ea9f95ba5c2735f80ae74049dfc9e1a7c932a5cfc8f0c3030"),
    (
        f"{GOOGLE}/notoemoji/NotoEmoji%5Bwght%5D.ttf",
        "de6c18832938afc99caf132b39d6a30a19bac7f2e812e28db2535b4608d27551",
        "NotoEmoji-Regular.woff2",
        "Noto Emoji",
        400,
        "Zsye",
    ),
    noto("NotoSansSymbols2", "Noto Sans Symbols 2", "Zsym", "c4a0a80f0041ce4be81e2478faad22776d23edb98ae3f0d19bd37044820ecf9d"),
]

# The files in the repository: file, family, weight, style, sha256, and the
# families whose widths they have. Exav Sans C is Carlito 1.104 (GOOGLE,
# ofl/carlito) as WOFF2 with other names in name records 1, 3, 4, 6 and 10:
# "Carlito" is a Reserved Font Name. Caladea is the upstream TTF as WOFF2.
CARRIED = [
    (f"{stem}-{suffix}.woff2", family, weight, style, sha256, stands_for)
    for stem, family, stands_for, faces in (
        (
            "ExavSansC",
            "Exav Sans C",
            ["Calibri", "Calibri Light", "Carlito"],
            (
                "4fdadac5da93c5da9f16d7ba14fed2543172ec3f248d4437ed7c13ddd7e21bc8",
                "97ba596af1ab927e5c1546c30e45644f0ad025add498899b4aba5778c199da04",
                "a5b1f052c60706bb65c488b9ef6bcf5aed3a2f8231c4def19170db1f1eaf7631",
                "ed7776e017aae818b91ce8de6259e0a7a7f301e604f049a75bda2721a3495adf",
            ),
        ),
        (
            "Caladea",
            "Caladea",
            ["Cambria"],
            (
                "ff87986b38cf673033b9f2e5767e186580ebbdac8a8631fdd6a159a380f6d568",
                "19c917451b974c27ff8dd95ec45b898064632f2dfe90c2823a06e71bd81d1571",
                "93288b02286710f775182c4f787fdd8da3142b9171b59d3d20eecfbac99ecfc5",
                "2907e7c21f11f1c6782e31329276d80d52e0dd2262126402bf4f032b1b897f02",
            ),
        ),
    )
    for (suffix, weight, style), sha256 in zip(
        (
            ("Regular", 400, "normal"),
            ("Bold", 700, "normal"),
            ("Italic", 400, "italic"),
            ("BoldItalic", 700, "italic"),
        ),
        faces,
    )
]


def han(c):
    return 0x3400 <= c <= 0x9FFF or 0xF900 <= c <= 0xFAFF or c >= 0x20000


def common(language, c):
    """GB 2312, Big5 level 1, JIS X 0208, or for Korean no han at all; every
    character that is neither han nor hangul; all hangul syllables."""
    if language == "KR":
        return not han(c)
    if not (han(c) or 0xAC00 <= c <= 0xD7AF):
        return True
    try:
        coded = chr(c).encode(LANGUAGES[language][0])
    except UnicodeEncodeError:
        return False
    # Big5 level 1 ends before 0xC9.
    return language != "TC" or coded[0] < 0xC9


def cjk_urls():
    for language in LANGUAGES:
        for style in ("Sans", "Serif"):
            yield f"{CJK}/{style}/SubsetOTF/{language}/Noto{style}{language}-Regular.otf"


def checked(path, sha256):
    with open(path, "rb") as f:
        data = f.read()
    if hashlib.sha256(data).hexdigest() != sha256:
        sys.exit(f"{path}: not the file of the commit")
    return data


def ranges(characters, blocks):
    """The characters of `blocks` among `characters`, as [first, last] pairs."""
    found = []
    for c in sorted(characters):
        if not any(first <= c <= last for first, last in blocks):
            continue
        if found and found[-1][1] == c - 1:
            found[-1][1] = c
        else:
            found.append([c, c])
    return found


def entry(path, family, weight, style, scripts, **more):
    with open(path, "rb") as f:
        data = f.read()
    # A WOFF2 header gives the size of the font it holds.
    unpacked = struct.unpack(">I", data[16:20])[0] if data[:4] == b"wOF2" else len(data)
    name = os.path.basename(path)
    print(f"{name}\t{len(data)} bytes\t{unpacked} unpacked")
    return {
        "file": name,
        "family": family,
        "style": style,
        "weight": weight,
        "scripts": scripts,
        "aliases": [name.rsplit(".", 1)[0].removesuffix("-common").removesuffix("-rest")],
        **more,
        "size": len(data),
        "unpacked": unpacked,
        "sha256": hashlib.sha256(data).hexdigest(),
        "licence": "OFL-1.1",
    }


def cjk(source, out):
    options = subset.Options()
    options.layout_features = ["*"]
    options.name_IDs = ["*"]
    options.flavor = "woff2"
    for language, (_, scripts) in LANGUAGES.items():
        for style in ("Sans", "Serif"):
            stem = f"Noto{style}{language}"
            path = os.path.join(source, f"{stem}-Regular.otf")
            checked(path, SOURCES[stem])
            cmap = subset.load_font(path, options).getBestCmap()
            first = {c for c in cmap if common(language, c)}
            for part, chosen in (("common", first), ("rest", set(cmap) - first)):
                font = subset.load_font(path, options)
                cutter = subset.Subsetter(options)
                cutter.populate(unicodes=chosen)
                cutter.subset(font)
                target = os.path.join(out, f"{stem}-Regular-{part}.woff2")
                subset.save_font(font, target, options)
                yield entry(target, f"Noto {style} {language}", 400, "normal", scripts)


def fallbacks(source, out):
    for url, sha256, name, family, weight, script in FALLBACKS:
        path = os.path.join(source, url.rsplit("/", 1)[1])
        checked(path, sha256)
        font = TTFont(path, recalcTimestamp=False)
        if "fvar" in font:
            font = instancer.instantiateVariableFont(font, {"wght": weight})
        cmap = font.getBestCmap()
        font.flavor = "woff2"
        target = os.path.join(out, name)
        font.save(target)
        yield entry(target, family, weight, "normal", [script], ranges=ranges(cmap, BLOCKS[script]))


def carried(out):
    here = os.path.dirname(os.path.abspath(__file__))
    for name, family, weight, style, sha256, stands_for in CARRIED:
        path = os.path.join(here, name)
        checked(path, sha256)
        target = os.path.join(out, name)
        if not os.path.exists(target) or not os.path.samefile(path, target):
            shutil.copyfile(path, target)
        yield entry(target, family, weight, style, ["Latn", "Grek", "Cyrl"], standsFor=stands_for)


# What each package is made from, and how.
PACKAGES = {
    "fonts": (
        lambda: (url for url, *_ in FALLBACKS),
        lambda source, out: [*carried(out), *fallbacks(source, out)],
    ),
    "fonts-cjk": (cjk_urls, lambda source, out: list(cjk(source, out))),
}


def main():
    package, *rest = sys.argv[1:] or [None]
    if package not in PACKAGES or (rest != ["--urls"] and len(rest) != 2):
        sys.exit("usage: cut.py fonts|fonts-cjk --urls | SOURCES PACKAGE_DIR")
    urls, make = PACKAGES[package]
    if rest == ["--urls"]:
        print("\n".join(urls()))
        return
    source, out = rest
    os.makedirs(out, exist_ok=True)
    fonts = make(source, out)
    with open(os.path.join(out, "fonts.json"), "w", encoding="utf-8") as f:
        # One font a line.
        lines = ",\n".join(f" {json.dumps(font, separators=(',', ':'))}" for font in fonts)
        f.write(f'{{"fonts": [\n{lines}\n]}}\n')
    print(f"total\t{sum(f['size'] for f in fonts)} bytes")


if __name__ == "__main__":
    main()

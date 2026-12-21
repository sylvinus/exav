#!/bin/sh
# Rebuild crates/exav-unpack/tests/fixtures/upx_pe from mini.c.
#
#   UPX_BIN=/path/to/upx scripts/build-upx-pe-fixtures.sh
#
# Needs mingw-w64 (gcc-mingw-w64-x86-64 and gcc-mingw-w64-i686) and a UPX 5.x
# release binary. The fixtures in the repository were packed with UPX 5.3.1.
#
#   fixed32.exe, fixed64.exe             the originals, built without relocations
#   lzma_nofilter_{32,64}.exe            packed with LZMA, no filter: the unpacked
#                                        code is the original's, byte for byte
#   lzma_{32,64}.exe, nrv2b_{32,64}.exe  the program with relocations, packed
#                                        with the default filter, once per method
set -eu

here=$(cd "$(dirname "$0")" && pwd)
dir="$here/../crates/exav-unpack/tests/fixtures/upx_pe"
upx=${UPX_BIN:?set UPX_BIN to a UPX 5.x binary}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

build() { # arch gcc entry out [extra ld flags]
    arch=$1 cc=$2 entry=$3 out=$4
    shift 4
    "$cc" -O1 -s -nostdlib -ffreestanding -Wl,--no-insert-timestamp \
        -Wl,-e,"$entry" "$@" -o "$out" "$dir/mini.c" -lkernel32 -luser32
}

build 32 i686-w64-mingw32-gcc _start "$work/mini32.exe"
build 64 x86_64-w64-mingw32-gcc start "$work/mini64.exe"
build 32 i686-w64-mingw32-gcc _start "$dir/fixed32.exe" -Wl,--disable-reloc-section -Wl,--disable-dynamicbase
build 64 x86_64-w64-mingw32-gcc start "$dir/fixed64.exe" -Wl,--disable-reloc-section -Wl,--disable-dynamicbase -Wl,--disable-high-entropy-va

for n in 32 64; do
    "$upx" -qq --lzma --no-filter -o "$dir/lzma_nofilter_$n.exe" "$dir/fixed$n.exe"
    "$upx" -qq --lzma -o "$dir/lzma_$n.exe" "$work/mini$n.exe"
    "$upx" -qq --nrv2b -o "$dir/nrv2b_$n.exe" "$work/mini$n.exe"
done
ls -l "$dir"

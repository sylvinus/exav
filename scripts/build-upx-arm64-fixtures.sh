#!/bin/sh
# Rebuild crates/exav-unpack/tests/fixtures/upx_arm64 from mini.c.
#
#   UPX_BIN=/path/to/upx scripts/build-upx-arm64-fixtures.sh
#
# Needs an AArch64 gcc (native, or CC=aarch64-linux-gnu-gcc) and a UPX 5.x
# release binary. The fixtures in the repository were packed with UPX 5.3.1.
#
#   mini.elf    the original
#   lzma.upx    packed with LZMA
#   nrv2b.upx   packed with NRV2B
#
# Both packed files hold the code's branches in the packer's AArch64 filter, and
# their blocks in two chains with the loader between them.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
dir="$here/../crates/exav-unpack/tests/fixtures/upx_arm64"
upx=${UPX_BIN:?set UPX_BIN to a UPX 5.x binary}

"${CC:-gcc}" -O1 -s -nostdlib -static -ffreestanding -fno-asynchronous-unwind-tables \
    -Wl,-e,_start -Wl,--build-id=none -o "$dir/mini.elf" "$dir/mini.c"
"$upx" -qq --lzma -o "$dir/lzma.upx" "$dir/mini.elf"
"$upx" -qq --nrv2b -o "$dir/nrv2b.upx" "$dir/mini.elf"
ls -l "$dir"

# UPX AArch64 fixtures

`mini.c` is a small freestanding AArch64 Linux program.
`scripts/build-upx-arm64-fixtures.sh` builds it and packs it with UPX 5.3.1.

| file | what it is |
|---|---|
| `mini.elf` | the program |
| `lzma.upx`, `nrv2b.upx` | the program packed with `--lzma` and `--nrv2b` |

The packed files contain UPX's decompression stub. UPX's licence exception
allows a packed program, stub included, to be distributed under the program's
own terms. The program is exav's own test code.

`../upx_arm64_expected.bin` is what `upx -d` (5.3.1) writes for
`../upx_nrv2d.upx`, `../upx_nrv2e.upx` and `../upx_lzma.upx`, which pack the
same program.

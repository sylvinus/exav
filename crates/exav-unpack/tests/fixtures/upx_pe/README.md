# UPX PE fixtures

`mini.c` is a small freestanding Windows program. `scripts/build-upx-pe-fixtures.sh`
builds it for 32 and 64-bit with mingw-w64 and packs it with UPX 5.3.1.

| file | what it is |
|---|---|
| `fixed32.exe`, `fixed64.exe` | the program, linked without relocations |
| `lzma_nofilter_32.exe`, `lzma_nofilter_64.exe` | those, packed with `--lzma --no-filter` |
| `lzma_32.exe`, `lzma_64.exe` | the program with relocations, packed with `--lzma` |
| `nrv2b_32.exe`, `nrv2b_64.exe` | the same, packed with `--nrv2b` |

The packed files contain UPX's decompression stub. UPX's licence exception
allows a packed program, stub included, to be distributed under the program's
own terms. The program is exav's own test code.

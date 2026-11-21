# Files for the detector

One small file of each format the detector (`exav_unpack::detect` and the walk's
typing) tells by its bytes, so that `the_detector_reads_the_places_the_registry_names`
(exav-core, suite `format_registry`) can move the file around in a long object and
check that it is found where `formats/registry.json` says and nowhere else.

`make.py` writes the files no tool here makes (`python3 -I make.py <dir>`); the
others are made as the table says. Files a scanner reacts to are XOR-masked
(`.xor`, see the README one level up).

| file | what it is and how it was made |
|---|---|
| `tiny.lzh` | LHA level 2 archive, `-lh5-`, of 20 lines of `exav test line`; `lha a` (jlha) |
| `tiny.tx_` | SZDD of the same text; `mscompress` |
| `tiny.lrz` | lrzip of the text `hello`; `lrzip` |
| `tiny.class` | Java class of `public class Tiny {}`; `javac` of OpenJDK 21 |
| `tiny.macho` | Mach-O object (arm64) of a one-line C function; `clang -target arm64-apple-macos11 -c` |
| `tiny.fat` | universal binary of that object and the x86_64 one; `make.py` |
| `vmp0.exe` | a PE built with mingw-w64 (`-nostdlib`, one infinite loop) whose `.text` is renamed `.vmp0` with `objcopy --rename-section`: the name of a packer's section, no packed code |
| `tiny.pkl`, `tiny.safetensors` | a pickle (protocol 2) of `{"w": [1.0, 2.0]}`, and a safetensors file of the same tensor; `make.py` |
| `tiny.tnef` | TNEF stream with a version and a subject attribute, written from MS-OXTNEF; `make.py`; `tnef` reads it |
| `tiny.sit` | the 22-byte header of a classic StuffIt archive with no entry; `make.py` |
| `tiny.cryptff` | the 16-byte CryptFF header and a text with every bit flipped; `make.py` |
| `ishield_msi.exe` | a stub, the InstallShield 2009 to 2011 header and one file record, as the reader lays them out; `make.py` |
| `autoit_script.bin` | the script GUID and the `AU3!EA06` marker of a compiled AutoIt script, with no record; `make.py`. Put behind a PE by the test |
| `tiny.vbe.xor` | an encoded script (`#@~^`), the vector of `formats/screnc.rs`; `make.py` |
| `tiny.3mf` | 3MF package with one triangle; `make.py` |
| `tiny.eml`, `tiny.md` | a three-line mail and a short Markdown text, written by hand |
| `tiny.ace` | `license1.ace` of unarc-rs (MIT OR Apache-2.0), see NOTICE |
| `tiny.xdp` | `testXDP.xdp` of Apache Tika (Apache-2.0), see NOTICE |
| `layout.pages` | `testPagesLayout.pages` of Apache Tika (Apache-2.0), see NOTICE |
| `notes.one` | `test-tika-4303-Chinese-notes.one` of Apache Tika (Apache-2.0), see NOTICE |
| `sample2000.pub` | `Sample2000.pub` of Apache POI (Apache-2.0), see NOTICE |

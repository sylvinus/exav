# zune-jpeg in exav-unpack

A copy of zune-jpeg 0.5.19 (SHA-256 of the `.crate`
`e39092388c778273591853da532df6a144145767ed5e4f7ab7c909e1bd59ca15`), edited
in place. It is the JPEG decoder of exav: the `DCTDecode` streams of a PDF, the
pictures exav-render shows, the frames of DICOM, and the pixels exav-imagehash
hashes. Everything outside this folder goes through `crate::jpeg`. It is built
with the `jpeg` feature. Its options, colour spaces and byte reader are those of
the crate `zune-core`. JPEG inside TIFF is not read here: zune-jpeg 0.4.21, the
version libclamav links, reads it.

Licence: MIT, Apache-2.0 or Zlib, at the user's choice (`LICENSE-*`).

Upstream is followed by hand. To take a newer version, compare it with 0.5.19
and bring the changes in by the list below.

## What differs from upstream

Left out

- The SIMD code (`x86`, `neon`, `portable_simd`) and with it all `unsafe`. The
  fused paths of `mcu.rs` that only the SIMD builds take are gone too.
- Lossless JPEG (SOF3 and SOF11), refused as unsupported. exav-render reads SOF3
  with its own `formats::ljpeg`.
- The features: `std` and `scaled` are always on, `log` is off.
- The tests that need pictures the crate does not ship.

Added

- `Rounding` (`fingerprint.rs`). `Libjpeg`, the default, is 0.5.19. With
  `Fingerprint` the decoder gives the pixels of 0.5.15, which the picture
  hashes in ClamAV's databases match:
  - the inverse DCT, the upsampling and the colour conversion of 0.5.15;
  - no edge replication, no smoothing of a progressive file that stops early,
    and no special case for components up to two samples wide;
  - damaged data as 0.5.8 reads it, the version libclamav links: a bad code or a
    marker that has no place in the scan ends the picture, the MCUs after the
    end of the data or an early end marker are decoded from zeros, and what is
    missing is grey (128), except that a block no separate scan has given is 0
    (`mcu/fingerprint.rs`);
  - where a component has more columns than the ones listed before it, the
    wrong width both versions take for those, when all components are in one scan.
  It refuses what 0.5.8 refuses or panics on, as far as that is known: arithmetic
  coding, a horizontal factor of 3, and that wrong width where a component is
  upsampled in both directions. Such a picture is hashed as `Libjpeg` decodes it
  (`image::decode` of exav-render).
- Horizontal sampling factor 3, where every factor divides the largest one. The
  samples are repeated, as djpeg does.
- `JpegDecoder::coefficient_bytes`, for the callers' memory limits.

Changed

- The coefficients of separate scans are kept in 16 bits, not 32.
- Arithmetic decoding (`bitstream_arith.rs`) is written anew after upstream's:
  the end of the data and a bad code are handled as libjpeg does, where upstream
  gives an error, and a scan that goes on from made-up zeros is given up.
- The MCU loops are compiled once: `BitStream` is an enum of the Huffman and the
  arithmetic decoder, chosen once per block, where upstream has a trait and
  compiles the loops for each. Whether a scan has all components, and whether it
  is subsampled, are values, not const parameters.
- The flat loop over the blocks of an MCU (`decode_mcu_run`) also serves files with
  restart intervals and `Fingerprint`.
- A picture of height 0 is refused, as in 0.5.15: upstream takes the height
  from a DNL marker after the scan.
- A frame marker of a kind that is not decoded, met inside the scan, ends the
  picture there, as any unknown marker does. Upstream refuses the file.
- A damaged segment after the last scan is passed over, and one between separate
  scans ends the picture with the scans before it. Upstream refuses the file.

Not the same as libclamav's decoder with `Fingerprint`

- Baseline files with a scan for each component are decoded right: 0.5.8 draws
  them flat, and 0.5.15 puts the blocks of 2x2 sampling in the wrong place.
- Two components are refused where 0.5.8 gives a mangled RGB picture.

//! What reads an object: the one typer, for every consumer of the walk.
//!
//! [`Typing`] decides from the bytes of an object which reader opens it, if
//! any. The consumers differ in few things, given as its fields: whether a
//! message is read as one ([`Typing::messages`]), whether uncompressed Flash is
//! ([`Typing::flash`]), whether it keeps to what ClamAV opens
//! ([`Typing::clamav`]), whether an executable's appended archive is read
//! ([`Typing::sfx`]). What a consumer has already read of the object
//! (a scan reads each object once for everything it asks of it) is handed over
//! through [`Observed`]; [`Typing`] used as a [`Typer`] reads for itself.

use std::borrow::Cow;

use super::engine::{Node, Typed, Typer, packer_not_checked};
use crate::source::ByteSource;
use crate::{Executable, Format};

/// How much of an object's start the typer looks at to tell a message.
const HEAD: usize = 64 * 1024;

/// The formats that have no type of their own for the scanner and are read
/// from their magic: disk images, `compress`, LZMA-alone, RPM, DXF and DWG
/// drawings, deflated DICOM files, and the pictures (JPEG, TIFF, camera RAW),
/// whose type the signature databases give. In `--clamav-compat` only DMG is,
/// as ClamAV opens it.
pub const MAGIC_DISPATCH_ONLY: &[Format] = &[
    Format::Dicom,
    Format::Jpeg,
    Format::Tiff,
    Format::Raw,
    Format::Dmg,
    Format::Vhd,
    Format::Lzw,
    Format::Lzma,
    Format::Rpm,
    Format::Qcow2,
    Format::Vmdk,
    Format::Vhdx,
    Format::Dxf,
    Format::Dwg,
    Format::P7m,
    Format::Asar,
    Format::Vdi,
    Format::AndroidSparse,
    Format::Encrypted,
    Format::Unread,
];

/// Containers that live inside an executable: an installer or self-extractor
/// whose payload is appended to a PE/ELF stub, and is not a recognisable
/// archive (NSIS's compressed blocks, Inno Setup's chunked LZMA), so carving
/// does not reach it either.
pub const EXECUTABLE_CONTAINERS: &[Format] = &[
    Format::Nsis,
    Format::Sfx,
    Format::Autoit,
    Format::Inno,
    Format::IshieldMsi,
];

/// The formats stock ClamAV does not open. clamscan 1.4.3 with `--debug`, on a
/// container whose member only an extraction shows (EICAR in a compressed
/// member, or a signature anchored at the member's first byte), types each of
/// them as binary data, or by a type of its own with nothing extracted, and
/// never finds the member; a tar or plain file holding the same bytes is
/// found. With [`Typing::clamav`] they are not opened.
///
/// Not here, because ClamAV opens them: cpio, xar, UPX, ALZ, EGG, SZDD (see
/// [`clamav_opens_szdd`]), HWP3, partition tables, universal Mach-O, DMG.
pub const NOT_OPENED_BY_CLAMAV: &[Format] = &[
    Format::Ace,
    Format::AiModel,
    Format::AppleSingle,
    Format::Ar,
    Format::Arc,
    Format::Cramfs,
    Format::Dicom,
    Format::Erofs,
    Format::Exfat,
    Format::Ext,
    Format::Fat,
    Format::IshieldCab,
    Format::IshieldZ,
    Format::JavaClass,
    Format::Lnk,
    Format::Lrzip,
    Format::Lz4,
    Format::Lzip,
    Format::Ntfs,
    Format::Pst,
    Format::Pyc,
    Format::Romfs,
    Format::Squashfs,
    Format::StuffIt,
    Format::Wim,
    Format::Zoo,
    Format::Zpaq,
    Format::Zstd,
];

/// Whether ClamAV opens the SZDD or KWAJ file starting with `head`: only an
/// SZDD in compression mode `A` whose byte 9 (the missing character) is zero.
/// A KWAJ file is typed as binary data, and an SZDD in another mode or with a
/// nonzero byte 9 is logged as `Not supported file format`: nothing is
/// extracted from either.
pub fn clamav_opens_szdd(head: &[u8]) -> bool {
    head.starts_with(b"SZDD\x88\xF0\x27\x33A\0")
}

/// What a consumer has read of an object already, so that the typer asks and
/// does not read again. A consumer that has read nothing is [`Typing`] itself
/// as a [`Typer`].
pub trait Observed {
    /// What [`crate::detect`] makes of the object.
    fn format(&self) -> Option<Format>;
    /// A PE held in memory for the checks of the packers: all of it, or the
    /// part a check that parses it is given when it is too large to hold (its
    /// image). `None` when neither can be held: whether it is packed was not
    /// checked. An ELF or a Mach-O is not held: its packer is told from its
    /// start.
    fn pe_image(&self) -> Option<Cow<'_, [u8]>>;
    /// Whether a UPX pack header is in the object past the part
    /// [`Self::pe_image`] gave.
    fn upx_header(&self) -> bool;
}

/// What a consumer has decided an object is, whatever its bytes say: a
/// signature that tells the scanner to treat it as a type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Declared {
    /// An object a format reads, as the format's own type.
    Format(Format),
    /// An executable.
    Executable(Executable),
    /// A type that has no reader of its own (a page, a text, a script): only a
    /// format that a string in it names, or that is read from its magic, is
    /// read.
    Other,
}

/// What the typer reads of an object that a consumer has not read.
struct Direct<'a> {
    src: &'a dyn ByteSource,
    hold: u64,
}

impl Observed for Direct<'_> {
    fn format(&self) -> Option<Format> {
        crate::detect(self.src)
    }

    fn pe_image(&self) -> Option<Cow<'_, [u8]>> {
        let hold = usize::try_from(self.hold).unwrap_or(usize::MAX);
        self.src
            .materialize(hold)
            .or_else(|| crate::pe_image(self.src, hold))
    }

    fn upx_header(&self) -> bool {
        false
    }
}

/// Which reader opens an object. As a [`Typer`] it is the walk's: what
/// [`crate::detect`] says, then the packers of an executable, read from the
/// object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Typing {
    /// Reads a message as one, as the scanner does. A message has no magic: it
    /// is told from its headers, and a script with a `From:` line is not one.
    pub messages: bool,
    /// Reads uncompressed Flash as Flash, as the scanner does (a reader that
    /// gives no member).
    pub flash: bool,
    /// Keeps to what ClamAV opens (`--clamav-compat`): the formats it does not
    /// open ([`NOT_OPENED_BY_CLAMAV`]), the disk images and drawings it does not
    /// ([`MAGIC_DISPATCH_ONLY`]), Inno Setup and the installers of InstallShield
    /// 2015 and later, and UPX out of an ELF or a Mach-O. A reach that is
    /// narrower, never wider.
    pub clamav: bool,
    /// Reads the archive appended to an executable (a self-extractor). Off for
    /// an executable carved out of the sectors of a compound file, whose bytes
    /// are not in the order of the stream that holds them.
    pub sfx: bool,
}

impl Default for Typing {
    fn default() -> Self {
        Typing::WALK
    }
}

impl Typing {
    /// The walk of a search or a listing: a message is read as one, nothing is
    /// restricted.
    pub const WALK: Typing = Typing {
        messages: true,
        flash: false,
        clamav: false,
        sfx: true,
    };

    /// What reads the object `src`, which a consumer may hold up to `hold`
    /// bytes of: as `seen` has it, and as `declared` says it is, if it does.
    pub fn type_source(
        &self,
        src: &dyn ByteSource,
        hold: u64,
        seen: &dyn Observed,
        declared: Option<Declared>,
    ) -> Typed {
        let start = src.window(0, 16);
        if let Some(declared) = declared {
            return match declared {
                Declared::Format(f) => self.reader(f, &start),
                Declared::Executable(kind) => self.executable(kind, seen.format(), src, hold, seen),
                Declared::Other => match seen.format() {
                    Some(f) if crate::is_found_by_string(f) || MAGIC_DISPATCH_ONLY.contains(&f) => {
                        self.reader(f, &start)
                    }
                    _ => Typed::Plain,
                },
            };
        }
        let exe = crate::executable_kind(&start);
        // Before `detect`, as the scanner's file types are: an RTF document,
        // and uncompressed Flash, which `detect` does not type (there is
        // nothing to decode in it).
        if exe.is_none() {
            if crate::is_rtf(&start) {
                return Typed::Container(Format::Rtf);
            }
            if self.flash && start.starts_with(b"FWS") {
                return Typed::Container(Format::Swf);
            }
        }
        let format = seen.format();
        if let Some(exe) = exe {
            return self.executable(exe, format, src, hold, seen);
        }
        if self.messages {
            let head = src.window(0, HEAD);
            // A message has a reader of its own, unless the object is a format
            // that a string in the message names and that wins over it.
            let message = crate::is_message(&head)
                && match format {
                    None | Some(Format::Dxf) => true,
                    Some(f) if crate::is_found_deep(f) => true,
                    Some(f) => {
                        crate::is_found_by_string(f) && crate::text_keeps(f, &head).is_some()
                    }
                };
            if message {
                return Typed::Container(Format::Email);
            }
        }
        match format {
            Some(f) => self.reader(f, &src.window(0, 16)),
            None => Typed::Plain,
        }
    }

    /// The reader of an object `detect` gives `format` for.
    fn reader(&self, format: Format, head: &[u8]) -> Typed {
        let opened = if MAGIC_DISPATCH_ONLY.contains(&format) {
            !self.clamav || format == Format::Dmg
        } else {
            !(self.clamav
                && (NOT_OPENED_BY_CLAMAV.contains(&format)
                    || (format == Format::Szdd && !clamav_opens_szdd(head))))
        };
        if opened {
            Typed::Container(format)
        } else {
            Typed::Plain
        }
    }

    /// The reader of an executable: its installer, or the packer it is packed
    /// by.
    fn executable(
        &self,
        kind: Executable,
        format: Option<Format>,
        src: &dyn ByteSource,
        hold: u64,
        seen: &dyn Observed,
    ) -> Typed {
        if let Some(f) = format {
            // Not DICOM: its preamble can be a program's header, and the packer
            // check below comes first. Nor a program that carries files: it may
            // be packed.
            if MAGIC_DISPATCH_ONLY.contains(&f)
                && f != Format::Dicom
                && f != Format::Unread
                && (!self.clamav || f == Format::Dmg)
            {
                return Typed::Container(f);
            }
            if EXECUTABLE_CONTAINERS.contains(&f) {
                // Stock ClamAV unpacks NSIS, AutoIt, SFX and InstallShield
                // setups; it has no Inno Setup support, and opens the
                // installers of InstallShield 2009 to 2011 and not those of
                // 2015 and later.
                let beyond = f == Format::Inno
                    || (f == Format::IshieldMsi && crate::is_ishield_setup_stream(src));
                if f == Format::Sfx && !self.sfx {
                    return Typed::Plain;
                }
                // An executable packed by a runtime packer is read by the
                // reader of its packer, which also surfaces the archive after
                // its image. A magic found in the packed sections is not a
                // payload, and the image would otherwise go unread. UPX is not
                // here: a UPX file is not searched in its image for a payload
                // (`payload_at`), and the scanner reads the stub of a
                // self-extractor as UPX as a second reading.
                if f == Format::Sfx
                    && kind == Executable::Pe
                    && let Some(packer) = seen
                        .pe_image()
                        .and_then(|image| self.pe_packer(&image, src, seen))
                        .filter(|&packer| packer == Format::PePacked)
                {
                    return Typed::Container(packer);
                }
                if !self.clamav || !beyond {
                    return Typed::Container(f);
                }
            }
        }
        // Packed, which no magic says: the packer check reads a PE's image (all
        // of it when it is held), and the start of an ELF or a Mach-O, where
        // UPX's header is.
        let packer = match kind {
            Executable::Pe => {
                let Some(image) = seen.pe_image() else {
                    return Typed::Unchecked(packer_not_checked(hold));
                };
                self.pe_packer(&image, src, seen)
            }
            // ClamAV's UPX unpacker runs only from its PE path, so with `clamav`
            // it is not tried on an ELF or a Mach-O.
            Executable::Elf | Executable::MachO => {
                (!self.clamav && crate::is_upx_source(src)).then_some(Format::Upx)
            }
        };
        match packer {
            Some(packer) => Typed::Container(packer),
            // A bootable disc image can start with an executable's magic: its
            // files are read as well as the executable.
            None if format == Some(Format::Iso) => Typed::Container(Format::Iso),
            // The files a PyInstaller or .NET program carries are not read.
            None if format == Some(Format::Unread) && !self.clamav => {
                Typed::Container(Format::Unread)
            }
            // The preamble of a deflated DICOM file can be a program's header.
            None if format == Some(Format::Dicom) && !self.clamav => {
                Typed::Container(Format::Dicom)
            }
            None => Typed::Plain,
        }
    }

    /// The reader of the packer a PE is packed by, from the `image` of it held
    /// in memory.
    fn pe_packer(&self, image: &[u8], src: &dyn ByteSource, seen: &dyn Observed) -> Option<Format> {
        if crate::is_upx(image) || (image.len() < src.len() && seen.upx_header()) {
            return Some(Format::Upx);
        }
        // ClamAV unpacks UPX out of a PE only: not a DOS executable.
        if !self.clamav && crate::is_upx_dos(image) {
            return Some(Format::Upx);
        }
        // The other runtime packers of a PE: their stub is run under the
        // emulator (without it, a named packer is reported). Under `clamav` as
        // well: skipping an unpacker there would be a miss, not a closer match.
        crate::is_pepack(image).then_some(Format::PePacked)
    }
}

impl Typer for Typing {
    fn type_of(&self, node: &Node<'_>) -> Typed {
        let Some(src) = node.source() else {
            return Typed::Plain;
        };
        let hold = node.hold();
        self.type_source(src, hold, &Direct { src, hold }, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(typing: Typing, data: &[u8]) -> Option<Format> {
        match typing.type_source(
            &data,
            u64::MAX,
            &Direct {
                src: &data,
                hold: u64::MAX,
            },
            None,
        ) {
            Typed::Container(f) => Some(f),
            Typed::Plain | Typed::Unchecked(_) => None,
        }
    }

    fn clamav() -> Typing {
        Typing {
            clamav: true,
            ..Typing::default()
        }
    }

    fn scanner() -> Typing {
        Typing {
            messages: true,
            flash: true,
            ..Typing::default()
        }
    }

    fn declared(typing: Typing, data: &[u8], declared: Declared) -> Option<Format> {
        match typing.type_source(
            &data,
            u64::MAX,
            &Direct {
                src: &data,
                hold: u64::MAX,
            },
            Some(declared),
        ) {
            Typed::Container(f) => Some(f),
            Typed::Plain | Typed::Unchecked(_) => None,
        }
    }

    /// What has no magic is typed as the scanner types it: a message is read as
    /// one by the walk of a search or a listing too, and uncompressed Flash as
    /// Flash by the scanner alone.
    #[test]
    fn a_message_is_read_as_one_and_uncompressed_flash_by_the_scanner() {
        let message = b"From: a@b\nTo: c@d\nSubject: x\n\nhello\n";
        assert_eq!(read(scanner(), message), Some(Format::Email));
        assert_eq!(read(Typing::WALK, message), Some(Format::Email));
        let no_messages = Typing {
            messages: false,
            ..Typing::WALK
        };
        assert_eq!(read(no_messages, message), None);
        // A message told by its MIME headers, and one that holds a string a
        // format is found by: still a message. With the header of the format
        // (an XDP root) in a message that does not start with a mail header,
        // the format.
        let mime = b"MIME-Version: 1.0\nContent-Type: text/plain\n\nhi #@~^AAAAAA== ";
        assert_eq!(read(scanner(), mime), Some(Format::Email));
        #[cfg(feature = "xdp")]
        {
            let root = b"MIME-Version: 1.0\nContent-Type: text/plain\n\n<xdp:xdp xmlns:xdp=\"x\">";
            assert_eq!(read(scanner(), root), Some(Format::Xdp));
        }
        let from = b"From: a@b\nSubject: x\n\n<xdp:xdp xmlns:xdp=\"x\">";
        assert_eq!(read(scanner(), from), Some(Format::Email));
        // A script is not a message, even when its first line is shaped as a
        // header.
        assert_eq!(read(scanner(), b"#!/bin/sh\nFrom: a@b\n"), None);
        let script = b"#!/bin/sh:\nFrom: a@b\nMIME-Version: 1.0\n\necho hi\n";
        assert_eq!(read(scanner(), script), None);
        assert_eq!(read(Typing::WALK, script), None);
        assert_eq!(
            read(scanner(), b"FWS\x09\x10\0\0\0 body"),
            Some(Format::Swf)
        );
        assert_eq!(read(Typing::WALK, b"FWS\x09\x10\0\0\0 body"), None);
        #[cfg(feature = "swf")]
        assert_eq!(
            read(scanner(), b"CWS\x09\x10\0\0\0 body"),
            Some(Format::Swf)
        );
    }

    /// An RTF document is one whatever a later rule says of its bytes; an
    /// executable is read as an installer or a packed program, not as a
    /// format a string near its start names.
    #[test]
    fn an_rtf_and_an_executable_are_typed_before_the_strings() {
        let mut rtf = b"{\\rtf1 ".to_vec();
        rtf.resize(257, b' ');
        rtf.extend_from_slice(b"ustar  ");
        assert_eq!(crate::detect(&&rtf[..]), Some(Format::Tar));
        assert_eq!(read(Typing::WALK, &rtf), Some(Format::Rtf));
        let mut pe = b"MZ".to_vec();
        pe.resize(100, 0);
        pe.extend_from_slice(b"%PDF-1.4\n");
        pe.resize(600, 0);
        assert_eq!(read(Typing::WALK, &pe), None);
        assert_eq!(read(scanner(), &pe), None);
    }

    /// The RTF header is `{\rt`: `{\rt0` is typed as `{\rtf1` is, `{\r` is not.
    #[test]
    fn an_rtf_with_a_short_header_is_typed_before_the_strings() {
        let mut rtf = b"{\\rt0 ".to_vec();
        rtf.resize(257, b' ');
        rtf.extend_from_slice(b"ustar  ");
        assert_eq!(crate::detect(&&rtf[..]), Some(Format::Tar));
        assert_eq!(read(Typing::WALK, &rtf), Some(Format::Rtf));
        rtf[2] = b' ';
        assert_eq!(read(Typing::WALK, &rtf), Some(Format::Tar));
    }

    /// A type a signature gave an object decides which reader opens it, as
    /// far as that type has one.
    #[test]
    fn a_declared_type_names_the_reader() {
        let zip = b"PK\x03\x04 and the rest";
        assert_eq!(read(Typing::WALK, zip), Some(Format::Zip));
        // Declared a page, a text or a script: a ZIP's bytes are not read.
        assert_eq!(declared(scanner(), zip, Declared::Other), None);
        // Declared a ZIP, whatever the bytes are.
        assert_eq!(
            declared(scanner(), b"plain text", Declared::Format(Format::Zip)),
            Some(Format::Zip)
        );
        assert_eq!(
            declared(clamav(), b"plain text", Declared::Format(Format::Ar)),
            None
        );
        // A string a format is found by, or a format read from its magic, is
        // still read from a page.
        #[cfg(feature = "screnc")]
        assert_eq!(
            declared(
                scanner(),
                b"<html> #@~^AAAAAA==xxxxxxxx^#~@",
                Declared::Other
            ),
            Some(Format::Screnc)
        );
        // Declared an executable: the checks of a packed one apply.
        #[cfg(feature = "upx")]
        assert_eq!(
            declared(
                scanner(),
                &fake_upx(b"xx"),
                Declared::Executable(Executable::Pe)
            ),
            Some(Format::Upx)
        );
    }

    #[test]
    fn clamav_gates_absent_formats() {
        // The compat mask gates the formats stock ClamAV does not open and
        // nothing it opens: gating cpio or xar would make exav miss detections
        // ClamAV makes.
        let open = |t: Typing, f: Format, head: &[u8]| match t.reader(f, head) {
            Typed::Container(g) => Some(g),
            _ => None,
        };
        assert_eq!(open(Typing::default(), Format::Ar, b""), Some(Format::Ar));
        assert_eq!(open(clamav(), Format::Ar, b""), None);
        // Opened by ClamAV, so never gated.
        for f in [
            Format::Cpio,
            Format::Xar,
            Format::Alz,
            Format::Egg,
            Format::Hwp3,
            Format::Iso,
            Format::Lha,
            Format::Arj,
            Format::Tnef,
            Format::Dmg,
        ] {
            assert_eq!(open(Typing::default(), f, b""), Some(f));
            assert_eq!(open(clamav(), f, b""), Some(f), "{f:?} must not be gated");
        }
        // Typed by ClamAV as binary data (or by a type of its own) with nothing
        // extracted, so gated like `ar`.
        for f in NOT_OPENED_BY_CLAMAV
            .iter()
            .chain(MAGIC_DISPATCH_ONLY.iter().filter(|&&f| f != Format::Dmg))
        {
            assert_eq!(open(Typing::default(), *f, b""), Some(*f));
            assert_eq!(open(clamav(), *f, b""), None, "{f:?}");
        }
        // SZDD: ClamAV opens mode `A` with a zero byte 9, and no KWAJ file.
        let szdd = |tail: &[u8]| [&b"SZDD\x88\xF0\x27\x33"[..], tail].concat();
        for (what, data, opened) in [
            ("SZDD, mode A, byte 9 zero", szdd(b"A\0\x10\0\0\0"), true),
            ("SZDD, byte 9 not zero", szdd(b"AX\x10\0\0\0"), false),
            ("SZDD, mode B", szdd(b"B\0\x10\0\0\0"), false),
            (
                "KWAJ",
                b"KWAJ\x88\xF0\x27\xD1\0\0\x0e\0\0\0".to_vec(),
                false,
            ),
        ] {
            assert_eq!(
                open(Typing::default(), Format::Szdd, &data),
                Some(Format::Szdd),
                "{what}"
            );
            assert_eq!(
                open(clamav(), Format::Szdd, &data).is_some(),
                opened,
                "{what}"
            );
        }
    }

    /// A minimal buffer whose UPX `PackHeader` passes `find_packheader` (so
    /// `is_upx` is true), without needing a real compressed payload.
    #[cfg(feature = "upx")]
    fn fake_upx(magic: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 40];
        b[..magic.len()].copy_from_slice(magic);
        b[4..8].copy_from_slice(b"UPX!"); // magic (l_info starts at 0)
        b[16..20].copy_from_slice(&100u32.to_le_bytes()); // filesize
        b[24..28].copy_from_slice(&8u32.to_le_bytes()); // first block sz_unc
        b[28..32].copy_from_slice(&4u32.to_le_bytes()); // first block sz_cpr (fits: 36+4=40)
        b
    }

    /// Compat restricts UPX unpacking to PE: ClamAV's UPX unpacker runs only
    /// from its PE path, so the UPX reach of an ELF or Mach-O (e.g. UPX-packed
    /// Mirai ELFs) is gated off with `clamav` to stay apples-to-apples.
    #[cfg(feature = "upx")]
    #[test]
    fn clamav_scopes_upx_to_pe() {
        let kinds: [&[u8]; 3] = [b"MZ", b"\x7fELF", &[0xcf, 0xfa, 0xed, 0xfe]];
        for (i, magic) in kinds.into_iter().enumerate() {
            let buf = fake_upx(magic);
            assert!(crate::is_upx(&buf), "test buffer must look like UPX");
            // Every executable type, normally.
            assert_eq!(read(Typing::default(), &buf), Some(Format::Upx));
            // With `clamav`: a PE stays on, an ELF and a Mach-O are gated off.
            let got = read(clamav(), &buf);
            if i == 0 {
                assert_eq!(got, Some(Format::Upx), "PE-UPX must stay on");
            } else {
                assert_eq!(got, None, "UPX out of {magic:?} must be gated off");
            }
        }
    }

    /// A DOS executable packed by UPX is read by the reader of UPX, which says
    /// it is not unpacked. ClamAV does not unpack UPX out of one, so under
    /// `clamav` it is left as it is.
    #[cfg(feature = "upx")]
    #[test]
    fn a_dos_executable_packed_by_upx_is_typed_as_upx_but_not_under_compat() {
        let dos = crate::formats::upx::dos_upx_exe(3);
        assert_eq!(read(Typing::default(), &dos), Some(Format::Upx));
        assert_eq!(read(clamav(), &dos), None);
        let mut b = crate::Budget::new(crate::Limits::default());
        let entries = crate::extract(Format::Upx, &dos, &mut b).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(
            entries[0]
                .unsupported
                .is_some_and(|why| why.contains("DOS"))
        );
    }

    /// An executable the typer is not to hold is typed from the part that
    /// tells: an ELF from its start, a PE from its image. Neither is left
    /// unchecked.
    #[cfg(all(feature = "upx", feature = "sfx", feature = "pepack"))]
    #[test]
    fn an_executable_over_the_hold_is_typed_from_the_part_that_tells() {
        use crate::source::BlockCache;
        use std::io::Cursor;
        let hold = 0x2000;
        let typed = |mut data: Vec<u8>| {
            data.resize(8 * hold as usize, 0);
            let cache = BlockCache::with_sizes(Cursor::new(data), 4096, 16 * 4096).unwrap();
            Typing::default().type_source(&cache, hold, &Direct { src: &cache, hold }, None)
        };
        assert!(matches!(
            typed(fake_upx(b"\x7fELF")),
            Typed::Container(Format::Upx)
        ));
        assert!(matches!(typed(upx_pe(b"")), Typed::Container(Format::Upx)));
        assert!(matches!(typed(named_pe(&[b".text"], b"")), Typed::Plain));
    }

    /// A UPX-packed PE: headers, a pack header, and a compressed section
    /// holding `plant` (the magic of an archive, as chance puts one in packed
    /// data) at its offset 0x100.
    #[cfg(all(feature = "upx", feature = "sfx", feature = "pepack"))]
    fn upx_pe(plant: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 0x800];
        b[..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b[0x86..0x88].copy_from_slice(&2u16.to_le_bytes()); // sections
        b[0x94..0x96].copy_from_slice(&224u16.to_le_bytes()); // optional header size
        b[0x98..0x9a].copy_from_slice(&0x10bu16.to_le_bytes()); // PE32
        let table = 0x80 + 24 + 224;
        b[table..table + 4].copy_from_slice(b"UPX0");
        b[table + 40..table + 44].copy_from_slice(b"UPX1");
        b[table + 40 + 16..table + 40 + 20].copy_from_slice(&0x400u32.to_le_bytes()); // raw size
        b[table + 40 + 20..table + 40 + 24].copy_from_slice(&0x400u32.to_le_bytes()); // raw pointer
        // The pack header, as `fake_upx` has it, in the gap after the section table.
        let li = 0x1d0;
        b[li + 4..li + 8].copy_from_slice(b"UPX!");
        b[li + 16..li + 20].copy_from_slice(&100u32.to_le_bytes());
        b[li + 24..li + 28].copy_from_slice(&8u32.to_le_bytes());
        b[li + 28..li + 32].copy_from_slice(&4u32.to_le_bytes());
        b[0x500..0x500 + plant.len()].copy_from_slice(plant);
        b
    }

    /// A packed PE of one of the shapes the tests of the packer readers build
    /// (`build_pe`), with `plant` in the raw data of its section.
    #[cfg(all(feature = "upx", feature = "sfx", feature = "pepack"))]
    fn named_pe(names: &[&[u8]], plant: &[u8]) -> Vec<u8> {
        let mut body = vec![0u8; 0x100];
        body.extend_from_slice(plant);
        body.resize(0x400, 0);
        crate::formats::pepack::tests::build_pe(names, &body, 0)
    }

    /// What chance puts in packed data: the start of each archive an
    /// executable's search looks for, with the fields after it right.
    #[cfg(all(feature = "upx", feature = "sfx", feature = "pepack"))]
    fn planted_magics() -> Vec<(&'static str, Vec<u8>)> {
        use crate::formats::sfx::tests;
        vec![
            (
                "arj",
                tests::arj_header(&[0x22, 0x0B, 0x01, 0x02, 0x10, 0x00, 0x02]),
            ),
            ("zip", tests::zip_entry(b"local-header::MALWARETEST::body")),
            ("rar", tests::rar4_header()),
            ("7z", crate::formats::sfx::tests::sevenz_header()),
        ]
    }

    /// The packed shapes, each with the reader its packer has.
    #[cfg(all(feature = "upx", feature = "sfx", feature = "pepack"))]
    fn packed_shapes(plant: &[u8]) -> Vec<(&'static str, Vec<u8>, Format)> {
        vec![
            ("upx", upx_pe(plant), Format::Upx),
            (
                "stripped upx",
                named_pe(&[b"UPX0", b"UPX1"], plant),
                Format::PePacked,
            ),
            (
                "aspack",
                named_pe(&[b".aspack", b".adata"], plant),
                Format::PePacked,
            ),
            (
                "nspack",
                named_pe(&[b".nsp0", b".nsp1"], plant),
                Format::PePacked,
            ),
            ("mpress", named_pe(&[b".MPRESS1"], plant), Format::PePacked),
            ("vmprotect", named_pe(&[b".vmp0"], plant), Format::PePacked),
        ]
    }

    /// An archive magic in the sections of a packed executable does not make it
    /// a self-extractor: whatever the packer is, the reader of the packer gets
    /// it, so its image is unpacked or reported. The same bytes in an
    /// executable that is not packed are a self-extractor's payload.
    #[cfg(all(feature = "upx", feature = "sfx", feature = "pepack"))]
    #[test]
    fn a_magic_inside_a_packed_image_never_makes_it_a_self_extractor() {
        for (magic, plant) in planted_magics() {
            let plain = named_pe(&[b".text"], &plant);
            assert_eq!(
                read(Typing::default(), &plain),
                Some(Format::Sfx),
                "{magic}: the control must be a self-extractor"
            );
            for (shape, data, reader) in packed_shapes(&plant) {
                assert_eq!(
                    read(Typing::default(), &data),
                    Some(reader),
                    "{shape} with {magic} inside"
                );
                assert_eq!(read(clamav(), &data), Some(reader), "{shape}, clamav");
            }
        }
    }

    /// An archive after the image of an executable packed by a runtime packer
    /// does not take the executable from its packer either: the reader of the
    /// packer surfaces both (the `pepack` tests). A UPX file with an archive
    /// after its image is a self-extractor, whose stub the scanner reads as UPX.
    #[cfg(all(feature = "upx", feature = "sfx", feature = "pepack"))]
    #[test]
    fn an_archive_after_a_packed_image_is_read_with_its_packer() {
        let zip = crate::formats::sfx::tests::zip_entry(b"local-header::MALWARETEST::body");
        for (shape, mut data, reader) in packed_shapes(b"") {
            data.resize(data.len().max(0x800), 0);
            data.extend_from_slice(&zip);
            let want = if reader == Format::Upx {
                Format::Sfx
            } else {
                reader
            };
            assert_eq!(read(Typing::default(), &data), Some(want), "{shape}");
        }
    }

    /// The preamble of a deflated DICOM file can be a program's header: the
    /// data set is read all the same.
    #[cfg(feature = "dicom")]
    #[test]
    fn a_program_that_is_a_deflated_dicom_file_is_read_as_one() {
        let mut data = vec![0u8; 128];
        data[..2].copy_from_slice(b"MZ");
        data.extend_from_slice(b"DICM\x02\0\x10\0UI\x16\x001.2.840.10008.1.2.1.99\x03\0");
        assert_eq!(read(Typing::default(), &data), Some(Format::Dicom));
        assert_eq!(read(clamav(), &data), None);
        // Declared a page or a text, it is read from its magic as the other
        // formats without a type of their own are.
        assert_eq!(
            declared(scanner(), &data, Declared::Other),
            Some(Format::Dicom)
        );
        // A packed program comes first: the DICOM data set is read after it.
        #[cfg(feature = "upx")]
        {
            let mut packed = fake_upx(b"MZ");
            packed.resize(128, 0);
            packed.extend_from_slice(&data[128..]);
            assert_eq!(read(Typing::default(), &packed), Some(Format::Upx));
        }
    }
}

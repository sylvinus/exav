//! A bounded x86-32 interpreter: the execution half of the unpacking emulator.
//!
//! Decoding is done by [`exav_x86`] (dependency-free, `#![forbid(unsafe_code)]`,
//! decode-only, the same decoder the bytecode `disasm_x86` API uses), so this
//! module only has to supply *semantics*: what each instruction does to the
//! eight general registers, the flags and memory. That split is deliberate. A
//! decoder is where an emulator quietly goes wrong (one mis-sized ModRM and
//! execution continues on garbage), so it is kept in a crate whose whole job is
//! to be checked, instruction by instruction, against an independent decoder.
//!
//! The interpreter is written for *packer stubs*, not for general Windows code:
//!
//! * Ring-3, protected mode, flat 32-bit segments. `fs:`/`gs:` are the only
//!   segment overrides that resolve to anything (the emulator points `fs` at a
//!   synthetic TEB, because reading `fs:[0x30]` to find the PEB is how nearly
//!   every stub locates `kernel32`).
//! * No paging and no privileged code. `int`, `hlt` and the other instructions
//!   ring 3 may not run end [`Cpu::step`] with a [`Stop`], which the driver
//!   raises as the exception Windows gives for it. Far transfers and `iret`
//!   are not followed.
//! * An instruction that decodes but is not implemented stops the run and
//!   *names itself* ([`Stop::Unsupported`]). Silently skipping it would corrupt
//!   the unpacked image in a way no output check reliably catches.
//!
//! Every stop is a value, never a panic: all arithmetic here is explicitly
//! wrapping/checked, and all memory goes through [`Mem`], which faults instead
//! of indexing out of bounds.

use exav_x86::{Insn, Mn, Op, Seg, Size};

use crate::mem::{Fault, Mem};

/// The mnemonics the dispatch tables below match on, bound as plain constants.
///
/// [`Mn`] carries its mnemonics as associated constants, and Rust cannot bring
/// associated constants into scope with `use`. Writing them out as `Mn::Add |
/// Mn::Adc | …` across a hundred and fifty arms would bury the one thing those
/// tables exist to show: which instructions this interpreter implements, at a
/// glance. So they are re-bound here, once.
///
/// Only mnemonics with a constant in `exav-x86` can appear here: that list is
/// the vocabulary a caller may pattern-match, and adding to it is deliberate.
#[allow(non_upper_case_globals)]
mod m {
    use exav_x86::Mn;

    macro_rules! bind {
        ($($v:ident),* $(,)?) => { $(pub const $v: Mn = Mn::$v;)* };
    }

    bind![
        Aaa,
        Aad,
        Aam,
        Aas,
        Adc,
        Add,
        And,
        Bsf,
        Bsr,
        Bswap,
        Bt,
        Btc,
        Btr,
        Bts,
        Call,
        Cbw,
        Cdq,
        Clc,
        Cld,
        Cldemote,
        Cli,
        Clts,
        Cmc,
        Cmp,
        Cmpsb,
        Cmpsd,
        Cmpsw,
        Cmpxchg,
        Cpuid,
        Crc32,
        Cwd,
        Cwde,
        Daa,
        Das,
        Dec,
        Div,
        Emms,
        Endbr32,
        Endbr64,
        Enter,
        Femms,
        Hlt,
        Idiv,
        Imul,
        In,
        Inc,
        Insb,
        Insd,
        Insw,
        Int,
        Int1,
        Int3,
        Into,
        Invd,
        Jcxz,
        Jecxz,
        Jmp,
        Lahf,
        Lddqu,
        Lea,
        Leave,
        Lfence,
        Lgdt,
        Lidt,
        Lldt,
        Lmsw,
        Lodsb,
        Lodsd,
        Lodsw,
        Loop,
        Loope,
        Loopne,
        Ltr,
        Lzcnt,
        Mfence,
        Mov,
        Movapd,
        Movaps,
        Movd,
        Movdqa,
        Movdqu,
        Movntdq,
        Movntps,
        Movntq,
        Movq,
        Movsb,
        Movsd,
        Movss,
        Movsw,
        Movsx,
        Movupd,
        Movups,
        Movzx,
        Mul,
        Neg,
        Nop,
        Not,
        Or,
        Out,
        Outsb,
        Outsd,
        Outsw,
        Paddb,
        Paddd,
        Paddq,
        Paddw,
        Pand,
        Pandn,
        Pause,
        Pcmpeqb,
        Pcmpeqd,
        Pcmpeqw,
        Pop,
        Popa,
        Popad,
        Popf,
        Popfd,
        Por,
        Prefetch,
        Prefetchnta,
        Prefetcht0,
        Prefetcht1,
        Prefetcht2,
        Prefetchw,
        Prefetchwt1,
        Pshufd,
        Pshufhw,
        Pshuflw,
        Pshufw,
        Pslldq,
        Psrldq,
        Psubb,
        Psubd,
        Psubq,
        Psubw,
        Punpcklbw,
        Punpckldq,
        Punpcklqdq,
        Punpcklwd,
        Push,
        Pusha,
        Pushad,
        Pushf,
        Pushfd,
        Pxor,
        Rcl,
        Rcr,
        Rdmsr,
        Rdtsc,
        Reservednop,
        Ret,
        Retf,
        Rol,
        Ror,
        Sahf,
        Sal,
        Salc,
        Sar,
        Sbb,
        Scasb,
        Scasd,
        Scasw,
        Sfence,
        Shl,
        Shld,
        Shr,
        Shrd,
        Stc,
        Std,
        Sti,
        Stosb,
        Stosd,
        Stosw,
        Sub,
        Test,
        Tzcnt,
        Ud0,
        Ud1,
        Ud2,
        Wait,
        Wbinvd,
        Wrmsr,
        Xadd,
        Xchg,
        Xlatb,
        Xor,
        // x87.
        Fabs,
        Fadd,
        Faddp,
        Fchs,
        Fcmovb,
        Fcmovbe,
        Fcmove,
        Fcmovnb,
        Fcmovnbe,
        Fcmovne,
        Fcmovnu,
        Fcmovu,
        Fcom,
        Fcomi,
        Fcomip,
        Fcomp,
        Fcompp,
        Ficom,
        Ficomp,
        Fisttp,
        Fldl2e,
        Fldl2t,
        Fldlg2,
        Fldln2,
        Fldpi,
        Fpatan,
        Fptan,
        Fsincos,
        Ftst,
        Fucom,
        Fucomi,
        Fucomip,
        Fucomp,
        Fucompp,
        Fxtract,
        Fyl2x,
        Fyl2xp1,
        Fdecstp,
        Fdiv,
        Fdivp,
        Fdivr,
        Fdivrp,
        Ffree,
        Ffreep,
        Fild,
        Fincstp,
        Fist,
        Fistp,
        Fld,
        Fld1,
        Fldcw,
        Fldenv,
        Fldz,
        Fmul,
        Fmulp,
        Fnclex,
        Fninit,
        Fnop,
        Fnstcw,
        Fnstenv,
        Fnstsw,
        Fsqrt,
        Fst,
        Fstp,
        Fsub,
        Fsubp,
        Fsubr,
        Fsubrp,
        Fxch,
    ];
}

/// Why the interpreter stopped. Carried as data (not a panic, not a bool) so
/// the unpacker can report *why* a stub did not run to completion: the
/// difference between "hit an instruction we don't implement" and "jumped into
/// unmapped memory" is the difference between a bug to fix and a stub that
/// defended itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Stop {
    /// Read, write or instruction fetch on an unmapped page.
    Fault(Fault),
    /// The bytes at `eip` do not decode as an instruction, or are `ud2` and
    /// its kind.
    Invalid(u32),
    /// A decodable instruction this interpreter does not implement.
    Unsupported(u32, Mn),
    /// `int3`, `into`, `icebp` (1), or an `int n` whose gate Windows opens to
    /// ring 3.
    Interrupt(u8),
    /// An instruction ring-3 code may not execute (`in`, `out`, `cli` with
    /// IOPL below 3, `hlt`). Reported as its own stop because on Windows it is an
    /// exception the program can catch, and stubs use exactly that to probe for
    /// a hypervisor: `in eax, dx` on the VMware port either returns data (inside
    /// a VM) or faults (outside one), and the handler decides what the stub
    /// does next.
    Privileged(u32),
    /// `div`/`idiv` by zero, or a quotient that does not fit.
    DivideError,
}

/// The eight 32-bit general registers, in the encoding order the ModRM byte
/// uses, which is the numbering [`Op::Reg`] reports.
pub const EAX: usize = 0;
pub const ECX: usize = 1;
pub const EDX: usize = 2;
pub const EBX: usize = 3;
pub const ESP: usize = 4;
pub const EBP: usize = 5;
pub const ESI: usize = 6;
pub const EDI: usize = 7;

/// Longest x86 instruction, and therefore the fetch window.
const MAX_INSN: usize = exav_x86::MAX_INSN_LEN;

/// A slot of the x87 stack. A stub moves integers and 80-bit values through
/// the stack, and an `f64` does not hold every one of them: what was loaded is
/// kept beside the value, and stored back as it was.
#[derive(Debug, Clone, Copy, Default)]
struct X87 {
    v: f64,
    loaded: Loaded,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
enum Loaded {
    /// `v` is the value.
    #[default]
    Float,
    Int(i64),
    /// Significand, then sign and exponent.
    Ext(u64, u16),
}

impl X87 {
    /// Whether `v` is the value and not a rounding of it.
    fn exact(&self) -> bool {
        match self.loaded {
            Loaded::Float => true,
            Loaded::Int(i) => self.v as i128 == i128::from(i),
            Loaded::Ext(signif, se) => extended(self.v) == (signif, se),
        }
    }
}

impl From<f64> for X87 {
    fn from(v: f64) -> X87 {
        X87 {
            v,
            loaded: Loaded::Float,
        }
    }
}

#[derive(Debug)]
pub struct Cpu {
    pub regs: [u32; 8],
    pub eip: u32,
    pub cf: bool,
    pub pf: bool,
    pub af: bool,
    pub zf: bool,
    pub sf: bool,
    pub of: bool,
    pub df: bool,
    /// Trap flag. Set by a stub through `popfd` to make the processor raise a
    /// single-step exception after the *next* instruction, which its own
    /// handler catches: a standard anti-debug construction, and one that spins
    /// forever on an emulator that ignores the flag.
    pub tf: bool,
    /// The ID flag: a program that can change it takes `cpuid` to be there.
    id: bool,
    /// Debug registers, which ring 3 sets through the `CONTEXT` of an
    /// exception. `dr[..4]` are the breakpoint addresses.
    pub dr: [u32; 4],
    pub dr6: u32,
    pub dr7: u32,
    /// Resume flag: the next instruction takes no instruction breakpoint.
    pub rf: bool,
    /// Linear base the `fs:` override resolves to (the synthetic TEB).
    pub fs_base: u32,
    pub gs_base: u32,
    /// Emulated time-stamp counter. Monotonic because stubs that time
    /// themselves (an anti-emulation trick) compare two reads and take the
    /// difference; a frozen counter yields zero elapsed, which some stubs treat
    /// as "being emulated".
    tsc: u64,
    /// x87 register stack, enough to carry values a stub pushes through the FPU
    /// and to support the `fnstenv` program-counter trick.
    fpu: [X87; 8],
    fpu_top: usize,
    /// C3, C2 and C0 at their place in the status word.
    fpu_cc: u16,
    fpu_cw: u16,
    /// Address of the last non-control x87 instruction: what `fnstenv` stores
    /// and what "GetPC" stubs read back to learn where they are executing.
    fpu_last_ip: u32,
    /// Set when an x87 computation was approximated rather than emulated. The
    /// unpacker treats a dump produced under approximation as lower confidence.
    pub fpu_approximated: bool,
    /// Iterations a `rep` string operation completed before it faulted.
    partial_ticks: u64,
    /// Direct-mapped decode cache, tagged with the memory generation.
    /// Decompression stubs are tight loops, so the same few dozen instructions
    /// are decoded millions of times and caching them removes the decode from
    /// the inner loop. Each entry carries the [`Mem::code_generation`] it was
    /// decoded under, so a write to a page that has executed (self-modifying
    /// code) invalidates every entry at once, without touching any of them.
    cache: Vec<Option<(u64, u32, Insn)>>,
    /// SSE and MMX register files. Present because packers use vector moves as
    /// a wide `memcpy`, not because they compute with them.
    xmm: [[u8; 16]; 8],
    mmx: [u64; 8],
}

/// Decode-cache size. Power of two so the index is a mask.
const CACHE_SLOTS: usize = 1 << 14;

impl Default for Cpu {
    fn default() -> Self {
        Self::new()
    }
}

// The dispatch tables match on the `m::*` constants, which are named after the
// instructions rather than shouted, so the lint that wants constants in upper
// case would fire on every arm.
#[allow(non_upper_case_globals)]
impl Cpu {
    pub fn new() -> Self {
        Self {
            regs: [0; 8],
            eip: 0,
            cf: false,
            pf: false,
            af: false,
            zf: false,
            sf: false,
            of: false,
            df: false,
            tf: false,
            id: false,
            dr: [0; 4],
            dr6: 0,
            dr7: 0,
            rf: false,
            fs_base: 0,
            gs_base: 0,
            tsc: 0x0001_0000,
            fpu: [X87::default(); 8],
            fpu_top: 0,
            fpu_cc: 0,
            fpu_cw: 0x037f,
            fpu_last_ip: 0,
            fpu_approximated: false,
            partial_ticks: 0,
            cache: vec![None; CACHE_SLOTS],
            xmm: [[0u8; 16]; 8],
            mmx: [0u64; 8],
        }
    }

    /// EFLAGS as the `pushfd`/`popfd` pair sees it. Bit 1 reads as 1 on every
    /// x86; IF is reported set because ring-3 code always runs interruptible.
    pub fn eflags(&self) -> u32 {
        let mut f = 0x0000_0202u32;
        if self.cf {
            f |= 1 << 0;
        }
        if self.pf {
            f |= 1 << 2;
        }
        if self.af {
            f |= 1 << 4;
        }
        if self.zf {
            f |= 1 << 6;
        }
        if self.sf {
            f |= 1 << 7;
        }
        if self.tf {
            f |= 1 << 8;
        }
        if self.df {
            f |= 1 << 10;
        }
        if self.of {
            f |= 1 << 11;
        }
        if self.id {
            f |= 1 << 21;
        }
        f
    }

    pub fn set_eflags(&mut self, f: u32) {
        self.cf = f & (1 << 0) != 0;
        self.pf = f & (1 << 2) != 0;
        self.af = f & (1 << 4) != 0;
        self.zf = f & (1 << 6) != 0;
        self.sf = f & (1 << 7) != 0;
        self.tf = f & (1 << 8) != 0;
        self.df = f & (1 << 10) != 0;
        self.of = f & (1 << 11) != 0;
        self.id = f & (1 << 21) != 0;
    }

    /// The DR6 bits of the enabled instruction breakpoints at `eip`, zero when
    /// none (Intel SDM volume 3, "Debug Registers"). Data breakpoints are not
    /// emulated.
    pub fn instruction_breakpoints(&self) -> u32 {
        let mut hit = 0;
        for (i, &at) in self.dr.iter().enumerate() {
            let enabled = self.dr7 >> (2 * i) & 3 != 0;
            let executes = self.dr7 >> (16 + 4 * i) & 3 == 0;
            if enabled && executes && at == self.eip {
                hit |= 1 << i;
            }
        }
        hit
    }

    pub fn push32(&mut self, mem: &mut Mem, v: u32) -> Result<(), Stop> {
        let sp = self.regs[ESP].wrapping_sub(4);
        self.regs[ESP] = sp;
        mem.write_u32(sp, v).map_err(Stop::Fault)
    }

    pub fn pop32(&mut self, mem: &mut Mem) -> Result<u32, Stop> {
        let sp = self.regs[ESP];
        let v = mem.read_u32(sp).map_err(Stop::Fault)?;
        self.regs[ESP] = sp.wrapping_add(4);
        Ok(v)
    }

    /// Push two bytes, for the operand-size-prefixed (`66`) stack forms.
    ///
    /// A 16-bit `pushf`/`pusha` moves ESP by half what the 32-bit form does.
    /// Using the wider push leaves the stack skewed for everything after it,
    /// which both corrupts an unpack and is a cheap way for a stub to tell it is
    /// being emulated.
    fn push16(&mut self, mem: &mut Mem, v: u16) -> Result<(), Stop> {
        let sp = self.regs[ESP].wrapping_sub(2);
        self.regs[ESP] = sp;
        mem.write_u16(sp, v).map_err(Stop::Fault)
    }

    fn pop16(&mut self, mem: &mut Mem) -> Result<u16, Stop> {
        let sp = self.regs[ESP];
        let v = mem.read_u16(sp).map_err(Stop::Fault)?;
        self.regs[ESP] = sp.wrapping_add(2);
        Ok(v)
    }

    // ---- register file -------------------------------------------------

    /// Read a general-purpose register at the width the operand names it.
    ///
    /// The byte registers are the encoding's own numbering: `0`–`3` are the low
    /// bytes of the first four registers, `4`–`7` the *high* bytes of those same
    /// four. Getting that wrong is silent: `ah` and `esp` share a number.
    fn reg_read(&self, num: u8, size: Size) -> u32 {
        let n = num as usize & 7;
        match size {
            Size::B4 => self.regs[n],
            Size::B2 => self.regs[n] & 0xffff,
            Size::B1 if n < 4 => self.regs[n] & 0xff,
            Size::B1 => (self.regs[n - 4] >> 8) & 0xff,
        }
    }

    fn reg_write(&mut self, num: u8, size: Size, v: u32) {
        let n = num as usize & 7;
        match size {
            Size::B4 => self.regs[n] = v,
            Size::B2 => self.regs[n] = (self.regs[n] & 0xffff_0000) | (v & 0xffff),
            Size::B1 if n < 4 => self.regs[n] = (self.regs[n] & 0xffff_ff00) | (v & 0xff),
            Size::B1 => {
                let i = n - 4;
                self.regs[i] = (self.regs[i] & 0xffff_00ff) | ((v & 0xff) << 8);
            }
        }
    }

    /// A segment register's value in the flat model: what a Windows ring-3
    /// thread sees. Returned so `push cs` / `mov ax, ds` produce something
    /// stable; nothing in the emulator interprets them.
    fn seg_value(s: Seg) -> u32 {
        match s {
            Seg::Cs => 0x1b,
            Seg::Fs => 0x3b,
            Seg::Gs => 0x00,
            _ => 0x23,
        }
    }

    // ---- operands ------------------------------------------------------

    /// The immediate an operand carries, as the decoder sized and sign-extended
    /// it. Zero for an operand that is not one, which every caller here reaches
    /// only for encodings that have one.
    fn imm(insn: &Insn, i: usize) -> u32 {
        match insn.ops[i] {
            Op::Imm(v) => v as u32,
            _ => 0,
        }
    }

    /// The absolute target of a relative branch, already resolved by the
    /// decoder against the instruction's end address.
    fn branch_target(insn: &Insn) -> Option<u32> {
        insn.ops.iter().find_map(|o| match *o {
            Op::Rel(t) => Some(t as u32),
            _ => None,
        })
    }

    /// Whether operand `i` addresses memory.
    fn is_mem(insn: &Insn, i: usize) -> bool {
        matches!(insn.ops[i], Op::Mem { .. } | Op::MemWide { .. })
    }

    /// Width in bytes of the instruction's memory operand, whatever it is.
    ///
    /// Unlike [`Cpu::op_size`] this does not clamp to four: the callers here
    /// are the ones that move more than a register's worth at a time. An x87
    /// escape and its `/digit` choose the width together (`fld m32fp`,
    /// `fld m64fp` and `fld m80fp` are one mnemonic over three widths), and a
    /// vector move takes eight or sixteen. The decoder carries it on the
    /// operand rather than leaving it to be guessed from the mnemonic.
    fn mem_width(insn: &Insn) -> u32 {
        insn.ops
            .iter()
            .find_map(|o| match *o {
                Op::MemWide { bytes, .. } => Some(u32::from(bytes)),
                Op::Mem { size, .. } => Some(size.bytes()),
                _ => None,
            })
            .unwrap_or(4)
    }

    /// The x87 stack slot operand `i` names, or `1`: `fxch` with no operand
    /// means `fxch st(1)`, and the register forms encode the slot directly.
    fn st_index(insn: &Insn, i: usize) -> usize {
        match insn.ops.get(i) {
            Some(Op::St(n)) => *n as usize & 7,
            _ => 1,
        }
    }

    /// Byte width of operand `i`.
    ///
    /// `MemWide` is the x87 and SIMD widths that are not one of the three
    /// general-purpose sizes; a general-purpose read of one takes the low four
    /// bytes, which is what every caller that reaches it wants.
    fn op_size(insn: &Insn, i: usize) -> u32 {
        match insn.ops[i] {
            Op::Reg(_, s) => s.bytes(),
            Op::Mem { size, .. } => size.bytes(),
            Op::MemWide { bytes, .. } => u32::from(bytes).min(4),
            Op::Xmm(_) => 16,
            Op::Mmx(_) | Op::St(_) => 8,
            Op::SegReg(_) => 2,
            // An immediate carries no width of its own: the decoder has already
            // sized and sign-extended it to the operand size.
            _ => insn.osize.bytes(),
        }
    }

    /// How many bytes `push` and `pop` move ESP by. A segment register is two
    /// bytes wide and takes a slot of the operand size.
    fn stack_size(insn: &Insn) -> u32 {
        match insn.ops[0] {
            Op::SegReg(_) => insn.osize.bytes(),
            _ => Self::op_size(insn, 0),
        }
    }

    /// Effective address of a memory operand: the same computation the
    /// interpreter uses, exposed so a trace line can show where an access went.
    pub fn effective_address(&self, insn: &Insn) -> u32 {
        self.ea(insn)
    }

    /// The linear base of a segment: only `fs` and `gs` have one that is not 0.
    fn seg_base(&self, seg: Option<Seg>) -> u32 {
        match seg {
            Some(Seg::Fs) => self.fs_base,
            Some(Seg::Gs) => self.gs_base,
            _ => 0,
        }
    }

    /// The linear address of the instruction's memory operand.
    fn ea(&self, insn: &Insn) -> u32 {
        let (offset, seg) = self.offset(insn);
        offset.wrapping_add(self.seg_base(seg))
    }

    /// The offset of the instruction's memory operand in its segment, and the
    /// segment. 16-bit addressing (a `0x67` prefix) wraps at 64 KiB.
    fn offset(&self, insn: &Insn) -> (u32, Option<Seg>) {
        let (base, index, scale, disp, seg, addr16) = match insn.ops.iter().find_map(|o| match *o {
            Op::Mem {
                base,
                index,
                scale,
                disp,
                seg,
                addr16,
                ..
            }
            | Op::MemWide {
                base,
                index,
                scale,
                disp,
                seg,
                addr16,
                ..
            } => Some((base, index, scale, disp, seg, addr16)),
            _ => None,
        }) {
            Some(m) => m,
            None => return (0, None),
        };
        let mut a = disp as u32;
        if let Some(b) = base {
            a = a.wrapping_add(self.regs[b as usize & 7]);
        }
        if let Some(x) = index {
            a = a.wrapping_add(self.regs[x as usize & 7].wrapping_mul(u32::from(scale)));
        }
        if addr16 {
            a &= 0xffff;
        }
        (a, seg)
    }

    /// `ESI`, `EDI` or `ECX` as an instruction with no operands uses it: its
    /// low 16 bits under a `67` prefix.
    fn counted(&self, reg: usize, insn: &Insn) -> u32 {
        if insn.addr16 {
            self.regs[reg] & 0xffff
        } else {
            self.regs[reg]
        }
    }

    /// Add `by` to what [`Self::counted`] reads.
    fn count(&mut self, reg: usize, insn: &Insn, by: u32) {
        let v = self.regs[reg].wrapping_add(by);
        self.regs[reg] = if insn.addr16 {
            (self.regs[reg] & 0xffff_0000) | (v & 0xffff)
        } else {
            v
        };
    }

    fn read_mem(&self, mem: &mut Mem, addr: u32, size: u32) -> Result<u32, Stop> {
        match size {
            1 => mem.read_u8(addr).map(u32::from),
            2 => mem.read_u16(addr).map(u32::from),
            _ => mem.read_u32(addr),
        }
        .map_err(Stop::Fault)
    }

    fn write_mem(&self, mem: &mut Mem, addr: u32, size: u32, v: u32) -> Result<(), Stop> {
        match size {
            1 => mem.write_u8(addr, v as u8),
            2 => mem.write_u16(addr, v as u16),
            _ => mem.write_u32(addr, v),
        }
        .map_err(Stop::Fault)
    }

    fn read_op(&self, mem: &mut Mem, insn: &Insn, i: usize) -> Result<u32, Stop> {
        match insn.ops[i] {
            Op::Reg(n, s) => Ok(self.reg_read(n, s)),
            Op::SegReg(s) => Ok(Self::seg_value(s)),
            Op::Mem { .. } | Op::MemWide { .. } => {
                let a = self.ea(insn);
                self.read_mem(mem, a, Self::op_size(insn, i))
            }
            Op::Imm(v) => Ok(v as u32),
            Op::Rel(target) => Ok(target as u32),
            // A vector or x87 register read through the general-purpose path,
            // or an operand the decoder did not model. Naming it as a
            // general-purpose register would produce a plausible wrong value.
            _ => Err(Stop::Unsupported(self.eip, insn.mn)),
        }
    }

    fn write_op(&mut self, mem: &mut Mem, insn: &Insn, i: usize, v: u32) -> Result<(), Stop> {
        match insn.ops[i] {
            Op::Reg(n, s) => {
                self.reg_write(n, s, v);
                Ok(())
            }
            // A flat address space has nothing to change, so a segment write is
            // accepted and dropped.
            Op::SegReg(_) => Ok(()),
            Op::Mem { .. } | Op::MemWide { .. } => {
                let a = self.ea(insn);
                self.write_mem(mem, a, Self::op_size(insn, i), v)
            }
            // Writing to an immediate is not encodable; reaching here means the
            // dispatch above is wrong about the operand form.
            _ => Err(Stop::Unsupported(self.eip, insn.mn)),
        }
    }

    // ---- flags ---------------------------------------------------------

    fn set_szp(&mut self, res: u32, size: u32) {
        let m = mask(size);
        let r = res & m;
        self.zf = r == 0;
        self.sf = r & sign_bit(size) != 0;
        self.pf = (r as u8).count_ones().is_multiple_of(2);
    }

    fn flags_add(&mut self, a: u32, b: u32, carry_in: u32, size: u32) -> u32 {
        let m = mask(size);
        let (a, b) = (a & m, b & m);
        let full = (a as u64) + (b as u64) + carry_in as u64;
        let res = (full as u32) & m;
        self.cf = full > m as u64;
        self.af = ((a ^ b ^ res) & 0x10) != 0;
        let sb = sign_bit(size);
        self.of = ((a ^ res) & (b ^ res) & sb) != 0;
        self.set_szp(res, size);
        res
    }

    fn flags_sub(&mut self, a: u32, b: u32, borrow_in: u32, size: u32) -> u32 {
        let m = mask(size);
        let (a, b) = (a & m, b & m);
        let full = (a as u64)
            .wrapping_sub(b as u64)
            .wrapping_sub(borrow_in as u64);
        let res = (full as u32) & m;
        self.cf = (a as u64) < (b as u64) + borrow_in as u64;
        self.af = ((a ^ b ^ res) & 0x10) != 0;
        let sb = sign_bit(size);
        self.of = ((a ^ b) & (a ^ res) & sb) != 0;
        self.set_szp(res, size);
        res
    }

    fn flags_logic(&mut self, res: u32, size: u32) -> u32 {
        let r = res & mask(size);
        self.cf = false;
        self.of = false;
        self.af = false;
        self.set_szp(r, size);
        r
    }

    /// Evaluate the condition a `jcc`/`setcc`/`cmovcc` mnemonic names.
    fn cond(&self, m: Mn) -> Option<bool> {
        Some(match m {
            Mn::Jo | Mn::Seto | Mn::Cmovo => self.of,
            Mn::Jno | Mn::Setno | Mn::Cmovno => !self.of,
            Mn::Jb | Mn::Setb | Mn::Cmovb => self.cf,
            Mn::Jae | Mn::Setae | Mn::Cmovae => !self.cf,
            Mn::Je | Mn::Sete | Mn::Cmove => self.zf,
            Mn::Jne | Mn::Setne | Mn::Cmovne => !self.zf,
            Mn::Jbe | Mn::Setbe | Mn::Cmovbe => self.cf || self.zf,
            Mn::Ja | Mn::Seta | Mn::Cmova => !self.cf && !self.zf,
            Mn::Js | Mn::Sets | Mn::Cmovs => self.sf,
            Mn::Jns | Mn::Setns | Mn::Cmovns => !self.sf,
            Mn::Jp | Mn::Setp | Mn::Cmovp => self.pf,
            Mn::Jnp | Mn::Setnp | Mn::Cmovnp => !self.pf,
            Mn::Jl | Mn::Setl | Mn::Cmovl => self.sf != self.of,
            Mn::Jge | Mn::Setge | Mn::Cmovge => self.sf == self.of,
            Mn::Jle | Mn::Setle | Mn::Cmovle => self.zf || (self.sf != self.of),
            Mn::Jg | Mn::Setg | Mn::Cmovg => !self.zf && (self.sf == self.of),
            _ => return None,
        })
    }

    // ---- the step loop -------------------------------------------------

    /// Fetch, decode and execute one instruction. Returns the number of
    /// "ticks" it cost: 1 for ordinary instructions, the iteration count for a
    /// `rep`-prefixed string operation, so that a single `rep movsd` moving a
    /// megabyte is charged what it actually costs.
    ///
    /// When it stops, `eip` is where a handler resumes: the instruction, whose
    /// registers and flags are as they were before it, or the next one for the
    /// stops the processor raises after the instruction (`into`, `icebp`). A
    /// string operation keeps the iterations it did, which
    /// `take_partial_ticks` counts.
    pub fn step(&mut self, mem: &mut Mem) -> Result<u64, Stop> {
        self.partial_ticks = 0;
        // Invalidation is a *tag* comparison, not a sweep. Self-modifying code
        // is normal here (a packer that decompresses into the pages it is
        // executing from bumps the generation on nearly every write), and
        // clearing every slot each time costs more than the decoding it was
        // meant to save. A self-modifying stub turns the cache into pure
        // overhead, by orders of magnitude, unless invalidation is this cheap.
        let r#gen = mem.code_generation();
        // Indexed by the full address, not `eip >> 1`: consecutive
        // instructions often differ by one byte (`inc ecx; dec ecx`), and
        // folding that bit away maps neighbours onto the same slot, so
        // straight-line code evicts itself every step and never hits.
        let slot = self.eip as usize & (CACHE_SLOTS - 1);
        let insn = match &self.cache[slot] {
            Some((g, ip, insn)) if *g == r#gen && *ip == self.eip => insn.clone(),
            _ => {
                let mut buf = [0u8; MAX_INSN];
                let n = mem.read_code(self.eip, &mut buf);
                if n == 0 {
                    return Err(Stop::Fault(Fault {
                        addr: self.eip,
                        write: false,
                    }));
                }
                // `None` here is "not an encoding this decoder claims", which
                // for a decoder that covers all of 32-bit mode means the bytes
                // are not an instruction.
                let Some(insn) = exav_x86::decode(&buf[..n], self.eip as u64) else {
                    // Bytes that go on into a page that is not mapped fault
                    // there; they are not an invalid instruction.
                    if n < MAX_INSN
                        && exav_x86::decode(&buf, self.eip as u64).is_some_and(|i| i.len > n)
                    {
                        return Err(Stop::Fault(Fault {
                            addr: self.eip.wrapping_add(n as u32),
                            write: false,
                        }));
                    }
                    return Err(Stop::Invalid(self.eip));
                };
                // Both pages an instruction can straddle are marked, so a write
                // to either one invalidates the cached decode.
                mem.mark_executed(self.eip);
                mem.mark_executed(self.eip.wrapping_add(insn.len as u32 - 1));
                self.cache[slot] = Some((r#gen, self.eip, insn.clone()));
                insn
            }
        };
        let start = self.eip;
        let regs = self.regs;
        let flags = [
            self.cf, self.pf, self.af, self.zf, self.sf, self.of, self.df, self.tf,
        ];
        // Sequential flow first; branches overwrite this.
        self.eip = insn.next_ip(self.eip as u64) as u32;
        let done = self.exec(mem, &insn);
        if let Err(stop) = &done
            && !matches!(stop, Stop::Interrupt(1 | 4))
        {
            self.eip = start;
            if !is_string_op(&insn) {
                self.regs = regs;
                [
                    self.cf, self.pf, self.af, self.zf, self.sf, self.of, self.df, self.tf,
                ] = flags;
            }
        }
        done
    }

    fn exec(&mut self, mem: &mut Mem, insn: &Insn) -> Result<u64, Stop> {
        use m::*;
        let ip = self.eip.wrapping_sub(insn.len as u32);
        let m = insn.mn;

        match m {
            // `movsd`/`cmpsd` name both a string move and an SSE scalar double,
            // which `string_op` tells apart by their operands.
            Movsb | Movsw | Movsd | Stosb | Stosw | Stosd | Lodsb | Lodsw | Lodsd | Scasb
            | Scasw | Scasd | Cmpsb | Cmpsw | Cmpsd => {
                return match self.string_op(mem, insn)? {
                    Some(ticks) => Ok(ticks),
                    // `movsd`/`cmpsd` also name SSE scalar-double forms, which
                    // the string dispatch declines by design.
                    None if self.simd(mem, insn)? => Ok(1),
                    None => Err(Stop::Unsupported(ip, m)),
                };
            }
            Nop | Pause | Wait | Fnop | Prefetch | Prefetchw | Prefetchwt1 | Prefetchnta
            | Prefetcht0 | Prefetcht1 | Prefetcht2 | Cldemote | Endbr32 | Endbr64 | Reservednop => {
            }

            // To or from a control or debug register, which the decoder leaves
            // out of the operands.
            Mov if insn.op_count() == 1 => return Err(Stop::Privileged(ip)),
            Mov => {
                let v = self.read_op(mem, insn, 1)?;
                let size = Self::op_size(insn, 0);
                self.write_op(mem, insn, 0, v & mask(size))?;
            }
            Movzx => {
                let src = self.read_op(mem, insn, 1)? & mask(Self::op_size(insn, 1));
                self.write_op(mem, insn, 0, src)?;
            }
            Movsx => {
                let ssize = Self::op_size(insn, 1);
                let v = sign_extend(self.read_op(mem, insn, 1)?, ssize);
                self.write_op(mem, insn, 0, v)?;
            }
            Lea => {
                // The offset: a segment's base is no part of it.
                let (a, _) = self.offset(insn);
                self.write_op(mem, insn, 0, a)?;
            }
            Xchg => {
                let a = self.read_op(mem, insn, 0)?;
                let b = self.read_op(mem, insn, 1)?;
                self.write_op(mem, insn, 0, b)?;
                self.write_op(mem, insn, 1, a)?;
            }
            Xadd => {
                let size = Self::op_size(insn, 0);
                let a = self.read_op(mem, insn, 0)?;
                let b = self.read_op(mem, insn, 1)?;
                let sum = self.flags_add(a, b, 0, size);
                if Self::is_mem(insn, 0) {
                    // Memory first: the source may be a register of its address.
                    self.write_op(mem, insn, 0, sum)?;
                    self.write_op(mem, insn, 1, a)?;
                } else {
                    // `xadd eax, eax` leaves the sum.
                    self.write_op(mem, insn, 1, a)?;
                    self.write_op(mem, insn, 0, sum)?;
                }
            }
            Cmpxchg => {
                let size = Self::op_size(insn, 0);
                let dst = self.read_op(mem, insn, 0)?;
                let acc = self.regs[EAX] & mask(size);
                self.flags_sub(acc, dst, 0, size);
                if acc & mask(size) == dst & mask(size) {
                    let src = self.read_op(mem, insn, 1)?;
                    self.write_op(mem, insn, 0, src)?;
                } else {
                    let keep = (self.regs[EAX] & !mask(size)) | (dst & mask(size));
                    self.regs[EAX] = keep;
                }
            }
            Bswap => {
                let v = self.read_op(mem, insn, 0)?;
                self.write_op(mem, insn, 0, v.swap_bytes())?;
            }

            Push => {
                let size = Self::stack_size(insn);
                let v = self.read_op(mem, insn, 0)?;
                if size == 2 {
                    self.push16(mem, v as u16)?;
                } else {
                    // `push imm8` sign-extends to the operand size, which the
                    // decoder has already done: its `Imm` is the value the
                    // encoding means, not the byte it stored.
                    self.push32(mem, v)?;
                }
            }
            Pop => {
                let size = Self::stack_size(insn);
                if size == 2 {
                    let v = self.pop16(mem)?;
                    self.write_op(mem, insn, 0, v as u32)?;
                } else {
                    let v = self.pop32(mem)?;
                    self.write_op(mem, insn, 0, v)?;
                }
            }
            // The `d` forms move 4 bytes per register, the `66`-prefixed forms
            // 2. The decoder already tells them apart, so the interpreter has to
            // as well or ESP drifts by 16 bytes on every `pusha`.
            Pushad => {
                let sp = self.regs[ESP];
                for i in [EAX, ECX, EDX, EBX] {
                    let v = self.regs[i];
                    self.push32(mem, v)?;
                }
                self.push32(mem, sp)?; // ESP as it was before the push sequence
                for i in [EBP, ESI, EDI] {
                    let v = self.regs[i];
                    self.push32(mem, v)?;
                }
            }
            Pusha => {
                let sp = self.regs[ESP] as u16;
                for i in [EAX, ECX, EDX, EBX] {
                    let v = self.regs[i] as u16;
                    self.push16(mem, v)?;
                }
                self.push16(mem, sp)?;
                for i in [EBP, ESI, EDI] {
                    let v = self.regs[i] as u16;
                    self.push16(mem, v)?;
                }
            }
            Popad => {
                for i in [EDI, ESI, EBP] {
                    let v = self.pop32(mem)?;
                    self.regs[i] = v;
                }
                let _discarded_esp = self.pop32(mem)?;
                for i in [EBX, EDX, ECX, EAX] {
                    let v = self.pop32(mem)?;
                    self.regs[i] = v;
                }
            }
            Popa => {
                // The 16-bit form writes only the low half of each register.
                for i in [EDI, ESI, EBP] {
                    let v = self.pop16(mem)?;
                    self.regs[i] = (self.regs[i] & 0xffff_0000) | u32::from(v);
                }
                let _discarded_sp = self.pop16(mem)?;
                for i in [EBX, EDX, ECX, EAX] {
                    let v = self.pop16(mem)?;
                    self.regs[i] = (self.regs[i] & 0xffff_0000) | u32::from(v);
                }
            }
            Pushfd => {
                let f = self.eflags();
                self.push32(mem, f)?;
            }
            Pushf => {
                let f = self.eflags() as u16;
                self.push16(mem, f)?;
            }
            Popfd => {
                let f = self.pop32(mem)?;
                self.set_eflags(f);
            }
            Popf => {
                // Only the low 16 bits are restored; the rest keep their values.
                let lo = u32::from(self.pop16(mem)?);
                let f = (self.eflags() & 0xffff_0000) | lo;
                self.set_eflags(f);
            }
            Leave => {
                self.regs[ESP] = self.regs[EBP];
                if insn.osize == Size::B2 {
                    let v = self.pop16(mem)?;
                    self.reg_write(EBP as u8, Size::B2, u32::from(v));
                } else {
                    self.regs[EBP] = self.pop32(mem)?;
                }
            }
            Enter if insn.osize == Size::B2 => return Err(Stop::Unsupported(ip, m)),
            Enter => {
                let alloc = Self::imm(insn, 0) & 0xffff;
                let level = Self::imm(insn, 1) & 0x1f;
                let bp = self.regs[EBP];
                self.push32(mem, bp)?;
                let frame = self.regs[ESP];
                for _ in 0..level.saturating_sub(1) {
                    let ptr = self.regs[EBP].wrapping_sub(4);
                    self.regs[EBP] = ptr;
                    let v = mem.read_u32(ptr).map_err(Stop::Fault)?;
                    self.push32(mem, v)?;
                }
                if level > 0 {
                    self.push32(mem, frame)?;
                }
                self.regs[EBP] = frame;
                self.regs[ESP] = self.regs[ESP].wrapping_sub(alloc);
            }

            Add | Adc | Sub | Sbb | Cmp | And | Or | Xor | Test => {
                let size = Self::op_size(insn, 0);
                let a = self.read_op(mem, insn, 0)?;
                // A narrow immediate that the encoding sign-extends to the
                // operand size (`add eax, -1` as `83 C0 FF`) arrives already
                // extended: the decoder reads it at the width the form says.
                let b = self.read_op(mem, insn, 1)?;
                let res = match m {
                    Add => self.flags_add(a, b, 0, size),
                    Adc => {
                        let c = self.cf as u32;
                        self.flags_add(a, b, c, size)
                    }
                    Sub | Cmp => self.flags_sub(a, b, 0, size),
                    Sbb => {
                        let c = self.cf as u32;
                        self.flags_sub(a, b, c, size)
                    }
                    And | Test => self.flags_logic(a & b, size),
                    Or => self.flags_logic(a | b, size),
                    _ => self.flags_logic(a ^ b, size),
                };
                if !matches!(m, Cmp | Test) {
                    self.write_op(mem, insn, 0, res)?;
                }
            }
            Inc | Dec => {
                let size = Self::op_size(insn, 0);
                let a = self.read_op(mem, insn, 0)?;
                let carry = self.cf; // inc/dec leave CF alone
                let res = if m == Inc {
                    self.flags_add(a, 1, 0, size)
                } else {
                    self.flags_sub(a, 1, 0, size)
                };
                self.cf = carry;
                self.write_op(mem, insn, 0, res)?;
            }
            Neg => {
                let size = Self::op_size(insn, 0);
                let a = self.read_op(mem, insn, 0)?;
                let res = self.flags_sub(0, a, 0, size);
                self.cf = a & mask(size) != 0;
                self.write_op(mem, insn, 0, res)?;
            }
            Not => {
                let size = Self::op_size(insn, 0);
                let a = self.read_op(mem, insn, 0)?;
                self.write_op(mem, insn, 0, !a & mask(size))?;
            }
            Mul => {
                let size = Self::op_size(insn, 0);
                let a = self.regs[EAX] & mask(size);
                let b = self.read_op(mem, insn, 0)? & mask(size);
                let full = (a as u64) * (b as u64);
                self.store_wide(full, size);
                let high = full >> (size * 8);
                self.cf = high != 0;
                self.of = self.cf;
            }
            Imul => match insn.op_count() {
                1 => {
                    let size = Self::op_size(insn, 0);
                    let a = sign_extend(self.regs[EAX], size) as i32 as i64;
                    let b = sign_extend(self.read_op(mem, insn, 0)?, size) as i32 as i64;
                    let full = a.wrapping_mul(b);
                    self.store_wide(full as u64, size);
                    let truncated = sign_extend(full as u32, size) as i32 as i64;
                    self.cf = full != truncated;
                    self.of = self.cf;
                }
                n => {
                    let size = Self::op_size(insn, 0);
                    let (a, b) = if n == 2 {
                        (
                            sign_extend(self.read_op(mem, insn, 0)?, size),
                            sign_extend(self.read_op(mem, insn, 1)?, Self::op_size(insn, 1)),
                        )
                    } else {
                        (
                            sign_extend(self.read_op(mem, insn, 1)?, Self::op_size(insn, 1)),
                            sign_extend(self.read_op(mem, insn, 2)?, Self::op_size(insn, 2)),
                        )
                    };
                    let full = (a as i32 as i64).wrapping_mul(b as i32 as i64);
                    let res = full as u32 & mask(size);
                    self.cf = full != sign_extend(res, size) as i32 as i64;
                    self.of = self.cf;
                    self.set_szp(res, size);
                    self.write_op(mem, insn, 0, res)?;
                }
            },
            Div => {
                let size = Self::op_size(insn, 0);
                let d = self.read_op(mem, insn, 0)? & mask(size);
                if d == 0 {
                    return Err(Stop::DivideError);
                }
                let num = self.load_wide(size);
                let q = num / d as u64;
                if q > mask(size) as u64 {
                    return Err(Stop::DivideError);
                }
                let r = (num % d as u64) as u32;
                self.store_quot_rem(q as u32, r, size);
            }
            Idiv => {
                let size = Self::op_size(insn, 0);
                let d = sign_extend(self.read_op(mem, insn, 0)?, size) as i32 as i64;
                if d == 0 {
                    return Err(Stop::DivideError);
                }
                let num = self.load_wide_signed(size);
                let q = num.checked_div(d).ok_or(Stop::DivideError)?;
                let lim = 1i64 << (size * 8 - 1);
                if q >= lim || q < -lim {
                    return Err(Stop::DivideError);
                }
                let r = num % d;
                self.store_quot_rem(q as u32 & mask(size), r as u32 & mask(size), size);
            }

            Shl | Sal | Shr | Sar | Rol | Ror | Rcl | Rcr => {
                self.shift(mem, insn, m)?;
            }
            Shld | Shrd => {
                let size = Self::op_size(insn, 0);
                let dst = self.read_op(mem, insn, 0)?;
                let src = self.read_op(mem, insn, 1)?;
                let count = (self.read_op(mem, insn, 2)? & 0x1f) % (size * 8).max(1);
                if count != 0 {
                    let bits = size * 8;
                    let (res, last_out) = if m == Shld {
                        let r = ((dst << count) | (src >> (bits - count))) & mask(size);
                        (r, (dst >> (bits - count)) & 1)
                    } else {
                        let r = ((dst >> count) | (src << (bits - count))) & mask(size);
                        (r, (dst >> (count - 1)) & 1)
                    };
                    self.cf = last_out != 0;
                    if count == 1 {
                        self.of = (res ^ dst) & sign_bit(size) != 0;
                    }
                    self.set_szp(res, size);
                    self.write_op(mem, insn, 0, res)?;
                }
            }

            Bt | Bts | Btr | Btc => {
                let size = Self::op_size(insn, 0);
                let bits = size * 8;
                let offset = self.read_op(mem, insn, 1)?;
                if Self::is_mem(insn, 0) {
                    // With a memory destination an offset in a register is
                    // signed and addresses bits beyond the operand. An
                    // immediate one is taken modulo the operand's width.
                    let signed = if matches!(insn.ops[1], Op::Imm(_)) {
                        (offset % bits) as i32
                    } else {
                        sign_extend(offset, size) as i32
                    };
                    let word = signed.div_euclid(bits as i32);
                    let bit = signed.rem_euclid(bits as i32) as u32;
                    let addr = self.ea(insn).wrapping_add((word as u32).wrapping_mul(size));
                    let v = self.read_mem(mem, addr, size)?;
                    self.cf = (v >> bit) & 1 != 0;
                    let nv = match m {
                        Bts => v | (1 << bit),
                        Btr => v & !(1 << bit),
                        Btc => v ^ (1 << bit),
                        _ => v,
                    };
                    if m != Bt {
                        self.write_mem(mem, addr, size, nv)?;
                    }
                } else {
                    let bit = offset % bits;
                    let v = self.read_op(mem, insn, 0)?;
                    self.cf = (v >> bit) & 1 != 0;
                    let nv = match m {
                        Bts => v | (1 << bit),
                        Btr => v & !(1 << bit),
                        Btc => v ^ (1 << bit),
                        _ => v,
                    };
                    if m != Bt {
                        self.write_op(mem, insn, 0, nv)?;
                    }
                }
            }
            // `cpuid` here reports neither BMI nor LZCNT, and without them the
            // `F3` prefix of `tzcnt` and `lzcnt` is ignored.
            Bsf | Bsr | Tzcnt | Lzcnt => {
                let size = Self::op_size(insn, 0);
                let v = self.read_op(mem, insn, 1)? & mask(size);
                self.zf = v == 0;
                if v != 0 {
                    let idx = if matches!(m, Bsf | Tzcnt) {
                        v.trailing_zeros()
                    } else {
                        31 - v.leading_zeros()
                    };
                    self.write_op(mem, insn, 0, idx)?;
                }
            }

            Cbw => {
                let v = sign_extend(self.regs[EAX] & 0xff, 1) & 0xffff;
                self.regs[EAX] = (self.regs[EAX] & 0xffff_0000) | v;
            }
            Cwde => {
                self.regs[EAX] = sign_extend(self.regs[EAX] & 0xffff, 2);
            }
            Cwd => {
                let hi = if self.regs[EAX] & 0x8000 != 0 {
                    0xffff
                } else {
                    0
                };
                self.regs[EDX] = (self.regs[EDX] & 0xffff_0000) | hi;
            }
            Cdq => {
                self.regs[EDX] = if self.regs[EAX] & 0x8000_0000 != 0 {
                    0xffff_ffff
                } else {
                    0
                };
            }
            Xlatb => {
                let mut at = self.regs[EBX].wrapping_add(self.regs[EAX] & 0xff);
                if insn.addr16 {
                    at &= 0xffff;
                }
                let at = at.wrapping_add(self.seg_base(insn.seg));
                let v = mem.read_u8(at).map_err(Stop::Fault)?;
                self.reg_write(EAX as u8, Size::B1, u32::from(v));
            }
            Salc => {
                let v = if self.cf { 0xff } else { 0 };
                self.reg_write(EAX as u8, Size::B1, v);
            }

            Clc => self.cf = false,
            Stc => self.cf = true,
            Cmc => self.cf = !self.cf,
            Cld => self.df = false,
            Std => self.df = true,
            Sahf => {
                let ah = (self.regs[EAX] >> 8) & 0xff;
                self.cf = ah & 0x01 != 0;
                self.pf = ah & 0x04 != 0;
                self.af = ah & 0x10 != 0;
                self.zf = ah & 0x40 != 0;
                self.sf = ah & 0x80 != 0;
            }
            Lahf => {
                let mut ah = 0x02u32;
                if self.cf {
                    ah |= 0x01;
                }
                if self.pf {
                    ah |= 0x04;
                }
                if self.af {
                    ah |= 0x10;
                }
                if self.zf {
                    ah |= 0x40;
                }
                if self.sf {
                    ah |= 0x80;
                }
                self.regs[EAX] = (self.regs[EAX] & 0xffff_00ff) | (ah << 8);
            }

            // A far target names a code segment, which can be the 64-bit one:
            // it is not followed, taken from the instruction or from memory.
            Jmp | Call if is_far(insn) => return Err(Stop::Unsupported(ip, m)),
            Jmp => match insn.ops[0] {
                Op::Rel(t) => self.eip = t as u32,
                _ => self.eip = self.read_op(mem, insn, 0)?,
            },
            // Under a `66` prefix the return address and the target are 16
            // bits, which the decoder and `read_op` have cut the target to.
            Call => {
                let target = match insn.ops[0] {
                    Op::Rel(t) => t as u32,
                    _ => self.read_op(mem, insn, 0)?,
                };
                let ret = self.eip;
                if insn.osize == Size::B2 {
                    self.push16(mem, ret as u16)?;
                } else {
                    self.push32(mem, ret)?;
                }
                self.eip = target;
            }
            Ret => {
                let ret = if insn.osize == Size::B2 {
                    u32::from(self.pop16(mem)?)
                } else {
                    self.pop32(mem)?
                };
                if insn.op_count() == 1 {
                    let n = Self::imm(insn, 0) & 0xffff;
                    self.regs[ESP] = self.regs[ESP].wrapping_add(n);
                }
                self.eip = ret;
            }
            Retf => {
                // A far return in a packer stub is either a segment trick we do
                // not model or a corrupted stack; either way, continuing would
                // be guessing.
                return Err(Stop::Unsupported(ip, m));
            }
            Loop | Loope | Loopne => {
                self.count(ECX, insn, u32::MAX);
                let take = self.counted(ECX, insn) != 0
                    && match m {
                        Loope => self.zf,
                        Loopne => !self.zf,
                        _ => true,
                    };
                if take {
                    self.eip = Self::branch_target(insn).unwrap_or(self.eip);
                }
            }
            Jecxz => {
                if self.regs[ECX] == 0 {
                    self.eip = Self::branch_target(insn).unwrap_or(self.eip);
                }
            }
            Jcxz => {
                if self.regs[ECX] & 0xffff == 0 {
                    self.eip = Self::branch_target(insn).unwrap_or(self.eip);
                }
            }

            Int3 => return Err(Stop::Interrupt(3)),
            Int => {
                return Err(match Self::imm(insn, 0) as u8 {
                    n @ (3 | 4 | 0x2a..=0x2e) => Stop::Interrupt(n),
                    // The other gates are closed to ring 3, and Windows gives
                    // that fault as an access violation at the top address.
                    _ => Stop::Fault(Fault {
                        addr: u32::MAX,
                        write: false,
                    }),
                });
            }
            Int1 => return Err(Stop::Interrupt(1)),
            Into => {
                if self.of {
                    return Err(Stop::Interrupt(4));
                }
            }
            Ud0 | Ud1 | Ud2 => return Err(Stop::Invalid(ip)),

            // SSE4.2 `crc32`, the CRC-32C (Castagnoli) accumulator. Packers
            // use it as a cheap integrity check over what they just unpacked.
            Crc32 => {
                let size = Self::op_size(insn, 1);
                let src = self.read_op(mem, insn, 1)? & mask(size);
                let mut crc = self.read_op(mem, insn, 0)?;
                for i in 0..size {
                    crc ^= (src >> (i * 8)) & 0xff;
                    for _ in 0..8 {
                        crc = if crc & 1 != 0 {
                            (crc >> 1) ^ 0x82f6_3b78
                        } else {
                            crc >> 1
                        };
                    }
                }
                self.write_op(mem, insn, 0, crc)?;
            }
            Cpuid => {
                // A plausible Pentium-class CPU. Stubs read this to branch on
                // features; the values only have to be self-consistent.
                let leaf = self.regs[EAX];
                let (a, b, c, d) = match leaf {
                    0 => (1, 0x756e_6547, 0x6c65_746e, 0x4965_6e69), // "GenuineIntel"
                    1 => (0x0000_0f43, 0x0000_0800, 0x0000_0000, 0x0783_fbff),
                    _ => (0, 0, 0, 0),
                };
                self.regs[EAX] = a;
                self.regs[EBX] = b;
                self.regs[ECX] = c;
                self.regs[EDX] = d;
            }
            Rdtsc => {
                self.tsc = self.tsc.wrapping_add(0x1000);
                self.regs[EAX] = self.tsc as u32;
                self.regs[EDX] = (self.tsc >> 32) as u32;
            }

            // Port I/O and system instructions from ring 3: a fault the
            // program is expected to catch.
            In | Out | Insb | Insw | Insd | Outsb | Outsw | Outsd | Cli | Sti | Hlt | Clts
            | Invd | Wbinvd | Lgdt | Lidt | Lldt | Lmsw | Ltr | Rdmsr | Wrmsr => {
                return Err(Stop::Privileged(ip));
            }

            // Packed BCD. No compiler emits these; obfuscators do, precisely
            // because tools that skip them go wrong quietly.
            Daa | Das => {
                let al = self.regs[EAX] & 0xff;
                let mut res = al;
                let mut cf = self.cf || al > 0x99;
                let high = cf;
                let af = self.af || (al & 0x0f) > 9;
                if af {
                    res = if m == Daa {
                        res.wrapping_add(6)
                    } else {
                        // The borrow of this step is kept.
                        cf |= al < 6;
                        res.wrapping_sub(6)
                    };
                }
                if high {
                    res = if m == Daa {
                        res.wrapping_add(0x60)
                    } else {
                        res.wrapping_sub(0x60)
                    };
                }
                self.reg_write(EAX as u8, Size::B1, res);
                self.cf = cf;
                self.af = af;
                self.set_szp(res, 1);
            }
            Aaa | Aas => {
                let ax = self.regs[EAX] & 0xffff;
                let adjust = self.af || (ax & 0x0f) > 9;
                // The 6 goes into AX, so a carry out of AL reaches AH.
                let ax = match (adjust, m) {
                    (false, _) => ax,
                    (true, Aaa) => ax.wrapping_add(0x106),
                    (true, _) => ax.wrapping_sub(0x106),
                };
                self.reg_write(EAX as u8, Size::B2, ax & 0xff0f);
                self.cf = adjust;
                self.af = adjust;
                self.set_szp(ax & 0x0f, 1);
            }
            Aam | Aad => {
                let base = if insn.op_count() > 0 {
                    Self::imm(insn, 0) & 0xff
                } else {
                    10
                };
                let al = self.regs[EAX] & 0xff;
                let ah = (self.regs[EAX] >> 8) & 0xff;
                let (new_ah, new_al) = if m == Aam {
                    if base == 0 {
                        return Err(Stop::DivideError);
                    }
                    (al / base, al % base)
                } else {
                    (0, al.wrapping_add(ah.wrapping_mul(base)) & 0xff)
                };
                self.regs[EAX] = (self.regs[EAX] & 0xffff_0000) | (new_ah << 8) | new_al;
                self.set_szp(new_al, 1);
            }

            _ => {
                if let Some(taken) = self.cond(m) {
                    // jcc / setcc / cmovcc all decode to a condition; which of
                    // the three it is follows from the operand shape.
                    return self.conditional(mem, insn, taken).map(|_| 1);
                }
                if is_x87(m) {
                    return self.x87(mem, insn).map(|_| 1);
                }
                if self.simd(mem, insn)? {
                    return Ok(1);
                }
                return Err(Stop::Unsupported(ip, m));
            }
        }
        Ok(1)
    }

    fn conditional(&mut self, mem: &mut Mem, insn: &Insn, taken: bool) -> Result<(), Stop> {
        let name = insn.mn.name();
        if name.starts_with('J') {
            if taken {
                self.eip = Self::branch_target(insn).unwrap_or(self.eip);
            }
            Ok(())
        } else if name.starts_with("Set") {
            self.write_op(mem, insn, 0, taken as u32)
        } else {
            // cmovcc: the load happens either way on hardware, but only the
            // register write is architecturally visible.
            let v = self.read_op(mem, insn, 1)?;
            if taken {
                self.write_op(mem, insn, 0, v)?;
            }
            Ok(())
        }
    }

    // ---- helpers for the wide (EDX:EAX) forms ---------------------------

    fn store_wide(&mut self, full: u64, size: u32) {
        match size {
            1 => self.regs[EAX] = (self.regs[EAX] & 0xffff_0000) | (full as u32 & 0xffff),
            2 => {
                self.regs[EAX] = (self.regs[EAX] & 0xffff_0000) | (full as u32 & 0xffff);
                self.regs[EDX] = (self.regs[EDX] & 0xffff_0000) | ((full >> 16) as u32 & 0xffff);
            }
            _ => {
                self.regs[EAX] = full as u32;
                self.regs[EDX] = (full >> 32) as u32;
            }
        }
    }

    fn load_wide(&self, size: u32) -> u64 {
        match size {
            1 => (self.regs[EAX] & 0xffff) as u64,
            2 => (((self.regs[EDX] & 0xffff) as u64) << 16) | (self.regs[EAX] & 0xffff) as u64,
            _ => ((self.regs[EDX] as u64) << 32) | self.regs[EAX] as u64,
        }
    }

    fn load_wide_signed(&self, size: u32) -> i64 {
        match size {
            1 => (self.regs[EAX] & 0xffff) as u16 as i16 as i64,
            2 => {
                let v = ((self.regs[EDX] & 0xffff) << 16) | (self.regs[EAX] & 0xffff);
                v as i32 as i64
            }
            _ => (((self.regs[EDX] as u64) << 32) | self.regs[EAX] as u64) as i64,
        }
    }

    fn store_quot_rem(&mut self, q: u32, r: u32, size: u32) {
        match size {
            1 => self.regs[EAX] = (self.regs[EAX] & 0xffff_0000) | (q & 0xff) | ((r & 0xff) << 8),
            2 => {
                self.regs[EAX] = (self.regs[EAX] & 0xffff_0000) | (q & 0xffff);
                self.regs[EDX] = (self.regs[EDX] & 0xffff_0000) | (r & 0xffff);
            }
            _ => {
                self.regs[EAX] = q;
                self.regs[EDX] = r;
            }
        }
    }

    fn shift(&mut self, mem: &mut Mem, insn: &Insn, m: Mn) -> Result<(), Stop> {
        use m::*;
        let size = Self::op_size(insn, 0);
        let bits = size * 8;
        let raw = if insn.op_count() >= 2 {
            self.read_op(mem, insn, 1)?
        } else {
            1
        };
        let count = raw & 0x1f;
        if count == 0 {
            return Ok(());
        }
        let v = self.read_op(mem, insn, 0)? & mask(size);
        let res = match m {
            Shl | Sal => {
                let r = (v << count.min(31)) & mask(size);
                self.cf = count <= bits && ((v >> (bits - count.min(bits))) & 1) != 0;
                if count == 1 {
                    self.of = ((r ^ v) & sign_bit(size)) != 0;
                }
                r
            }
            Shr => {
                let r = v >> count.min(31);
                self.cf = count <= bits && ((v >> (count - 1)) & 1) != 0;
                if count == 1 {
                    self.of = v & sign_bit(size) != 0;
                }
                r
            }
            Sar => {
                let sv = sign_extend(v, size) as i32;
                let r = (sv >> count.min(31)) as u32 & mask(size);
                self.cf = ((sv >> (count.min(31) - 1)) & 1) != 0;
                if count == 1 {
                    self.of = false;
                }
                r
            }
            Rol => {
                let c = count % bits;
                let r = if c == 0 {
                    v
                } else {
                    ((v << c) | (v >> (bits - c))) & mask(size)
                };
                self.cf = r & 1 != 0;
                if count == 1 {
                    // MSB of the result xor the bit rotated into CF.
                    self.of = (r & sign_bit(size) != 0) != self.cf;
                }
                r
            }
            Ror => {
                let c = count % bits;
                let r = if c == 0 {
                    v
                } else {
                    ((v >> c) | (v << (bits - c))) & mask(size)
                };
                self.cf = r & sign_bit(size) != 0;
                if count == 1 {
                    let top_two = r >> (bits - 2);
                    self.of = (top_two & 1) != ((top_two >> 1) & 1);
                }
                r
            }
            Rcl | Rcr => {
                // Rotate through carry: (size*8 + 1) bits wide.
                let width = bits + 1;
                let c = count % width;
                let mut acc = ((self.cf as u64) << bits) | v as u64;
                for _ in 0..c {
                    if m == Rcl {
                        let top = (acc >> bits) & 1;
                        acc = ((acc << 1) & ((1u64 << width) - 1)) | top;
                    } else {
                        let bot = acc & 1;
                        acc = (acc >> 1) | (bot << bits);
                    }
                }
                self.cf = (acc >> bits) & 1 != 0;
                let r = (acc as u32) & mask(size);
                if count == 1 {
                    let msb = r & sign_bit(size) != 0;
                    self.of = if m == Rcl {
                        msb != self.cf
                    } else {
                        msb != (r & (sign_bit(size) >> 1) != 0)
                    };
                }
                r
            }
            _ => unreachable!("shift dispatch"),
        };
        if !matches!(m, Rol | Ror | Rcl | Rcr) {
            self.set_szp(res, size);
        }
        self.write_op(mem, insn, 0, res)
    }

    /// The iterations a faulting `rep` string operation completed, once.
    pub fn take_partial_ticks(&mut self) -> u64 {
        std::mem::take(&mut self.partial_ticks)
    }

    // ---- string primitives ---------------------------------------------

    /// Execute a `movs`/`stos`/`lods`/`scas`/`cmps`, honouring `rep`. Returns
    /// `None` when the instruction is not a string primitive, so the caller can
    /// fall through to the ordinary dispatch.
    fn string_op(&mut self, mem: &mut Mem, insn: &Insn) -> Result<Option<u64>, Stop> {
        use m::*;
        // The SSE forms fall through to the caller's vector dispatch.
        if !is_string_op(insn) {
            return Ok(None);
        }
        let (kind, size) = match insn.mn {
            Movsb => (StrOp::Movs, 1),
            Movsw => (StrOp::Movs, 2),
            Movsd => (StrOp::Movs, 4),
            Stosb => (StrOp::Stos, 1),
            Stosw => (StrOp::Stos, 2),
            Stosd => (StrOp::Stos, 4),
            Lodsb => (StrOp::Lods, 1),
            Lodsw => (StrOp::Lods, 2),
            Lodsd => (StrOp::Lods, 4),
            Scasb => (StrOp::Scas, 1),
            Scasw => (StrOp::Scas, 2),
            Scasd => (StrOp::Scas, 4),
            Cmpsb => (StrOp::Cmps, 1),
            Cmpsw => (StrOp::Cmps, 2),
            Cmpsd => (StrOp::Cmps, 4),
            _ => return Ok(None),
        };
        let step: i64 = if self.df { -(size as i64) } else { size as i64 };
        let delta = step as u32;
        let repeat = insn.rep || insn.repne;
        // An override moves the source; the destination is always `es:`.
        let base = self.seg_base(insn.seg);
        let mut ticks = 0u64;
        loop {
            if repeat && self.counted(ECX, insn) == 0 {
                break;
            }
            let src = self.counted(ESI, insn).wrapping_add(base);
            let dst = self.counted(EDI, insn);
            let one = (|| -> Result<(), Stop> {
                match kind {
                    StrOp::Movs => {
                        let v = self.read_mem(mem, src, size)?;
                        self.write_mem(mem, dst, size, v)?;
                        self.count(ESI, insn, delta);
                        self.count(EDI, insn, delta);
                    }
                    StrOp::Stos => {
                        let v = self.regs[EAX] & mask(size);
                        self.write_mem(mem, dst, size, v)?;
                        self.count(EDI, insn, delta);
                    }
                    StrOp::Lods => {
                        let v = self.read_mem(mem, src, size)?;
                        let keep = self.regs[EAX] & !mask(size);
                        self.regs[EAX] = keep | v;
                        self.count(ESI, insn, delta);
                    }
                    StrOp::Scas => {
                        let a = self.regs[EAX] & mask(size);
                        let b = self.read_mem(mem, dst, size)?;
                        self.flags_sub(a, b, 0, size);
                        self.count(EDI, insn, delta);
                    }
                    StrOp::Cmps => {
                        let a = self.read_mem(mem, src, size)?;
                        let b = self.read_mem(mem, dst, size)?;
                        self.flags_sub(a, b, 0, size);
                        self.count(ESI, insn, delta);
                        self.count(EDI, insn, delta);
                    }
                }
                Ok(())
            })();
            if let Err(stop) = one {
                // A handler may resume the instruction where it faulted, so
                // the iterations already done are still work done.
                self.partial_ticks = self.partial_ticks.saturating_add(ticks);
                return Err(stop);
            }
            ticks += 1;
            if !repeat {
                break;
            }
            self.count(ECX, insn, u32::MAX);
            // `repe`/`repne` also stop on the comparison result. For the
            // non-comparing primitives the F3 prefix is a plain `rep`.
            if matches!(kind, StrOp::Scas | StrOp::Cmps) {
                let stop = if insn.repne { self.zf } else { !self.zf };
                if stop {
                    break;
                }
            }
        }
        Ok(Some(ticks.max(1)))
    }

    // ---- MMX / SSE -------------------------------------------------------

    /// The SIMD subset packers actually use, which is SIMD as a *block move*:
    /// `movdqu`/`movq` shift 16 bytes at a time where a `rep movsd` would shift
    /// 4, and `pxor` is how a decryptor applies a key to a whole block. The
    /// arithmetic-heavy parts of SSE do not appear in unpacking stubs and are
    /// not implemented.
    ///
    /// Returns `false` when the instruction is not one of these, so the caller
    /// reports it unimplemented rather than executing something else.
    fn simd(&mut self, mem: &mut Mem, insn: &Insn) -> Result<bool, Stop> {
        use m::*;
        let m = insn.mn;
        /// How many bytes a register operand holds.
        fn width(op: Op) -> usize {
            match op {
                Op::Xmm(_) => 16,
                Op::Mmx(_) => 8,
                _ => 4,
            }
        }
        match m {
            Emms | Femms | Sfence | Lfence | Mfence => Ok(true),
            Movd | Movq | Movdqa | Movdqu | Movaps | Movups | Movapd | Movupd | Movntdq
            | Movntq | Movntps | Lddqu | Movss | Movsd => {
                // Width comes from the *narrower* end: `movd` between an XMM
                // register and memory moves four bytes, not sixteen. The
                // mnemonics that name their own width say so regardless.
                let n = match m {
                    Movd | Movss => 4,
                    Movq | Movsd => 8,
                    _ => match (insn.ops[0], insn.ops[1]) {
                        (a, b) if !Self::is_mem(insn, 0) && !Self::is_mem(insn, 1) => {
                            width(a).min(width(b))
                        }
                        // The memory operand's real width, not clamped to a
                        // register's: `movdqa xmm0, [esi]` moves sixteen bytes,
                        // and moving four would leave the rest of the
                        // destination stale.
                        _ => Self::mem_width(insn) as usize,
                    },
                };
                let v = self.read_simd(mem, insn, 1, n)?;
                // `movss`/`movsd` between two XMM registers MERGE: the low lane
                // is replaced and the rest of the destination is left alone.
                // Only the load-from-memory form zero-extends. `write_simd`
                // always zeroes first, which is right for every other mnemonic
                // here and wrong for this one pair: a stub using the merge form
                // to assemble a value lane by lane would have each earlier lane
                // wiped by the next write.
                let merges = matches!(m, Movss | Movsd)
                    && matches!(insn.ops[0], Op::Xmm(_))
                    && matches!(insn.ops[1], Op::Xmm(_));
                if merges && let Op::Xmm(r) = insn.ops[0] {
                    self.xmm[r as usize & 7][..n].copy_from_slice(&v[..n]);
                    return Ok(true);
                }
                self.write_simd(mem, insn, 0, &v)?;
                Ok(true)
            }
            // Lane shuffles and whole-register shifts: how SSE code moves bytes
            // around after loading them, and therefore part of the same
            // block-move idiom.
            Pshufd | Pshufw | Pshuflw | Pshufhw => {
                let n = if matches!(insn.ops[0], Op::Xmm(_)) {
                    16
                } else {
                    8
                };
                let src = self.read_simd(mem, insn, 1, n)?;
                let order = Self::imm(insn, 2) as u8;
                let mut out = [0u8; 16];
                out[..n].copy_from_slice(&src[..n]);
                match m {
                    // Four 32-bit lanes selected by two bits each.
                    Pshufd => {
                        for lane in 0..4 {
                            let pick = ((order >> (lane * 2)) & 3) as usize;
                            out[lane * 4..lane * 4 + 4]
                                .copy_from_slice(&src[pick * 4..pick * 4 + 4]);
                        }
                    }
                    // Four 16-bit lanes, over the whole MMX register or over
                    // the low/high half of an XMM one.
                    Pshufw => {
                        for lane in 0..4 {
                            let pick = ((order >> (lane * 2)) & 3) as usize;
                            out[lane * 2..lane * 2 + 2]
                                .copy_from_slice(&src[pick * 2..pick * 2 + 2]);
                        }
                    }
                    Pshuflw => {
                        for lane in 0..4 {
                            let pick = ((order >> (lane * 2)) & 3) as usize;
                            out[lane * 2..lane * 2 + 2]
                                .copy_from_slice(&src[pick * 2..pick * 2 + 2]);
                        }
                    }
                    _ => {
                        for lane in 0..4 {
                            let pick = ((order >> (lane * 2)) & 3) as usize;
                            out[8 + lane * 2..8 + lane * 2 + 2]
                                .copy_from_slice(&src[8 + pick * 2..8 + pick * 2 + 2]);
                        }
                    }
                }
                self.write_simd(mem, insn, 0, &out[..n])?;
                Ok(true)
            }
            Pslldq | Psrldq => {
                let src = self.read_simd(mem, insn, 0, 16)?;
                let by = (Self::imm(insn, 1) as usize).min(16);
                let mut out = [0u8; 16];
                if m == Pslldq {
                    out[by..].copy_from_slice(&src[..16 - by]);
                } else {
                    out[..16 - by].copy_from_slice(&src[by..]);
                }
                self.write_simd(mem, insn, 0, &out)?;
                Ok(true)
            }
            Punpcklbw | Punpcklwd | Punpckldq | Punpcklqdq => {
                let n = if matches!(insn.ops[0], Op::Xmm(_)) {
                    16
                } else {
                    8
                };
                let a = self.read_simd(mem, insn, 0, n)?;
                let b = self.read_simd(mem, insn, 1, n)?;
                let unit = match m {
                    Punpcklbw => 1,
                    Punpcklwd => 2,
                    Punpckldq => 4,
                    _ => 8,
                };
                let mut out = [0u8; 16];
                let mut w = 0;
                let mut r = 0;
                while w + 2 * unit <= n {
                    out[w..w + unit].copy_from_slice(&a[r..r + unit]);
                    out[w + unit..w + 2 * unit].copy_from_slice(&b[r..r + unit]);
                    w += 2 * unit;
                    r += unit;
                }
                self.write_simd(mem, insn, 0, &out[..n])?;
                Ok(true)
            }
            Pxor | Por | Pand | Pandn | Paddb | Paddw | Paddd | Paddq | Psubb | Psubw | Psubd
            | Psubq | Pcmpeqb | Pcmpeqw | Pcmpeqd => {
                let n = if matches!(insn.ops[0], Op::Xmm(_)) {
                    16
                } else {
                    8
                };
                let a = self.read_simd(mem, insn, 0, n)?;
                let b = self.read_simd(mem, insn, 1, n)?;
                let mut out = [0u8; 16];
                match m {
                    Pxor => lanes8(&a, &b, &mut out, n, |x, y| x ^ y),
                    Por => lanes8(&a, &b, &mut out, n, |x, y| x | y),
                    Pand => lanes8(&a, &b, &mut out, n, |x, y| x & y),
                    Pandn => lanes8(&a, &b, &mut out, n, |x, y| !x & y),
                    Paddb => lanes8(&a, &b, &mut out, n, |x, y| x.wrapping_add(y)),
                    Psubb => lanes8(&a, &b, &mut out, n, |x, y| x.wrapping_sub(y)),
                    Pcmpeqb => lanes8(&a, &b, &mut out, n, |x, y| if x == y { 0xff } else { 0 }),
                    Paddw => lanes16(&a, &b, &mut out, n, |x, y| x.wrapping_add(y)),
                    Psubw => lanes16(&a, &b, &mut out, n, |x, y| x.wrapping_sub(y)),
                    Pcmpeqw => lanes16(&a, &b, &mut out, n, |x, y| if x == y { 0xffff } else { 0 }),
                    Paddd => lanes32(&a, &b, &mut out, n, |x, y| x.wrapping_add(y)),
                    Psubd => lanes32(&a, &b, &mut out, n, |x, y| x.wrapping_sub(y)),
                    Pcmpeqd => lanes32(
                        &a,
                        &b,
                        &mut out,
                        n,
                        |x, y| if x == y { 0xffff_ffff } else { 0 },
                    ),
                    Paddq => lanes64(&a, &b, &mut out, n, |x, y| x.wrapping_add(y)),
                    _ => lanes64(&a, &b, &mut out, n, |x, y| x.wrapping_sub(y)),
                }
                self.write_simd(mem, insn, 0, &out[..n])?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Read `n` bytes of operand `i`, from a vector register, a general
    /// register or memory.
    fn read_simd(&self, mem: &mut Mem, insn: &Insn, i: usize, n: usize) -> Result<Vec<u8>, Stop> {
        let mut out = vec![0u8; n];
        match insn.ops[i] {
            Op::Xmm(r) => {
                let src = &self.xmm[r as usize & 7];
                out.copy_from_slice(&src[..n.min(16)]);
            }
            Op::Mmx(r) => {
                let b = self.mmx[r as usize & 7].to_le_bytes();
                out[..n.min(8)].copy_from_slice(&b[..n.min(8)]);
            }
            Op::Reg(r, size) => {
                let v = self.reg_read(r, size).to_le_bytes();
                out[..n.min(4)].copy_from_slice(&v[..n.min(4)]);
            }
            Op::Mem { .. } | Op::MemWide { .. } => {
                let a = self.ea(insn);
                mem.read_into(a, &mut out).map_err(Stop::Fault)?;
            }
            Op::Imm(v) => {
                let b = v.to_le_bytes();
                out[..n.min(8)].copy_from_slice(&b[..n.min(8)]);
            }
            _ => return Err(Stop::Unsupported(self.eip, insn.mn)),
        }
        Ok(out)
    }

    fn write_simd(&mut self, mem: &mut Mem, insn: &Insn, i: usize, v: &[u8]) -> Result<(), Stop> {
        match insn.ops[i] {
            Op::Xmm(r) => {
                // A write narrower than the register zeroes the rest, which is
                // what `movd xmm0, eax` does.
                let dst = &mut self.xmm[r as usize & 7];
                *dst = [0u8; 16];
                dst[..v.len().min(16)].copy_from_slice(&v[..v.len().min(16)]);
                Ok(())
            }
            Op::Mmx(r) => {
                let mut b = [0u8; 8];
                b[..v.len().min(8)].copy_from_slice(&v[..v.len().min(8)]);
                self.mmx[r as usize & 7] = u64::from_le_bytes(b);
                Ok(())
            }
            Op::Reg(r, size) => {
                let mut b = [0u8; 4];
                b[..v.len().min(4)].copy_from_slice(&v[..v.len().min(4)]);
                self.reg_write(r, size, u32::from_le_bytes(b));
                Ok(())
            }
            Op::Mem { .. } | Op::MemWide { .. } => {
                let a = self.ea(insn);
                mem.write_whole(a, v).map_err(Stop::Fault)
            }
            _ => Err(Stop::Unsupported(self.eip, insn.mn)),
        }
    }

    // ---- x87 ------------------------------------------------------------

    /// The x87 subset packer stubs actually use. Two things matter here: stubs
    /// move 64-bit values through the FPU stack as a cheap wide load/store, and
    /// they read back the FPU instruction pointer via `fnstenv` to learn their
    /// own address ("GetPC"). A value that is only moved keeps all its bits
    /// ([`X87`]). Arithmetic is emulated in `f64`; an operand or a result an
    /// `f64` does not hold, and anything outside the subset, sets
    /// `fpu_approximated`, which the run reports so a caller can weigh a dump
    /// that rests on arithmetic this emulator did not perform.
    fn x87(&mut self, mem: &mut Mem, insn: &Insn) -> Result<(), Stop> {
        use m::*;
        let m = insn.mn;
        // The stored FPU IP is the address of the last *arithmetic* x87
        // instruction; the control ones (`fnstenv`, `fldcw`, ...) do not update
        // it, which is precisely what the GetPC trick relies on.
        if !matches!(
            m,
            Fninit | Fnclex | Fnstenv | Fldenv | Fnstcw | Fldcw | Fnstsw
        ) {
            self.fpu_last_ip = self.eip.wrapping_sub(insn.len as u32);
        }
        match m {
            Fninit => {
                self.fpu = [X87::default(); 8];
                self.fpu_top = 0;
                self.fpu_cc = 0;
                self.fpu_cw = 0x037f;
                self.fpu_last_ip = 0;
            }
            Fnclex => {}
            Fldz => self.fpu_push(0.0),
            Fld1 => self.fpu_push(1.0),
            Fld => {
                let v = match insn.ops[0] {
                    Op::St(_) => self.fpu_get(Self::st_index(insn, 0)),
                    _ => {
                        let a = self.ea(insn);
                        self.read_float(mem, a, Self::mem_width(insn))?
                    }
                };
                self.fpu_push(v);
            }
            Fild => {
                let a = self.ea(insn);
                let size = Self::mem_width(insn);
                let v = match size {
                    2 => i64::from(mem.read_u16(a).map_err(Stop::Fault)? as i16),
                    4 => i64::from(mem.read_u32(a).map_err(Stop::Fault)? as i32),
                    _ => {
                        let lo = mem.read_u32(a).map_err(Stop::Fault)? as u64;
                        let hi = mem.read_u32(a.wrapping_add(4)).map_err(Stop::Fault)? as u64;
                        ((hi << 32) | lo) as i64
                    }
                };
                self.fpu_push(X87 {
                    v: v as f64,
                    loaded: Loaded::Int(v),
                });
            }
            Fst | Fstp => {
                let v = self.fpu_get(0);
                match insn.ops[0] {
                    Op::St(_) => {
                        let n = Self::st_index(insn, 0);
                        self.fpu_set(n, v);
                    }
                    _ => {
                        let a = self.ea(insn);
                        self.write_float(mem, a, Self::mem_width(insn), v)?;
                    }
                }
                if m == Fstp {
                    self.fpu_pop();
                }
            }
            Fist | Fistp | Fisttp => {
                let v = self.fpu_get(0);
                let a = self.ea(insn);
                let size = Self::mem_width(insn);
                // By the rounding the control word selects. What does not fit
                // is stored as the lowest integer of the width.
                let i = match v.loaded {
                    Loaded::Int(i) => i128::from(i),
                    _ => {
                        self.fpu_approximated |= !v.exact();
                        let rounded = match (self.fpu_cw >> 10) & 3 {
                            _ if m == Fisttp => v.v.trunc(),
                            0 => v.v.round_ties_even(),
                            1 => v.v.floor(),
                            2 => v.v.ceil(),
                            _ => v.v.trunc(),
                        };
                        if rounded.is_nan() {
                            i128::MAX
                        } else {
                            rounded as i128
                        }
                    }
                };
                let b = match size {
                    2 => i16::try_from(i).unwrap_or(i16::MIN).to_le_bytes().to_vec(),
                    4 => i32::try_from(i).unwrap_or(i32::MIN).to_le_bytes().to_vec(),
                    _ => i64::try_from(i).unwrap_or(i64::MIN).to_le_bytes().to_vec(),
                };
                mem.write_whole(a, &b).map_err(Stop::Fault)?;
                if m != Fist {
                    self.fpu_pop();
                }
            }
            Fxch => {
                let n = if insn.op_count() > 0 {
                    Self::st_index(insn, 0)
                } else {
                    1
                };
                let a = self.fpu_get(0);
                let b = self.fpu_get(n);
                self.fpu_set(0, b);
                self.fpu_set(n, a);
            }
            Fincstp => self.fpu_top = (self.fpu_top + 1) % 8,
            Fdecstp => self.fpu_top = (self.fpu_top + 7) % 8,
            Ffree | Ffreep => {
                if m == Ffreep {
                    self.fpu_pop();
                }
            }
            Fnstenv => {
                // 28-byte protected-mode environment. Only the FPU instruction
                // pointer at offset 12 is meaningful to a stub.
                let a = self.ea(insn);
                let mut env = [0u8; 28];
                env[0..2].copy_from_slice(&self.fpu_cw.to_le_bytes());
                env[4..6].copy_from_slice(&self.fpu_status().to_le_bytes());
                env[8..10].copy_from_slice(&0xffffu16.to_le_bytes()); // tag word
                env[12..16].copy_from_slice(&self.fpu_last_ip.to_le_bytes());
                mem.write_whole(a, &env).map_err(Stop::Fault)?;
            }
            Fldenv => {
                let a = self.ea(insn);
                self.fpu_cw = mem.read_u16(a).map_err(Stop::Fault)?;
            }
            Fnstcw => {
                let a = self.ea(insn);
                mem.write_u16(a, self.fpu_cw).map_err(Stop::Fault)?;
            }
            Fldcw => {
                let a = self.ea(insn);
                self.fpu_cw = mem.read_u16(a).map_err(Stop::Fault)?;
            }
            Fnstsw => {
                let sw = self.fpu_status();
                if Self::is_mem(insn, 0) {
                    let a = self.ea(insn);
                    mem.write_u16(a, sw).map_err(Stop::Fault)?;
                } else {
                    // `fnstsw ax`, which the decoder reports without operand.
                    self.reg_write(EAX as u8, Size::B2, u32::from(sw));
                }
            }
            Fadd | Fsub | Fsubr | Fmul | Fdiv | Fdivr | Faddp | Fsubp | Fsubrp | Fmulp | Fdivp
            | Fdivrp => {
                let (dst_idx, rhs) = if Self::is_mem(insn, 0) {
                    let a = self.ea(insn);
                    (0, self.read_float(mem, a, Self::mem_width(insn))?.v)
                } else {
                    // Two registers, destination first.
                    (
                        Self::st_index(insn, 0),
                        self.fpu_value(Self::st_index(insn, 1)),
                    )
                };
                let lhs = self.fpu_value(dst_idx);
                let r = match m {
                    Fadd | Faddp => lhs + rhs,
                    Fsub | Fsubp => lhs - rhs,
                    Fsubr | Fsubrp => rhs - lhs,
                    Fmul | Fmulp => lhs * rhs,
                    Fdiv | Fdivp => lhs / rhs,
                    _ => rhs / lhs,
                };
                // What the `f64` lost of the result, 0 when it holds it whole.
                let lost = match m {
                    Fadd | Faddp => sum_error(lhs, rhs, r),
                    Fsub | Fsubp => sum_error(lhs, -rhs, r),
                    Fsubr | Fsubrp => sum_error(rhs, -lhs, r),
                    Fmul | Fmulp => lhs.mul_add(rhs, -r),
                    Fdiv | Fdivp => r.mul_add(rhs, -lhs),
                    _ => r.mul_add(lhs, -rhs),
                };
                self.note_rounding(r, lost);
                self.fpu_set(dst_idx, r);
                if matches!(m, Faddp | Fsubp | Fsubrp | Fmulp | Fdivp | Fdivrp) {
                    self.fpu_pop();
                }
            }
            Fchs => {
                let v = -self.fpu_value(0);
                self.fpu_set(0, v);
            }
            Fabs => {
                let v = self.fpu_value(0).abs();
                self.fpu_set(0, v);
            }
            Fsqrt => {
                let of = self.fpu_value(0);
                let v = of.sqrt();
                self.note_rounding(v, v.mul_add(v, -of));
                self.fpu_set(0, v);
            }
            Fldpi => self.fpu_push_extended(0xc90f_daa2_2168_c235, 0x4000),
            Fldl2t => self.fpu_push_extended(0xd49a_784b_cd1b_8afe, 0x4000),
            Fldl2e => self.fpu_push_extended(0xb8aa_3b29_5c17_f0bc, 0x3fff),
            Fldlg2 => self.fpu_push_extended(0x9a20_9a84_fbcf_f799, 0x3ffd),
            Fldln2 => self.fpu_push_extended(0xb172_17f7_d1cf_79ac, 0x3ffe),
            Fcom | Fcomp | Fcompp | Fucom | Fucomp | Fucompp | Ficom | Ficomp | Ftst | Fcomi
            | Fcomip | Fucomi | Fucomip => {
                let rhs = if m == Ftst {
                    0.0
                } else if Self::is_mem(insn, 0) {
                    let a = self.ea(insn);
                    match (m, Self::mem_width(insn)) {
                        (Ficom | Ficomp, 2) => {
                            f64::from(mem.read_u16(a).map_err(Stop::Fault)? as i16)
                        }
                        (Ficom | Ficomp, _) => {
                            f64::from(mem.read_u32(a).map_err(Stop::Fault)? as i32)
                        }
                        (_, width) => self.read_float(mem, a, width)?.v,
                    }
                } else if matches!(m, Fcompp | Fucompp) {
                    self.fpu_value(1)
                } else {
                    self.fpu_value(Self::st_index(insn, 0))
                };
                let lhs = self.fpu_value(0);
                let (unordered, equal, less) =
                    (lhs.is_nan() || rhs.is_nan(), lhs == rhs, lhs < rhs);
                let (zf, pf, cf) = (equal || unordered, unordered, less || unordered);
                if matches!(m, Fcomi | Fcomip | Fucomi | Fucomip) {
                    (self.zf, self.pf, self.cf) = (zf, pf, cf);
                    (self.of, self.sf, self.af) = (false, false, false);
                } else {
                    // C3, C2 and C0.
                    self.fpu_cc = u16::from(zf) << 14 | u16::from(pf) << 10 | u16::from(cf) << 8;
                }
                if matches!(
                    m,
                    Fcomp | Fucomp | Ficomp | Fcomip | Fucomip | Fcompp | Fucompp
                ) {
                    self.fpu_pop();
                }
                if matches!(m, Fcompp | Fucompp) {
                    self.fpu_pop();
                }
            }
            Fcmovb | Fcmove | Fcmovbe | Fcmovu | Fcmovnb | Fcmovne | Fcmovnbe | Fcmovnu => {
                let moves = match m {
                    Fcmovb => self.cf,
                    Fcmove => self.zf,
                    Fcmovbe => self.cf || self.zf,
                    Fcmovu => self.pf,
                    Fcmovnb => !self.cf,
                    Fcmovne => !self.zf,
                    Fcmovnbe => !self.cf && !self.zf,
                    _ => !self.pf,
                };
                if moves {
                    let v = self.fpu_get(Self::st_index(insn, 0));
                    self.fpu_set(0, v);
                }
            }
            // Not computed, but the stack is as deep as it would be.
            Fptan | Fsincos | Fxtract => {
                self.fpu_approximated = true;
                self.fpu_push(1.0);
            }
            Fyl2x | Fyl2xp1 | Fpatan => {
                self.fpu_approximated = true;
                self.fpu_pop();
            }
            _ => {
                // Transcendentals and the rest are skipped, and the
                // run is marked approximated. The mark reaches the caller in
                // `Report::fpu_approximated`: a stub whose result depended on
                // one of these took a path the emulator did not, so anything
                // built afterwards is suspect even when it looks like a payload.
                self.fpu_approximated = true;
            }
        }
        Ok(())
    }

    fn fpu_push(&mut self, v: impl Into<X87>) {
        self.fpu_top = (self.fpu_top + 7) % 8;
        self.fpu[self.fpu_top] = v.into();
    }
    fn fpu_pop(&mut self) {
        self.fpu_top = (self.fpu_top + 1) % 8;
    }
    fn fpu_get(&self, i: usize) -> X87 {
        self.fpu[(self.fpu_top + i) % 8]
    }
    /// ST(i) to compute with.
    fn fpu_value(&mut self, i: usize) -> f64 {
        let slot = self.fpu_get(i);
        self.fpu_approximated |= !slot.exact();
        slot.v
    }
    fn fpu_set(&mut self, i: usize, v: impl Into<X87>) {
        let idx = (self.fpu_top + i) % 8;
        self.fpu[idx] = v.into();
    }
    /// Mark the run when the processor would have rounded `r` otherwise: it did
    /// not fit an `f64`, and the control word asks for something else than
    /// 53 bits to the nearest.
    fn note_rounding(&mut self, r: f64, lost: f64) {
        self.fpu_approximated |= r.is_finite() && lost != 0.0 && self.fpu_cw & 0xf00 != 0x200;
    }
    fn fpu_push_extended(&mut self, signif: u64, se: u16) {
        self.fpu_push(X87 {
            v: from_extended(signif, se),
            loaded: Loaded::Ext(signif, se),
        });
    }
    /// The status word: the top of the stack, and what the last comparison
    /// left in the condition bits.
    fn fpu_status(&self) -> u16 {
        (self.fpu_top as u16) << 11 | self.fpu_cc
    }

    fn read_float(&self, mem: &mut Mem, addr: u32, size: u32) -> Result<X87, Stop> {
        match size {
            4 => Ok(f64::from(f32::from_bits(mem.read_u32(addr).map_err(Stop::Fault)?)).into()),
            8 => {
                let lo = mem.read_u32(addr).map_err(Stop::Fault)? as u64;
                let hi = mem.read_u32(addr.wrapping_add(4)).map_err(Stop::Fault)? as u64;
                Ok(f64::from_bits((hi << 32) | lo).into())
            }
            _ => {
                let lo = mem.read_u32(addr).map_err(Stop::Fault)? as u64;
                let hi = mem.read_u32(addr.wrapping_add(4)).map_err(Stop::Fault)? as u64;
                let se = mem.read_u16(addr.wrapping_add(8)).map_err(Stop::Fault)?;
                let signif = (hi << 32) | lo;
                Ok(X87 {
                    v: from_extended(signif, se),
                    loaded: Loaded::Ext(signif, se),
                })
            }
        }
    }

    fn write_float(&mut self, mem: &mut Mem, addr: u32, size: u32, v: X87) -> Result<(), Stop> {
        match size {
            4 => {
                // Rounded twice when the `f64` was already a rounding.
                self.fpu_approximated |= !v.exact();
                mem.write_u32(addr, (v.v as f32).to_bits())
            }
            8 => mem.write_whole(addr, &v.v.to_bits().to_le_bytes()),
            _ => {
                let (signif, se) = match v.loaded {
                    Loaded::Float => extended(v.v),
                    Loaded::Int(0) => (0, 0),
                    Loaded::Int(i) => {
                        let magnitude = i.unsigned_abs();
                        let shift = magnitude.leading_zeros();
                        let sign = if i < 0 { 0x8000 } else { 0 };
                        (magnitude << shift, sign | (16383 + 63 - shift as u16))
                    }
                    Loaded::Ext(signif, se) => (signif, se),
                };
                let mut b = [0u8; 10];
                b[..8].copy_from_slice(&signif.to_le_bytes());
                b[8..10].copy_from_slice(&se.to_le_bytes());
                mem.write_whole(addr, &b)
            }
        }
        .map_err(Stop::Fault)
    }
}

/// What the rounded sum `r` of two numbers lost (Knuth's two-sum).
fn sum_error(a: f64, b: f64, r: f64) -> f64 {
    let part = r - a;
    (a - (r - part)) + (b - part)
}

/// The 80-bit form of an `f64`: the significand, then sign and exponent.
fn extended(v: f64) -> (u64, u16) {
    const INTEGER_BIT: u64 = 1 << 63;
    let bits = v.to_bits();
    let sign = ((bits >> 63) as u16) << 15;
    let exp = (bits >> 52) as u16 & 0x7ff;
    let fraction = (bits & ((1 << 52) - 1)) << 11;
    match exp {
        0 if fraction == 0 => (0, sign),
        // A subnormal, which the wider exponent holds normalised.
        0 => {
            let shift = fraction.leading_zeros();
            (fraction << shift, sign | (16383 - 1022 - shift as u16))
        }
        0x7ff => (INTEGER_BIT | fraction, sign | 0x7fff),
        _ => (INTEGER_BIT | fraction, sign | (exp + 16383 - 1023)),
    }
}

/// The nearest `f64` to an 80-bit value.
fn from_extended(signif: u64, se: u16) -> f64 {
    let sign = if se & 0x8000 != 0 { -1.0 } else { 1.0 };
    let exp = i32::from(se & 0x7fff);
    if exp == 0x7fff {
        return if signif << 1 == 0 {
            sign * f64::INFINITY
        } else {
            f64::NAN
        };
    }
    // In two steps, as the power alone can be out of range.
    let exp = exp - 16383 - 63;
    let half = exp / 2;
    sign * (signif as f64) * (2f64).powi(half) * (2f64).powi(exp - half)
}

/// Whether an instruction is a string primitive. `movsd` and `cmpsd` also name
/// an SSE scalar double; the string forms take their operands implicitly, so
/// having none is what tells them apart.
#[allow(non_upper_case_globals)]
fn is_string_op(insn: &Insn) -> bool {
    use m::*;
    insn.op_count() == 0
        && matches!(
            insn.mn,
            Movsb
                | Movsw
                | Movsd
                | Stosb
                | Stosw
                | Stosd
                | Lodsb
                | Lodsw
                | Lodsd
                | Scasb
                | Scasw
                | Scasd
                | Cmpsb
                | Cmpsw
                | Cmpsd
        )
}

/// Whether a `jmp` or `call` names a code segment as well as an offset.
fn is_far(insn: &Insn) -> bool {
    let near = insn.osize.bytes();
    match insn.ops[0] {
        Op::FarPtr { .. } => true,
        Op::Mem { size, .. } => size.bytes() != near,
        Op::MemWide { bytes, .. } => u32::from(bytes) != near,
        _ => false,
    }
}

enum StrOp {
    Movs,
    Stos,
    Lods,
    Scas,
    Cmps,
}

#[inline]
fn mask(size: u32) -> u32 {
    match size {
        1 => 0xff,
        2 => 0xffff,
        _ => 0xffff_ffff,
    }
}

#[inline]
fn sign_bit(size: u32) -> u32 {
    match size {
        1 => 0x80,
        2 => 0x8000,
        _ => 0x8000_0000,
    }
}

#[inline]
fn sign_extend(v: u32, size: u32) -> u32 {
    match size {
        1 => v as u8 as i8 as i32 as u32,
        2 => v as u16 as i16 as i32 as u32,
        _ => v,
    }
}

/// Apply `f` lane-wise over `n` bytes.
fn lanes8(a: &[u8], b: &[u8], out: &mut [u8; 16], n: usize, f: impl Fn(u8, u8) -> u8) {
    for i in 0..n {
        out[i] = f(a[i], b[i]);
    }
}

fn lanes16(a: &[u8], b: &[u8], out: &mut [u8; 16], n: usize, f: impl Fn(u16, u16) -> u16) {
    for i in (0..n).step_by(2) {
        let x = u16::from_le_bytes([a[i], a[i + 1]]);
        let y = u16::from_le_bytes([b[i], b[i + 1]]);
        out[i..i + 2].copy_from_slice(&f(x, y).to_le_bytes());
    }
}

fn lanes32(a: &[u8], b: &[u8], out: &mut [u8; 16], n: usize, f: impl Fn(u32, u32) -> u32) {
    for i in (0..n).step_by(4) {
        let x = u32::from_le_bytes([a[i], a[i + 1], a[i + 2], a[i + 3]]);
        let y = u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        out[i..i + 4].copy_from_slice(&f(x, y).to_le_bytes());
    }
}

fn lanes64(a: &[u8], b: &[u8], out: &mut [u8; 16], n: usize, f: impl Fn(u64, u64) -> u64) {
    for i in (0..n).step_by(8) {
        let x = u64::from_le_bytes(a[i..i + 8].try_into().expect("8 bytes"));
        let y = u64::from_le_bytes(b[i..i + 8].try_into().expect("8 bytes"));
        out[i..i + 8].copy_from_slice(&f(x, y).to_le_bytes());
    }
}

/// Whether a mnemonic belongs to the x87 unit. Used to route to the FPU
/// subset instead of failing the run outright.
#[allow(non_upper_case_globals)]
fn is_x87(m: Mn) -> bool {
    // `name()` is a `&'static str`, so this classifies without allocating. This
    // sits on `exec`'s fallthrough, which an x87-heavy decode loop reaches once
    // per instruction.
    m.name().starts_with('F')
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Assemble nothing: the tests carry hand-written machine code, because
    /// the point is to pin the *semantics* of specific encodings.
    fn run(code: &[u8], setup: impl FnOnce(&mut Cpu)) -> (Cpu, Mem) {
        let mut mem = Mem::new(64);
        mem.map(0x1000, 0x1000).unwrap();
        mem.map(0x8000, 0x2000).unwrap(); // stack
        mem.write_bytes(0x1000, code).unwrap();
        let mut cpu = Cpu::new();
        cpu.eip = 0x1000;
        cpu.regs[ESP] = 0x9000;
        setup(&mut cpu);
        let end = 0x1000 + code.len() as u32;
        for _ in 0..10_000 {
            if cpu.eip >= end || cpu.eip < 0x1000 {
                break;
            }
            match cpu.step(&mut mem) {
                Ok(_) => {}
                Err(e) => panic!("stopped: {e:?} at {:#x}", cpu.eip),
            }
        }
        (cpu, mem)
    }

    #[test]
    fn mov_add_sub_and_flags() {
        // b8 05 00 00 00   mov eax, 5
        // 83 c0 fb         add eax, -5
        let (cpu, _) = run(&[0xb8, 0x05, 0, 0, 0, 0x83, 0xc0, 0xfb], |_| {});
        assert_eq!(cpu.regs[EAX], 0);
        assert!(cpu.zf, "5 + (-5) sets ZF");
        assert!(cpu.cf, "the addition carried out of 32 bits");
    }

    #[test]
    fn sub_borrow_and_sign() {
        // b8 01 00 00 00   mov eax, 1
        // 2d 02 00 00 00   sub eax, 2
        let (cpu, _) = run(&[0xb8, 1, 0, 0, 0, 0x2d, 2, 0, 0, 0], |_| {});
        assert_eq!(cpu.regs[EAX], 0xffff_ffff);
        assert!(cpu.cf && cpu.sf && !cpu.zf && !cpu.of);
    }

    #[test]
    fn byte_registers_alias_the_low_bits() {
        // b8 78 56 34 12   mov eax, 0x12345678
        // b4 ff            mov ah, 0xff
        // fe c0            inc al
        let (cpu, _) = run(
            &[0xb8, 0x78, 0x56, 0x34, 0x12, 0xb4, 0xff, 0xfe, 0xc0],
            |_| {},
        );
        assert_eq!(cpu.regs[EAX], 0x1234_ff79);
    }

    #[test]
    fn push_pop_and_pushad_roundtrip() {
        // 60               pushad
        // b8 ff ff ff ff   mov eax, -1
        // 61               popad
        let (cpu, _) = run(&[0x60, 0xb8, 0xff, 0xff, 0xff, 0xff, 0x61], |c| {
            c.regs[EAX] = 0x1111;
        });
        assert_eq!(cpu.regs[EAX], 0x1111, "popad restores what pushad saved");
        assert_eq!(cpu.regs[ESP], 0x9000, "and leaves the stack balanced");
    }

    #[test]
    fn rep_movsb_copies_and_is_charged_per_byte() {
        let mut mem = Mem::new(64);
        mem.map(0x1000, 0x3000).unwrap();
        mem.write_bytes(0x2000, b"unpack me").unwrap();
        mem.write_bytes(0x1000, &[0xf3, 0xa4]).unwrap(); // rep movsb
        let mut cpu = Cpu::new();
        cpu.eip = 0x1000;
        cpu.regs[ESI] = 0x2000;
        cpu.regs[EDI] = 0x3000;
        cpu.regs[ECX] = 9;
        let ticks = cpu.step(&mut mem).unwrap();
        assert_eq!(ticks, 9, "a rep is charged its iteration count");
        assert_eq!(&mem.snapshot(0x3000, 9), b"unpack me");
        assert_eq!(cpu.regs[ECX], 0);
    }

    #[test]
    fn rep_movsb_downward_honours_the_direction_flag() {
        let mut mem = Mem::new(64);
        mem.map(0x1000, 0x3000).unwrap();
        mem.write_bytes(0x2000, b"abcd").unwrap();
        mem.write_bytes(0x1000, &[0xf3, 0xa4]).unwrap();
        let mut cpu = Cpu::new();
        cpu.eip = 0x1000;
        cpu.df = true;
        cpu.regs[ESI] = 0x2003;
        cpu.regs[EDI] = 0x3003;
        cpu.regs[ECX] = 4;
        cpu.step(&mut mem).unwrap();
        assert_eq!(&mem.snapshot(0x3000, 4), b"abcd");
    }

    #[test]
    fn call_ret_uses_the_stack() {
        // e8 02 00 00 00   call +2      -> the inc below
        // eb 7f            jmp far past the end (stops the harness)
        // 40               inc eax
        // c3               ret          -> back to the jmp
        let (cpu, _) = run(&[0xe8, 0x02, 0, 0, 0, 0xeb, 0x7f, 0x40, 0xc3], |_| {});
        assert_eq!(cpu.regs[EAX], 1, "the called code ran");
        assert_eq!(cpu.regs[ESP], 0x9000, "the ret popped the return address");
    }

    #[test]
    fn conditional_jump_and_setcc() {
        // 31 c0            xor eax, eax
        // 74 02            je +2
        // b0 ff            mov al, 0xff   (skipped)
        // 0f 94 c3         sete bl
        let (cpu, _) = run(
            &[0x31, 0xc0, 0x74, 0x02, 0xb0, 0xff, 0x0f, 0x94, 0xc3],
            |_| {},
        );
        assert_eq!(cpu.regs[EAX], 0, "the taken branch skipped the mov");
        assert_eq!(cpu.regs[EBX] & 0xff, 1, "sete recorded ZF");
    }

    #[test]
    fn shifts_and_rotates() {
        // b8 01 00 00 80   mov eax, 0x80000001
        // d1 c0            rol eax, 1
        let (cpu, _) = run(&[0xb8, 0x01, 0x00, 0x00, 0x80, 0xd1, 0xc0], |_| {});
        assert_eq!(cpu.regs[EAX], 3);
        assert!(cpu.cf);
    }

    #[test]
    fn rotate_by_one_sets_overflow_from_the_result() {
        // OF after a 1-bit rotate is MSB(result) xor CF-bit-rotated. A tElock
        // decryptor branches on it; getting it wrong sent the stub into an
        // `EB FE` self-loop. Values checked against a reference x86.
        //   rol: 0x80000000 rol 1 -> CF=1, result MSB=0, so OF = 1 ^ 0 = 1.
        let (cpu, _) = run(&[0xb8, 0, 0, 0, 0x80, 0xd1, 0xc0], |_| {});
        assert_eq!(cpu.regs[EAX], 1);
        assert!(cpu.cf && cpu.of, "rol: CF=1, OF=1");
        //   rol 0x40000000 by 1 -> 0x80000000, CF=0, MSB=1, OF = 1 ^ 0 = 1.
        let (cpu, _) = run(&[0xb8, 0, 0, 0, 0x40, 0xd1, 0xc0], |_| {});
        assert_eq!(cpu.regs[EAX], 0x8000_0000);
        assert!(!cpu.cf && cpu.of, "rol: CF=0, OF=1");
        //   ror 1 of odd value: 0x00000001 -> 0x80000000, CF=1, top two bits
        //   10, so OF = MSB xor next-bit = 1 ^ 0 = 1.
        let (cpu, _) = run(&[0xb8, 1, 0, 0, 0, 0xd1, 0xc8], |_| {});
        assert_eq!(cpu.regs[EAX], 0x8000_0000);
        assert!(cpu.cf && cpu.of, "ror: CF=1, OF=1");
        //   rcr 1 with CF=0 of 1 -> 0, CF out = 1, both top bits 0, OF = 0.
        let (cpu, _) = run(&[0xb8, 1, 0, 0, 0, 0xd1, 0xd8], |c| c.cf = false);
        assert_eq!(cpu.regs[EAX], 0);
        assert!(cpu.cf && !cpu.of, "rcr: CF=1, OF=0");
    }

    #[test]
    fn mul_and_div_roundtrip() {
        // b8 00 00 10 00   mov eax, 0x100000
        // bb 07 00 00 00   mov ebx, 7
        // f7 e3            mul ebx
        // f7 f3            div ebx
        let (cpu, _) = run(
            &[
                0xb8, 0x00, 0x00, 0x10, 0x00, 0xbb, 0x07, 0, 0, 0, 0xf7, 0xe3, 0xf7, 0xf3,
            ],
            |_| {},
        );
        assert_eq!(cpu.regs[EAX], 0x100000);
        assert_eq!(cpu.regs[EDX], 0, "no remainder");
    }

    #[test]
    fn division_by_zero_stops_the_run() {
        let mut mem = Mem::new(16);
        mem.map(0x1000, 0x1000).unwrap();
        mem.write_bytes(0x1000, &[0xf7, 0xf3]).unwrap(); // div ebx
        let mut cpu = Cpu::new();
        cpu.eip = 0x1000;
        cpu.regs[EAX] = 1;
        cpu.regs[EBX] = 0;
        assert_eq!(cpu.step(&mut mem), Err(Stop::DivideError));
    }

    /// The stop of the one instruction `code`, and where a handler resumes.
    fn stop_of(code: &[u8]) -> (Stop, u32) {
        let mut mem = Mem::new(16);
        mem.map(0x1000, 0x1000).unwrap();
        mem.write_bytes(0x1000, code).unwrap();
        let mut cpu = Cpu::new();
        cpu.eip = 0x1000;
        cpu.of = true;
        cpu.regs[EAX] = 0x1800;
        let stop = cpu.step(&mut mem).expect_err("stops");
        (stop, cpu.eip)
    }

    #[test]
    fn a_fault_leaves_the_instruction_to_run_again() {
        let mut mem = Mem::new(16);
        mem.map(0x1000, 0x2000).unwrap();
        // push eax ; rep stosb
        mem.write_bytes(0x1000, &[0x50, 0xf3, 0xaa]).unwrap();
        let mut cpu = Cpu::new();
        cpu.eip = 0x1000;
        cpu.regs[ESP] = 0x9000;
        assert!(matches!(cpu.step(&mut mem), Err(Stop::Fault(_))));
        assert_eq!((cpu.eip, cpu.regs[ESP]), (0x1000, 0x9000));
        mem.map(0x8000, 0x1000).unwrap();
        cpu.step(&mut mem).unwrap();
        assert_eq!((cpu.eip, cpu.regs[ESP]), (0x1001, 0x8ffc));
        // A string operation goes on from the element that faulted.
        cpu.regs[EDI] = 0x2ff0;
        cpu.regs[ECX] = 0x20;
        assert!(matches!(cpu.step(&mut mem), Err(Stop::Fault(_))));
        assert_eq!(
            (cpu.eip, cpu.regs[EDI], cpu.regs[ECX]),
            (0x1001, 0x3000, 0x10)
        );
    }

    #[test]
    fn what_ring_3_may_not_run_stops_as_windows_reports_it() {
        for code in [
            &[0xfa][..],         // cli
            &[0xfb],             // sti
            &[0xf4],             // hlt
            &[0x0f, 0x20, 0xc0], // mov eax, cr0
            &[0x0f, 0x23, 0xc0], // mov dr0, eax
            &[0x0f, 0x01, 0x10], // lgdt [eax]
            &[0x0f, 0x30],       // wrmsr
        ] {
            assert_eq!(stop_of(code), (Stop::Privileged(0x1000), 0x1000));
        }
        assert_eq!(stop_of(&[0x0f, 0x0b]), (Stop::Invalid(0x1000), 0x1000));
        assert_eq!(stop_of(&[0xcc]), (Stop::Interrupt(3), 0x1000));
        assert_eq!(stop_of(&[0xf1]), (Stop::Interrupt(1), 0x1001));
        assert_eq!(stop_of(&[0xce]), (Stop::Interrupt(4), 0x1001));
        assert!(matches!(stop_of(&[0xcd, 0x01]), (Stop::Fault(_), 0x1000)));
        // `into` goes on when OF is clear.
        let (cpu, _) = run(&[0xce, 0x40], |_| {});
        assert_eq!(cpu.regs[EAX], 1);
    }

    #[test]
    fn a_far_transfer_through_memory_is_not_taken_for_a_near_one() {
        for code in [
            &[0xff, 0x28][..],   // jmp far [eax]
            &[0xff, 0x18],       // call far [eax]
            &[0x66, 0xff, 0x28], // with a 16-bit offset
        ] {
            assert!(matches!(stop_of(code).0, Stop::Unsupported(..)));
        }
    }

    #[test]
    fn an_instruction_cut_by_the_end_of_a_mapping_faults_on_the_next_page() {
        let mut mem = Mem::new(16);
        mem.map(0x1000, 0x1000).unwrap();
        mem.write_bytes(0x1ffe, &[0xb8, 1]).unwrap(); // mov eax, imm32
        let mut cpu = Cpu::new();
        cpu.eip = 0x1ffe;
        let fault = Fault {
            addr: 0x2000,
            write: false,
        };
        assert_eq!(cpu.step(&mut mem), Err(Stop::Fault(fault)));
    }

    #[test]
    fn hints_do_nothing_and_salc_and_tzcnt_run() {
        let (cpu, _) = run(
            &[
                0xf3, 0x0f, 0x1e, 0xfb, // endbr32
                0x0f, 0x0d, 0x00, // prefetch [eax]
                0xf3, 0x0f, 0xbc, 0xcb, // tzcnt ecx, ebx
                0xd6, // salc
            ],
            |c| {
                c.regs[EAX] = 0x1234_5678;
                c.regs[EBX] = 0x50;
                c.cf = true;
            },
        );
        assert_eq!(cpu.regs[EAX], 0x1234_56ff);
        assert_eq!(cpu.regs[ECX], 4);
    }

    #[test]
    fn the_id_flag_can_be_changed() {
        // push 0x200000 ; popfd ; pushfd ; pop eax
        let (cpu, _) = run(&[0x68, 0, 0, 0x20, 0, 0x9d, 0x9c, 0x58], |_| {});
        assert_ne!(cpu.regs[EAX] & (1 << 21), 0);
    }

    #[test]
    fn an_override_and_16_bit_addressing_reach_the_string_operations() {
        let mut mem = Mem::new(64);
        mem.map(0x1000, 0x1000).unwrap();
        mem.map(0x7000, 0x1000).unwrap();
        mem.write_bytes(0x7010, b"xy").unwrap();
        let code = [
            0x64, 0xac, // lods fs:[esi]
            0x64, 0xd7, // xlatb fs:[ebx+al]
            0x64, 0x8d, 0x4e, 0x04, // lea ecx, fs:[esi+4]
            0x67, 0xf3, 0xaa, // rep stosb with DI and CX
        ];
        mem.write_bytes(0x1000, &code).unwrap();
        let mut cpu = Cpu::new();
        cpu.eip = 0x1000;
        cpu.fs_base = 0x7000;
        cpu.regs[ESI] = 0x10;
        cpu.regs[EBX] = 0x11u32.wrapping_sub(u32::from(b'x'));
        cpu.step(&mut mem).unwrap();
        assert_eq!((cpu.regs[EAX], cpu.regs[ESI]), (u32::from(b'x'), 0x11));
        cpu.step(&mut mem).unwrap();
        assert_eq!(cpu.regs[EAX], u32::from(b'y'));
        cpu.step(&mut mem).unwrap();
        assert_eq!(cpu.regs[ECX], 0x15);
        cpu.regs[ECX] = 0xffff_0003;
        cpu.regs[EDI] = 0xffff_7100;
        assert_eq!(cpu.step(&mut mem), Ok(3));
        assert_eq!(mem.snapshot(0x7100, 4), b"yyy\0");
        assert_eq!((cpu.regs[ECX], cpu.regs[EDI]), (0xffff_0000, 0xffff_7103));
    }

    #[test]
    fn xadd_stores_before_its_source_register_changes() {
        let (cpu, mut mem) = run(&[0x0f, 0xc1, 0x00], |c| c.regs[EAX] = 0x8000);
        assert_eq!(cpu.regs[EAX], 0);
        assert_eq!(mem.read_u32(0x8000), Ok(0x8000));
    }

    #[test]
    fn a_bit_offset_is_masked_as_an_immediate_and_signed_in_a_register() {
        // bts dword [eax], 33 ; bts word [eax], cx
        let (_, mut mem) = run(&[0x0f, 0xba, 0x28, 33, 0x66, 0x0f, 0xab, 0x08], |c| {
            c.regs[EAX] = 0x8010;
            c.regs[ECX] = 0xffff; // -1
        });
        assert_eq!(mem.read_u32(0x8010), Ok(2));
        assert_eq!(mem.read_u32(0x8014), Ok(0));
        assert_eq!(mem.read_u16(0x800e), Ok(0x8000));
    }

    #[test]
    fn decimal_adjustments_carry_and_mask_as_the_manual_says() {
        let adjust = |op: u8, ax: u32, af: bool| {
            let (cpu, _) = run(&[op], |c| {
                c.regs[EAX] = ax;
                c.af = af;
            });
            (cpu.regs[EAX], cpu.cf, cpu.af)
        };
        // aaa: no adjustment still masks AL; the 6 carries into AH.
        assert_eq!(adjust(0x37, 0x0135, false), (0x0105, false, false));
        assert_eq!(adjust(0x37, 0x00ff, false), (0x0205, true, true));
        // aas: the borrow out of AL too.
        assert_eq!(adjust(0x3f, 0x0302, true), (0x010c, true, true));
        // das: the borrow of the low step sets CF.
        assert_eq!(adjust(0x2f, 0x03, true), (0xfd, true, true));
    }

    #[test]
    fn a_double_shift_by_one_sets_of_when_the_sign_changes() {
        // shld eax, ecx, 1
        let code = [0x0f, 0xa4, 0xc8, 1];
        let (cpu, _) = run(&code, |c| c.regs[EAX] = 0x4000_0000);
        assert!(cpu.of);
        let (cpu, _) = run(&code, |c| {
            c.regs[EAX] = 1;
            c.of = true;
        });
        assert!(!cpu.of);
    }

    #[test]
    fn the_stack_moves_by_the_operand_size() {
        // push fs ; pop eax
        let (cpu, _) = run(&[0x0f, 0xa0, 0x58], |_| {});
        assert_eq!(cpu.regs[ESP], 0x9000);
        // o16 push 0x1006 ; o16 ret ; inc eax, at 0x1006
        let (cpu, _) = run(&[0x66, 0x68, 6, 0x10, 0x66, 0xc3, 0x40], |_| {});
        assert_eq!((cpu.regs[EAX], cpu.regs[ESP]), (1, 0x9000));
        // o16 call +0 ; o16 leave from a frame at 0x9010
        let (cpu, _) = run(&[0x66, 0xe8, 0, 0, 0x66, 0xc9], |c| {
            c.regs[EBP] = 0x9010;
        });
        assert_eq!((cpu.regs[EBP], cpu.regs[ESP]), (0, 0x9012));
        let (cpu, mut mem) = run(&[0x66, 0xe8, 0, 0], |_| {});
        assert_eq!(cpu.regs[ESP], 0x8ffe);
        assert_eq!(mem.read_u16(0x8ffe), Ok(0x1004));
    }

    #[test]
    fn x87_arithmetic_writes_the_register_it_names() {
        // push 6 ; fild [esp] ; push 2 ; fild [esp]: ST(0) = 2, ST(1) = 6
        let load = [0x6a, 6, 0xdb, 0x04, 0x24, 0x6a, 2, 0xdb, 0x04, 0x24];
        let store = [0xdb, 0x1c, 0x24, 0x58]; // fistp [esp] ; pop eax
        for (op, want) in [
            (&[0xde, 0xf9][..], 3),         // fdivp st(1), st
            (&[0xdc, 0xe9, 0xdd, 0xd8], 4), // fsub st(1), st ; fstp st(0)
            (&[0xd8, 0xc1], 8),             // fadd st, st(1)
        ] {
            let (cpu, _) = run(&[&load[..], op, &store].concat(), |_| {});
            assert_eq!(cpu.regs[EAX], want, "{op:02x?}");
        }
        // fld1 ; fnstsw ax: the top of the stack is 7.
        let (cpu, _) = run(&[0xd9, 0xe8, 0xdf, 0xe0], |c| c.regs[EAX] = u32::MAX);
        assert_eq!(cpu.regs[EAX], 0xffff_3800);
    }

    #[test]
    fn x87_comparisons_set_their_flags_and_pop() {
        // fld1 ; fldz: ST(0) = 0, ST(1) = 1
        let load = [0xd9, 0xe8, 0xd9, 0xee];
        let status = [0xdf, 0xe0]; // fnstsw ax
        for (op, want) in [
            (&[0xd8, 0xd1][..], 0x3100), // fcom st(1): less, top 6
            (&[0xd8, 0xd9], 0x3900),     // fcomp st(1): top 7
            (&[0xde, 0xd9], 0x0100),     // fcompp: top 0
            (&[0xd9, 0xe4], 0x7000),     // ftst: equal
            (&[0xd9, 0xeb], 0x2800),     // fldpi: top 5
            (&[0xd9, 0xfb], 0x2800),     // fsincos pushes
            (&[0xd9, 0xf3], 0x3800),     // fpatan pops
        ] {
            let (cpu, _) = run(&[&load[..], op, &status].concat(), |_| {});
            assert_eq!(cpu.regs[EAX], want, "{op:02x?}");
        }
        // fcomip st, st(1)
        let (cpu, _) = run(&[&load[..], &[0xdf, 0xf1]].concat(), |c| c.zf = true);
        assert!(cpu.cf && !cpu.zf && !cpu.pf);
        assert_eq!((cpu.fpu_top, cpu.fpu_get(0).v), (7, 1.0));
        for (carry, want) in [(true, 1.0), (false, 0.0)] {
            // fcmovb st, st(1)
            let (cpu, _) = run(&[&load[..], &[0xda, 0xc1]].concat(), |c| c.cf = carry);
            assert_eq!((cpu.fpu_top, cpu.fpu_get(0).v), (6, want));
        }
        // fldpi ; fisttp dword [esp] ; pop eax
        let (cpu, _) = run(&[0xd9, 0xeb, 0xdb, 0x0c, 0x24, 0x58], |_| {});
        assert_eq!((cpu.regs[EAX], cpu.fpu_top), (3, 0));
    }

    #[test]
    fn a_result_an_f64_does_not_hold_is_marked() {
        // push 3 ; fild [esp] ; fld1 ; then ST(0) op ST(1)
        let load = [0x6a, 3, 0xdb, 0x04, 0x24, 0xd9, 0xe8];
        let marked = |op: &[u8]| run(&[&load[..], op].concat(), |_| {}).0.fpu_approximated;
        assert!(!marked(&[0xd8, 0xc1]), "1 + 3");
        assert!(!marked(&[0xd8, 0xf9]), "3 / 1");
        assert!(marked(&[0xd8, 0xf1]), "1 / 3");
        // With 53 bits of precision the f64 is what the processor gives.
        let (cpu, _) = run(&[&load[..], &[0xd8, 0xf1]].concat(), |c| c.fpu_cw = 0x27f);
        assert!(!cpu.fpu_approximated);
    }

    #[test]
    fn a_value_moved_through_the_x87_stack_keeps_its_bits() {
        let moved = |code: &[u8], from: &[u8]| {
            let mut mem = Mem::new(16);
            mem.map(0x1000, 0x2000).unwrap();
            mem.write_bytes(0x1000, code).unwrap();
            mem.write_bytes(0x2000, from).unwrap();
            let mut cpu = Cpu::new();
            cpu.eip = 0x1000;
            cpu.regs[ESI] = 0x2000;
            cpu.regs[EDI] = 0x2100;
            while cpu.eip < 0x1000 + code.len() as u32 {
                cpu.step(&mut mem).unwrap();
            }
            (mem.snapshot(0x2100, 10), cpu.fpu_approximated)
        };
        let v = [1, 2, 3, 4, 5, 6, 7, 0xf8, 0x33, 0xc0];
        // fild qword [esi] ; fistp qword [edi]
        let (got, approximated) = moved(&[0xdf, 0x2e, 0xdf, 0x3f], &v);
        assert_eq!((&got[..8], approximated), (&v[..8], false));
        // fld tbyte [esi] ; fstp tbyte [edi]
        let (got, approximated) = moved(&[0xdb, 0x2e, 0xdb, 0x3f], &v);
        assert_eq!((&got[..], approximated), (&v[..], false));
        // Computing with it is not exact, and says so: fild ; fchs ; fistp.
        assert!(moved(&[0xdf, 0x2e, 0xd9, 0xe0, 0xdf, 0x3f], &v).1);

        // fld qword [esi] ; fistp dword [edi]: to nearest, ties to even.
        for (from, want) in [(2.5, 2), (3.5, 4), (-1.2, -1), (1e10, i32::MIN)] {
            let (got, _) = moved(&[0xdd, 0x06, 0xdb, 0x1f], &f64::to_le_bytes(from));
            assert_eq!(got[..4], i32::to_le_bytes(want), "{from}");
        }
    }

    #[test]
    fn an_f64_and_its_80_bit_form_are_the_same_value() {
        assert_eq!(extended(1.0), (1 << 63, 0x3fff));
        assert_eq!(extended(-2.0), (1 << 63, 0xc000));
        assert_eq!(extended(f64::INFINITY), (1 << 63, 0x7fff));
        for v in [
            0.0,
            -0.0,
            1.0,
            8.0f64.next_down(),
            1e300,
            -3.7e-300,
            f64::MIN_POSITIVE,
            5e-324,
            f64::MAX,
            f64::NEG_INFINITY,
        ] {
            let (signif, se) = extended(v);
            assert_eq!(from_extended(signif, se).to_bits(), v.to_bits(), "{v:e}");
        }
    }

    #[test]
    fn unmapped_fetch_faults_rather_than_panicking() {
        let mut mem = Mem::new(16);
        let mut cpu = Cpu::new();
        cpu.eip = 0x4000;
        assert!(matches!(cpu.step(&mut mem), Err(Stop::Fault(_))));
    }

    #[test]
    fn an_unimplemented_instruction_names_itself() {
        let mut mem = Mem::new(16);
        mem.map(0x1000, 0x1000).unwrap();
        // 0f 51 c0 = sqrtps xmm0, xmm0: decodes cleanly, and floating-point
        // SIMD arithmetic is outside the subset the interpreter implements.
        mem.write_bytes(0x1000, &[0x0f, 0x51, 0xc0]).unwrap();
        let mut cpu = Cpu::new();
        cpu.eip = 0x1000;
        match cpu.step(&mut mem) {
            Err(Stop::Unsupported(ip, m)) => {
                assert_eq!(ip, 0x1000);
                assert_eq!(m.name(), "Sqrtps");
            }
            other => panic!("expected an Unsupported stop, got {other:?}"),
        }
    }

    #[test]
    fn fnstenv_reports_the_last_fpu_instruction_address() {
        // The GetPC idiom: fldz ; fnstenv [esp-0xc] ; pop eax  leaves the
        // address of the fldz in eax.
        // d9 ee                fldz
        // d9 74 24 f4          fnstenv [esp-0xc]
        // 58                   pop eax
        let (cpu, _) = run(&[0xd9, 0xee, 0xd9, 0x74, 0x24, 0xf4, 0x58], |_| {});
        assert_eq!(cpu.regs[EAX], 0x1000, "eax holds the address of the fldz");
    }

    #[test]
    fn fs_segment_reads_resolve_to_the_teb_base() {
        let mut mem = Mem::new(64);
        mem.map(0x1000, 0x1000).unwrap();
        mem.map(0x7000, 0x1000).unwrap();
        mem.write_u32(0x7030, 0xcafe_babe).unwrap();
        // 64 a1 30 00 00 00    mov eax, fs:[0x30]
        mem.write_bytes(0x1000, &[0x64, 0xa1, 0x30, 0, 0, 0])
            .unwrap();
        let mut cpu = Cpu::new();
        cpu.eip = 0x1000;
        cpu.fs_base = 0x7000;
        cpu.step(&mut mem).unwrap();
        assert_eq!(cpu.regs[EAX], 0xcafe_babe);
    }

    #[test]
    fn loop_counts_down_in_ecx() {
        // b9 05 00 00 00   mov ecx, 5
        // 40               inc eax
        // e2 fd            loop -3
        let (cpu, _) = run(&[0xb9, 0x05, 0, 0, 0, 0x40, 0xe2, 0xfd], |_| {});
        assert_eq!(cpu.regs[EAX], 5);
        assert_eq!(cpu.regs[ECX], 0);
    }

    #[test]
    fn lodsb_stosb_with_a_transform_is_the_shape_a_decryptor_uses() {
        // ac        lodsb
        // 34 aa     xor al, 0xaa
        // aa        stosb
        // e2 fa     loop -6
        let mut mem = Mem::new(64);
        mem.map(0x1000, 0x3000).unwrap();
        let plain = b"the original image";
        let cipher: Vec<u8> = plain.iter().map(|b| b ^ 0xaa).collect();
        mem.write_bytes(0x2000, &cipher).unwrap();
        mem.write_bytes(0x1000, &[0xac, 0x34, 0xaa, 0xaa, 0xe2, 0xfa])
            .unwrap();
        let mut cpu = Cpu::new();
        cpu.eip = 0x1000;
        cpu.regs[ESI] = 0x2000;
        cpu.regs[EDI] = 0x3000;
        cpu.regs[ECX] = plain.len() as u32;
        for _ in 0..1000 {
            if cpu.eip >= 0x1006 {
                break;
            }
            cpu.step(&mut mem).unwrap();
        }
        assert_eq!(&mem.snapshot(0x3000, plain.len()), plain);
    }
}

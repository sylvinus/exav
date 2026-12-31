//! The minimum Windows a packer stub needs to believe it is running.
//!
//! A stub does three things before it reaches the original entry point: it
//! finds `kernel32`, it allocates memory, and it resolves the imports the
//! original program will need. This module supplies all three without a single
//! host syscall:
//!
//! * **Finding `kernel32`.** The two ways a stub does this are `fs:[0x30]` →
//!   PEB → loader module list, and calling `GetModuleHandleA`. Both are
//!   supported: the emulator builds a real PEB, a real `PEB_LDR_DATA` with the
//!   three module lists correctly cross-linked, and synthetic module images
//!   with genuine export directories.
//! * **Allocating memory.** `VirtualAlloc`/`HeapAlloc` hand out pages from a
//!   bump allocator inside the emulated address space, and the regions are
//!   remembered: a packer that unpacks into fresh memory rather than back over
//!   its own image leaves the payload there, so those regions are dump
//!   candidates.
//! * **Resolving imports.** Every export resolves to a unique address in a trap
//!   range. Executing one is what tells the driver an API was called; the call
//!   is then serviced here, in Rust. A stub that merely *writes* those addresses
//!   into an import table (the common case: the imports are for the original
//!   program, which never runs) works for the same reason.
//!
//! Everything an API "does" is confined to the emulated address space. There is
//! no file, registry, network or process API that touches the host: the ones
//! that would are present so a stub gets a plausible answer, and they fail the
//! way they would on a machine where the operation is not permitted.

use std::collections::HashMap;

use rustc_hash::FxHashMap;

use crate::cpu::{Cpu, EAX, ESP, Stop};
use crate::mem::{Mem, PAGE_SIZE};

/// How far below the initial stack the emulator will keep mapping pages on
/// demand. Windows reserves a megabyte and commits it page by page as the stack
/// grows; a stub that recurses or allocates a large frame walks off the bottom
/// of a fixed mapping and faults on an address that is perfectly ordinary.
pub const STACK_GUARD_FLOOR: u32 = 0x0001_0000;

/// Emulated thread stack.
pub const STACK_BASE: u32 = 0x0010_0000;
pub const STACK_SIZE: u32 = 0x0010_0000;
pub const STACK_TOP: u32 = STACK_BASE + STACK_SIZE;
/// Initial `esp`, left well below the top so that a stub which indexes above
/// the stack pointer (several do) stays inside mapped memory.
pub const INITIAL_ESP: u32 = STACK_TOP - 0x4000;

pub const TEB_BASE: u32 = 0x7ffd_e000;
pub const PEB_BASE: u32 = 0x7ffd_f000;
const LDR_BASE: u32 = 0x7ffd_c000;
/// `KUSER_SHARED_DATA`: the read-only page Windows maps at a fixed address in
/// every process. Stubs read the tick count and version fields from it directly
/// rather than calling an API, so an unmapped page here faults a stub that is
/// doing something entirely ordinary.
const SHARED_USER_DATA: u32 = 0x7ffe_0000;
/// Scratch page holding the strings APIs hand back (command line, module path).
const ENV_BASE: u32 = 0x0009_0000;

/// Bump allocator range serving `VirtualAlloc`, `HeapAlloc` and friends.
const HEAP_BASE: u32 = 0x0100_0000;
const HEAP_LIMIT: u32 = 0x6000_0000;

/// Address space each synthetic DLL occupies. The headers and export directory
/// live below `TRAP_OFFSET`; the trap range its exports point into runs from
/// there. The region is large because a synthetic DLL advertises the real one's
/// documented export names (over a thousand for `kernel32`), so a stub that
/// resolves imports by hashing export names finds what it looks for.
const MODULE_SIZE: u32 = 0x0004_0000;
const TRAP_OFFSET: u32 = 0x0001_8000;
const TRAP_STRIDE: u32 = 0x10;
/// Offset within `kernel32` that the emulator's return sentinels sit at: past
/// the trap range, still inside the module image.
const RETURN_OFFSET: u32 = 0x0003_f000;

/// `GetModuleHandleEx` flag: the argument is an address inside the module.
const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 4;
/// What the package APIs return for a process that is not packaged.
const APPMODEL_ERROR_NO_PACKAGE: u32 = 15700;

/// `VirtualAlloc` granularity.
const ALLOC_GRANULARITY: u32 = 0x1_0000;

/// What `EncodePointer` XORs into a pointer. Windows picks a random cookie per
/// process; a fixed one keeps a dump reproducible, and decoding is the same
/// operation.
const POINTER_COOKIE: u32 = 0x4b1d_9a37;

/// How many functions a synthetic DLL without a carried name list advertises,
/// so that imports by ordinal below it resolve.
const ANON_ORDINALS: u32 = 0x400;

/// Largest export directory, in bytes, a synthetic module may build below its
/// trap range. Bounds the per-module name set so the directory cannot grow into
/// the traps.
const MAX_EXPORT_DIR: u32 = TRAP_OFFSET - 0x1000;

/// The documented export-name set each synthetic system DLL advertises, beyond
/// the handful the emulator implements. Names only, extracted from Microsoft's
/// API documentation by `scripts/gen-exports.py` (provenance and licence in
/// this crate's NOTICE). Undocumented exports are not in it. A name here with
/// no implementation resolves to a trap that reports itself and returns
/// failure, never to undefined behaviour.
const EXTRA_EXPORTS: &[(&str, &str)] = &[
    ("kernel32.dll", include_str!("exports/kernel32.txt")),
    ("ntdll.dll", include_str!("exports/ntdll.txt")),
    ("user32.dll", include_str!("exports/user32.txt")),
    ("advapi32.dll", include_str!("exports/advapi32.txt")),
];

macro_rules! export_lists {
    ($($file:literal),*) => {
        &[$(($file, include_str!(concat!("exports/", $file, ".txt")))),*]
    };
}

/// The same lists for the DLLs that are only made when something loads them,
/// named by file without `.dll`. Their names follow the first [`ANON_ORDINALS`]
/// ordinals, which stay nameless: a documented name says nothing about its
/// ordinal, and an import by ordinal must not be given one.
const LOADED_EXPORTS: &[(&str, &str)] = export_lists!(
    "activeds",
    "cabinet",
    "comctl32",
    "comdlg32",
    "crypt32",
    "dbghelp",
    "dwmapi",
    "gdi32",
    "imagehlp",
    "imm32",
    "iphlpapi",
    "mpr",
    "msi",
    "msimg32",
    "netapi32",
    "ole32",
    "oleacc",
    "oleaut32",
    "oledlg",
    "powrprof",
    "psapi",
    "rpcrt4",
    "secur32",
    "setupapi",
    "shell32",
    "shlwapi",
    "userenv",
    "uxtheme",
    "version",
    "virtdisk",
    "winhttp",
    "wininet",
    "winmm",
    "winspool.drv",
    "wintrust",
    "wldap32",
    "ws2_32",
    "wsock32",
    "wtsapi32"
);

/// The list of a module made on load, if there is one.
fn loaded_export_list(name: &str) -> Option<&'static str> {
    let stem = name.strip_suffix(".dll").unwrap_or(name);
    LOADED_EXPORTS
        .iter()
        .find(|(m, _)| *m == stem)
        .map(|(_, list)| *list)
}

/// Handle values with fixed meanings on Windows.
const INVALID_HANDLE: u32 = 0xffff_ffff;
/// First handle handed out for the program's own file, and the mapping handle
/// derived from one. Chosen to be distinguishable in a trace.
const FILE_HANDLE_BASE: u32 = 0x0000_0400;
const MAPPING_HANDLE_BASE: u32 = 0x0000_0800;
/// The path the emulator reports for the program, and the only one that opens.
const SAMPLE_PATH: &str = "C:\\sample.exe";
const PROCESS_HEAP: u32 = 0x0052_0000;
const PROCESS_ID: u32 = 0x0abc;
const THREAD_ID: u32 = 0x0def;

/// TLS indices a process has: `TLS_MINIMUM_AVAILABLE` (64) plus the 1024
/// expansion slots. `TlsSetValue`/`TlsGetValue` reject anything past it.
const TLS_SLOTS: usize = 1088;
const TLS_OUT_OF_INDEXES: u32 = 0xffff_ffff;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_NOACCESS: u32 = 998;
const ERROR_TOO_MANY_OPEN_FILES: u32 = 4;

/// Handles to the sample open at once. A stub that opens itself without
/// closing grew the table by an entry a call, as far as the tick budget let it.
const MAX_OPEN_FILES: usize = 256;

/// How many bulk bytes the driver charges a tick for: a call that copies costs
/// a sixteenth of the ticks of the `rep movsd` that copies as much.
pub const BULK_BYTES_PER_TICK: u64 = 64;

/// What a search of one entry of a table is charged, in bulk bytes: the driver
/// bounds work, not calls, and these searches walk tables a stub grows.
const SCAN_CHARGE: u64 = BULK_BYTES_PER_TICK / 16;

/// What looking up one page, or reading four characters of a string, is
/// charged.
const LOOKUP_CHARGE: u64 = BULK_BYTES_PER_TICK;

/// Host memory of a trap made for an export no module advertises, beside its
/// name: the two table entries.
const TRAP_BYTES: usize = 192;

/// A synthetic loaded module.
#[derive(Debug, Clone)]
pub struct Module {
    /// Lowercase file name, e.g. `kernel32.dll`.
    pub name: String,
    pub base: u32,
    pub size: u32,
    /// Next free trap address for an export resolved after load time.
    trap_next: u32,
}

/// What an emulated export does when it is called.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Api {
    LoadLibrary {
        wide: bool,
    },
    GetProcAddress,
    GetModuleHandle {
        wide: bool,
    },
    GetModuleHandleEx {
        wide: bool,
    },
    GetModuleFileName {
        wide: bool,
    },
    VirtualAlloc {
        /// `VirtualAllocEx` takes the process handle first.
        ex: bool,
    },
    VirtualFree,
    VirtualProtect {
        /// `VirtualProtectEx` takes the process handle first.
        ex: bool,
    },
    VirtualQuery,
    HeapCreate,
    HeapAlloc,
    HeapReAlloc,
    HeapFree,
    GetProcessHeap,
    LocalAlloc,
    GlobalAlloc,
    MemFree,
    ExitProcess,
    GetVersion,
    GetVersionEx,
    GetTickCount,
    QueryPerformanceCounter,
    QueryPerformanceFrequency,
    IsDebuggerPresent,
    CheckRemoteDebuggerPresent,
    GetLastError,
    SetLastError,
    GetCurrentProcess,
    GetCurrentThread,
    GetCurrentProcessId,
    GetCommandLine {
        wide: bool,
    },
    GetStartupInfo,
    GetSystemInfo,
    GetSystemTimeAsFileTime,
    TlsAlloc,
    TlsSetValue,
    TlsGetValue,
    TlsFree,
    Sleep,
    CloseHandle,
    CreateFile {
        wide: bool,
    },
    ReadFile,
    WriteFile,
    SetFilePointer,
    GetFileSize,
    GetFileSizeEx,
    IsBadPtr,
    GetFileAttributesEx {
        wide: bool,
    },
    CreateFileMapping,
    MapViewOfFile,
    GetStdHandle,
    SetUnhandledExceptionFilter,
    InterlockedExchange,
    InterlockedCompareExchange,
    /// `EncodePointer` / `DecodePointer`: a per-process reversible scramble of
    /// a pointer, which the C runtime applies to the handlers it keeps.
    EncodePointer,
    LstrLen {
        wide: bool,
    },
    LstrCpy {
        wide: bool,
    },
    LstrCat {
        wide: bool,
    },
    LstrCmpi {
        wide: bool,
    },
    /// `lstrcpyn(dst, src, n)`: at most `n - 1` characters and a terminator.
    LstrCpyN {
        wide: bool,
    },
    /// `strcmp`: cdecl, and case counts.
    CrtStrcmp,
    /// `memcmp`: cdecl.
    CrtMemcmp,
    Memcpy,
    Memset,
    RtlMoveMemory,
    RtlZeroMemory,
    NtProtect,
    NtAllocate,
    NtQueryInformationProcess,
    /// `malloc`: cdecl, size in the first argument.
    CrtMalloc,
    /// `calloc(count, size)`: cdecl.
    CrtCalloc,
    /// `strncpy(dst, src, n)`: cdecl.
    CrtStrncpy,
    /// `CharNext`: advance a string pointer by one character.
    CharNext {
        wide: bool,
    },
    /// The CRT's `__p__*` accessors, which return a *pointer to* a variable the
    /// caller dereferences at once. Returning zero (the obvious stand-in for a
    /// function nobody implemented) is therefore a null dereference one
    /// instruction later, which is how every MinGW-built packed program died.
    CrtDataPointer,
    /// `GetLocaleInfo`: hand back a one-character answer. The callers are C and
    /// Delphi start-up code asking for a code page or a separator; what matters
    /// is that they get *something* and a non-zero length, because a zero
    /// return sends them down an error path that ends in a null dereference.
    GetLocaleInfo {
        wide: bool,
    },
    /// Returns a fixed value and cleans `argc` arguments off the stack.
    Const(u32),
    /// `GetFullPathName`, with `C:\` as the current directory.
    GetFullPathName {
        wide: bool,
    },
}

struct ApiSpec {
    module: &'static str,
    name: &'static str,
    /// Stack arguments the callee removes (stdcall). Zero for cdecl exports,
    /// where the caller cleans up.
    argc: u8,
    api: Api,
}

/// The exports the emulator implements. A stub that asks for something outside
/// this table still gets a resolvable address; calling it returns 0 and records
/// the name ([`Env::missing_apis`]), which is how the table grows.
const APIS: &[ApiSpec] = &[
    k("LoadLibraryA", 1, Api::LoadLibrary { wide: false }),
    k("LoadLibraryW", 1, Api::LoadLibrary { wide: true }),
    k("LoadLibraryExA", 3, Api::LoadLibrary { wide: false }),
    k("LoadLibraryExW", 3, Api::LoadLibrary { wide: true }),
    k("FreeLibrary", 1, Api::Const(1)),
    k("GetProcAddress", 2, Api::GetProcAddress),
    k("GetModuleHandleA", 1, Api::GetModuleHandle { wide: false }),
    k("GetModuleHandleW", 1, Api::GetModuleHandle { wide: true }),
    k(
        "GetModuleHandleExA",
        3,
        Api::GetModuleHandleEx { wide: false },
    ),
    k(
        "GetModuleHandleExW",
        3,
        Api::GetModuleHandleEx { wide: true },
    ),
    // Win 8 and later: this process has no package identity.
    k(
        "GetCurrentPackageId",
        2,
        Api::Const(APPMODEL_ERROR_NO_PACKAGE),
    ),
    k("GetFullPathNameA", 4, Api::GetFullPathName { wide: false }),
    k("GetFullPathNameW", 4, Api::GetFullPathName { wide: true }),
    k(
        "GetModuleFileNameA",
        3,
        Api::GetModuleFileName { wide: false },
    ),
    k(
        "GetModuleFileNameW",
        3,
        Api::GetModuleFileName { wide: true },
    ),
    k("VirtualAlloc", 4, Api::VirtualAlloc { ex: false }),
    k("VirtualAllocEx", 5, Api::VirtualAlloc { ex: true }),
    k("VirtualFree", 3, Api::VirtualFree),
    k("VirtualProtect", 4, Api::VirtualProtect { ex: false }),
    k("VirtualProtectEx", 5, Api::VirtualProtect { ex: true }),
    k("VirtualQuery", 3, Api::VirtualQuery),
    k("HeapCreate", 3, Api::HeapCreate),
    k("HeapDestroy", 1, Api::Const(1)),
    k("HeapAlloc", 3, Api::HeapAlloc),
    k("HeapReAlloc", 4, Api::HeapReAlloc),
    k("HeapFree", 3, Api::HeapFree),
    k("HeapSize", 3, Api::Const(0)),
    k("GetProcessHeap", 0, Api::GetProcessHeap),
    k("LocalAlloc", 2, Api::LocalAlloc),
    k("LocalFree", 1, Api::MemFree),
    k("GlobalAlloc", 2, Api::GlobalAlloc),
    k("GlobalFree", 1, Api::MemFree),
    k("ExitProcess", 1, Api::ExitProcess),
    k("TerminateProcess", 2, Api::ExitProcess),
    k("GetVersion", 0, Api::GetVersion),
    k("GetVersionExA", 1, Api::GetVersionEx),
    k("GetVersionExW", 1, Api::GetVersionEx),
    k("GetTickCount", 0, Api::GetTickCount),
    k("QueryPerformanceCounter", 1, Api::QueryPerformanceCounter),
    k(
        "QueryPerformanceFrequency",
        1,
        Api::QueryPerformanceFrequency,
    ),
    k("IsDebuggerPresent", 0, Api::IsDebuggerPresent),
    k(
        "CheckRemoteDebuggerPresent",
        2,
        Api::CheckRemoteDebuggerPresent,
    ),
    k("GetLastError", 0, Api::GetLastError),
    k("SetLastError", 1, Api::SetLastError),
    k("GetCurrentProcess", 0, Api::GetCurrentProcess),
    k("GetCurrentThread", 0, Api::GetCurrentThread),
    k("GetCurrentProcessId", 0, Api::GetCurrentProcessId),
    k("GetCurrentThreadId", 0, Api::Const(THREAD_ID)),
    k("GetCommandLineA", 0, Api::GetCommandLine { wide: false }),
    k("GetCommandLineW", 0, Api::GetCommandLine { wide: true }),
    k("GetStartupInfoA", 1, Api::GetStartupInfo),
    k("GetStartupInfoW", 1, Api::GetStartupInfo),
    k("GetSystemInfo", 1, Api::GetSystemInfo),
    k("GetSystemTimeAsFileTime", 1, Api::GetSystemTimeAsFileTime),
    k("TlsAlloc", 0, Api::TlsAlloc),
    k("TlsSetValue", 2, Api::TlsSetValue),
    k("TlsGetValue", 1, Api::TlsGetValue),
    k("TlsFree", 1, Api::TlsFree),
    // Fiber local storage, which the C runtime uses where it once used TLS. The
    // slots are the same table: a program asks for an index and gets its value
    // back, and the callback `FlsAlloc` takes never runs here.
    k("FlsAlloc", 1, Api::TlsAlloc),
    k("FlsSetValue", 2, Api::TlsSetValue),
    k("FlsGetValue", 1, Api::TlsGetValue),
    k("FlsFree", 1, Api::TlsFree),
    k("Sleep", 1, Api::Sleep),
    k("CloseHandle", 1, Api::CloseHandle),
    k("CreateFileA", 7, Api::CreateFile { wide: false }),
    k("CreateFileW", 7, Api::CreateFile { wide: true }),
    k("ReadFile", 5, Api::ReadFile),
    k("WriteFile", 5, Api::WriteFile),
    k("GetStdHandle", 1, Api::GetStdHandle),
    k(
        "SetUnhandledExceptionFilter",
        1,
        Api::SetUnhandledExceptionFilter,
    ),
    k("InterlockedExchange", 2, Api::InterlockedExchange),
    k(
        "InterlockedCompareExchange",
        3,
        Api::InterlockedCompareExchange,
    ),
    k("EncodePointer", 1, Api::EncodePointer),
    k("DecodePointer", 1, Api::EncodePointer),
    k("lstrlenA", 1, Api::LstrLen { wide: false }),
    k("lstrlenW", 1, Api::LstrLen { wide: true }),
    k("lstrcpyA", 2, Api::LstrCpy { wide: false }),
    k("lstrcpyW", 2, Api::LstrCpy { wide: true }),
    k("lstrcatA", 2, Api::LstrCat { wide: false }),
    k("lstrcmpiA", 2, Api::LstrCmpi { wide: false }),
    k("lstrcmpiW", 2, Api::LstrCmpi { wide: true }),
    k("GetProcessAffinityMask", 3, Api::Const(1)),
    k("SetProcessAffinityMask", 2, Api::Const(1)),
    k("FlushInstructionCache", 3, Api::Const(1)),
    k("GetSystemDirectoryA", 2, Api::Const(0)),
    k("GetEnvironmentStringsW", 0, Api::Const(0)),
    k("GetACP", 0, Api::Const(1252)),
    k("SetErrorMode", 1, Api::Const(0)),
    k("CreateThread", 6, Api::Const(0)),
    k("WaitForSingleObject", 2, Api::Const(0)),
    k("CreateMutexA", 3, Api::Const(0x100)),
    k("OpenProcess", 3, Api::Const(0)),
    k("OutputDebugStringA", 1, Api::Const(0)),
    ApiSpec {
        module: "ntdll.dll",
        name: "NtProtectVirtualMemory",
        argc: 5,
        api: Api::NtProtect,
    },
    ApiSpec {
        module: "ntdll.dll",
        name: "ZwProtectVirtualMemory",
        argc: 5,
        api: Api::NtProtect,
    },
    ApiSpec {
        module: "ntdll.dll",
        name: "NtAllocateVirtualMemory",
        argc: 6,
        api: Api::NtAllocate,
    },
    ApiSpec {
        module: "ntdll.dll",
        name: "ZwAllocateVirtualMemory",
        argc: 6,
        api: Api::NtAllocate,
    },
    ApiSpec {
        module: "ntdll.dll",
        name: "NtQueryInformationProcess",
        argc: 5,
        api: Api::NtQueryInformationProcess,
    },
    ApiSpec {
        module: "ntdll.dll",
        name: "RtlMoveMemory",
        argc: 3,
        api: Api::RtlMoveMemory,
    },
    ApiSpec {
        module: "ntdll.dll",
        name: "RtlZeroMemory",
        argc: 2,
        api: Api::RtlZeroMemory,
    },
    ApiSpec {
        module: "ntdll.dll",
        name: "RtlAllocateHeap",
        argc: 3,
        api: Api::HeapAlloc,
    },
    ApiSpec {
        module: "ntdll.dll",
        name: "RtlFreeHeap",
        argc: 3,
        api: Api::HeapFree,
    },
    ApiSpec {
        module: "ntdll.dll",
        name: "NtSetInformationThread",
        argc: 4,
        api: Api::Const(0),
    },
    ApiSpec {
        module: "ntdll.dll",
        name: "memcpy",
        argc: 0,
        api: Api::Memcpy,
    },
    ApiSpec {
        module: "ntdll.dll",
        name: "memset",
        argc: 0,
        api: Api::Memset,
    },
    ApiSpec {
        module: "msvcrt.dll",
        name: "memcpy",
        argc: 0,
        api: Api::Memcpy,
    },
    ApiSpec {
        module: "msvcrt.dll",
        name: "memset",
        argc: 0,
        api: Api::Memset,
    },
    // --- The C runtime start-up sequence -------------------------------
    //
    // These are not packer APIs: they are what the *original* program calls in
    // its first few hundred instructions. They matter because a stub often
    // hands control over and keeps running under emulation, and a run that
    // stops at `__set_app_type` has stopped after the interesting part but
    // before the emulator can see where it ended up. `msvcrt` exports are
    // cdecl, so the callee removes nothing.
    c("__set_app_type", Api::Const(0)),
    c("__setusermatherr", Api::Const(0)),
    c("__getmainargs", Api::Const(0)),
    c("__p__fmode", Api::CrtDataPointer),
    c("__p__commode", Api::CrtDataPointer),
    c("__p__acmdln", Api::CrtDataPointer),
    c("__p__wcmdln", Api::CrtDataPointer),
    c("__p__environ", Api::CrtDataPointer),
    c("__p__wenviron", Api::CrtDataPointer),
    c("__p__pgmptr", Api::CrtDataPointer),
    c("__p__wpgmptr", Api::CrtDataPointer),
    c("__p__osver", Api::CrtDataPointer),
    c("__p__winver", Api::CrtDataPointer),
    c("__p__winmajor", Api::CrtDataPointer),
    c("__p__winminor", Api::CrtDataPointer),
    c("__p___argc", Api::CrtDataPointer),
    c("__p___argv", Api::CrtDataPointer),
    c("__p___wargv", Api::CrtDataPointer),
    c("__p___initenv", Api::CrtDataPointer),
    c("__p__daylight", Api::CrtDataPointer),
    c("__p__timezone", Api::CrtDataPointer),
    c("__set_app_type", Api::Const(0)),
    c("_amsg_exit", Api::ExitProcess),
    c("__dllonexit", Api::Const(0)),
    c("_onexit", Api::Const(0)),
    c("_lock", Api::Const(0)),
    c("_unlock", Api::Const(0)),
    c("__setusermatherr", Api::Const(0)),
    c("_configthreadlocale", Api::Const(0)),
    c("__crtGetShowWindowMode", Api::Const(0)),
    c("_controlfp", Api::Const(0x9001f)),
    c("_initterm", Api::Const(0)),
    c("_initterm_e", Api::Const(0)),
    c("_except_handler3", Api::Const(1)),
    c("_XcptFilter", Api::Const(0)),
    c("exit", Api::ExitProcess),
    c("_exit", Api::ExitProcess),
    c("malloc", Api::CrtMalloc),
    c("calloc", Api::CrtCalloc),
    c("free", Api::Const(0)),
    c("strlen", Api::LstrLen { wide: false }),
    c("strncpy", Api::CrtStrncpy),
    c("strcmp", Api::CrtStrcmp),
    c("memmove", Api::Memcpy),
    c("memcmp", Api::CrtMemcmp),
    c("strcpy", Api::LstrCpy { wide: false }),
    c("strcat", Api::LstrCat { wide: false }),
    c("_stricmp", Api::LstrCmpi { wide: false }),
    // --- kernel32: the rest of what a program touches on the way up ----
    k("InitializeCriticalSection", 1, Api::Const(0)),
    k("InitializeCriticalSectionAndSpinCount", 2, Api::Const(1)),
    k("InitializeCriticalSectionEx", 3, Api::Const(1)),
    k("DeleteCriticalSection", 1, Api::Const(0)),
    k("EnterCriticalSection", 1, Api::Const(0)),
    k("LeaveCriticalSection", 1, Api::Const(0)),
    k("DisableThreadLibraryCalls", 1, Api::Const(1)),
    k("SetThreadLocale", 1, Api::Const(0x0409)),
    k("GetLongPathNameA", 3, Api::Const(0)),
    k("GetLongPathNameW", 3, Api::Const(0)),
    k("GetShortPathNameA", 3, Api::Const(0)),
    k("lstrcpynA", 3, Api::LstrCpyN { wide: false }),
    k("lstrcpynW", 3, Api::LstrCpyN { wide: true }),
    k("GetThreadLocale", 0, Api::Const(0x0409)),
    k("GetUserDefaultLangID", 0, Api::Const(0x0409)),
    k("GetUserDefaultUILanguage", 0, Api::Const(0x0409)),
    k("GetSystemDefaultUILanguage", 0, Api::Const(0x0409)),
    k("IsValidLocale", 2, Api::Const(1)),
    k("IsValidCodePage", 1, Api::Const(1)),
    k("EnumSystemLocalesA", 2, Api::Const(1)),
    k("VerSetConditionMask", 4, Api::Const(0)),
    // Three parameters, the last of them 64 bits.
    k("VerifyVersionInfoA", 4, Api::Const(1)),
    k("VerifyVersionInfoW", 4, Api::Const(1)),
    k("FindFirstFileA", 2, Api::Const(0xffff_ffff)),
    k("FindFirstFileW", 2, Api::Const(0xffff_ffff)),
    k("FindNextFileA", 2, Api::Const(0)),
    k("FindClose", 1, Api::Const(1)),
    k("CreateDirectoryA", 2, Api::Const(0)),
    k("CreateDirectoryW", 2, Api::Const(0)),
    k("GetFileAttributesA", 1, Api::Const(0xffff_ffff)),
    k("GetFileAttributesW", 1, Api::Const(0xffff_ffff)),
    k(
        "GetFileAttributesExA",
        3,
        Api::GetFileAttributesEx { wide: false },
    ),
    k(
        "GetFileAttributesExW",
        3,
        Api::GetFileAttributesEx { wide: true },
    ),
    k("SetFileAttributesA", 2, Api::Const(0)),
    k("CopyFileA", 3, Api::Const(0)),
    k("MoveFileA", 2, Api::Const(0)),
    k("GetDriveTypeA", 1, Api::Const(3)),
    k("GetLogicalDrives", 0, Api::Const(4)),
    k("GetComputerNameA", 2, Api::Const(0)),
    k("LoadLibraryExA", 3, Api::LoadLibrary { wide: false }),
    k("GetCPInfo", 2, Api::Const(1)),
    k("GetOEMCP", 0, Api::Const(437)),
    k("GetStringTypeA", 5, Api::Const(1)),
    k("GetStringTypeW", 4, Api::Const(1)),
    k("MultiByteToWideChar", 6, Api::Const(0)),
    k("WideCharToMultiByte", 8, Api::Const(0)),
    k("LCMapStringA", 6, Api::Const(0)),
    k("LCMapStringW", 6, Api::Const(0)),
    k("GetLocaleInfoA", 4, Api::GetLocaleInfo { wide: false }),
    k("GetLocaleInfoW", 4, Api::GetLocaleInfo { wide: true }),
    k("SetHandleCount", 1, Api::Const(1)),
    k("GetFileType", 1, Api::Const(1)),
    k("GetEnvironmentStrings", 0, Api::Const(0)),
    k("FreeEnvironmentStringsA", 1, Api::Const(1)),
    k("FreeEnvironmentStringsW", 1, Api::Const(1)),
    k("RtlUnwind", 4, Api::Const(0)),
    k("UnhandledExceptionFilter", 1, Api::Const(0)),
    k("SetConsoleCtrlHandler", 2, Api::Const(1)),
    k("GetSystemTime", 1, Api::Const(0)),
    k("GetLocalTime", 1, Api::Const(0)),
    k("GetSystemDirectoryW", 2, Api::Const(0)),
    k("GetWindowsDirectoryA", 2, Api::Const(0)),
    k("GetTempPathA", 2, Api::Const(0)),
    k("FindResourceA", 3, Api::Const(0)),
    k("LoadResource", 2, Api::Const(0)),
    k("LockResource", 1, Api::Const(0)),
    k("SizeofResource", 2, Api::Const(0)),
    k("CreateFileMappingA", 6, Api::CreateFileMapping),
    k("CreateFileMappingW", 6, Api::CreateFileMapping),
    k("MapViewOfFile", 5, Api::MapViewOfFile),
    k("MapViewOfFileEx", 6, Api::MapViewOfFile),
    k("UnmapViewOfFile", 1, Api::Const(1)),
    k("SetFilePointer", 4, Api::SetFilePointer),
    k("GetFileSize", 2, Api::GetFileSize),
    k("GetFileSizeEx", 2, Api::GetFileSizeEx),
    k("DeleteFileA", 1, Api::Const(1)),
    k("IsBadReadPtr", 2, Api::IsBadPtr),
    k("IsBadWritePtr", 2, Api::IsBadPtr),
    k("GlobalMemoryStatus", 1, Api::Const(0)),
    k("ExitThread", 1, Api::ExitProcess),
    k("FreeConsole", 0, Api::Const(1)),
    k("Beep", 2, Api::Const(1)),
    k("WriteProcessMemory", 5, Api::Const(0)),
    k("ReadProcessMemory", 5, Api::Const(0)),
    k("CreateProcessA", 10, Api::Const(0)),
    k("CreateProcessW", 10, Api::Const(0)),
    k("GetThreadContext", 2, Api::Const(0)),
    k("SetThreadContext", 2, Api::Const(0)),
    k("ResumeThread", 1, Api::Const(0)),
    // --- user32 / advapi32 / the small system DLLs ---------------------
    u("MessageBoxA", 4, Api::Const(1)),
    u("MessageBoxW", 4, Api::Const(1)),
    u("GetSystemMetrics", 1, Api::Const(1024)),
    u("GetDesktopWindow", 0, Api::Const(0x0001_0010)),
    u("GetForegroundWindow", 0, Api::Const(0)),
    u("FindWindowA", 2, Api::Const(0)),
    u("ShowWindow", 2, Api::Const(1)),
    u("DefWindowProcA", 4, Api::Const(0)),
    u("PostQuitMessage", 1, Api::Const(0)),
    u("RegisterClassA", 1, Api::Const(1)),
    u("LoadIconA", 2, Api::Const(0)),
    u("LoadCursorA", 2, Api::Const(0)),
    u("SetTimer", 4, Api::Const(1)),
    u("KillTimer", 2, Api::Const(1)),
    u("CharUpperBuffA", 2, Api::Const(0)),
    u("CharNextA", 1, Api::CharNext { wide: false }),
    u("CharNextW", 1, Api::CharNext { wide: true }),
    u("wsprintfA", 0, Api::Const(0)),
    ApiSpec {
        module: "advapi32.dll",
        name: "RegOpenKeyExA",
        argc: 5,
        api: Api::Const(2), // ERROR_FILE_NOT_FOUND
    },
    ApiSpec {
        module: "advapi32.dll",
        name: "RegOpenKeyExW",
        argc: 5,
        api: Api::Const(2),
    },
    ApiSpec {
        module: "advapi32.dll",
        name: "RegQueryValueExW",
        argc: 6,
        api: Api::Const(2),
    },
    ApiSpec {
        module: "advapi32.dll",
        name: "RegQueryValueExA",
        argc: 6,
        api: Api::Const(2),
    },
    ApiSpec {
        module: "advapi32.dll",
        name: "RegCloseKey",
        argc: 1,
        api: Api::Const(0),
    },
    ApiSpec {
        module: "advapi32.dll",
        name: "GetUserNameA",
        argc: 2,
        api: Api::Const(0),
    },
    ApiSpec {
        module: "comctl32.dll",
        name: "InitCommonControls",
        argc: 0,
        api: Api::Const(0),
    },
    ApiSpec {
        module: "ole32.dll",
        name: "CoInitialize",
        argc: 1,
        api: Api::Const(0),
    },
    ApiSpec {
        module: "ole32.dll",
        name: "CoUninitialize",
        argc: 0,
        api: Api::Const(0),
    },
    ApiSpec {
        module: "ole32.dll",
        name: "CoCreateInstance",
        argc: 5,
        api: Api::Const(0x8000_4005), // E_FAIL
    },
    ApiSpec {
        module: "shell32.dll",
        name: "ShellExecuteA",
        argc: 6,
        api: Api::Const(42),
    },
    ApiSpec {
        module: "mscoree.dll",
        name: "_CorExeMain",
        argc: 0,
        // Handing control to the .NET runtime ends the part of the program an
        // x86 emulator can follow: everything past it is IL. Treated as a clean
        // end, so whatever the native stub rebuilt is dumped rather than thrown
        // away for stopping somewhere unexpected.
        api: Api::ExitProcess,
    },
    ApiSpec {
        module: "mscoree.dll",
        name: "_CorDllMain",
        argc: 0,
        api: Api::ExitProcess,
    },
];

/// Shorthand for a `kernel32` export (most of the table).
const fn k(name: &'static str, argc: u8, api: Api) -> ApiSpec {
    ApiSpec {
        module: "kernel32.dll",
        name,
        argc,
        api,
    }
}

/// Shorthand for a `user32` export.
const fn u(name: &'static str, argc: u8, api: Api) -> ApiSpec {
    ApiSpec {
        module: "user32.dll",
        name,
        argc,
        api,
    }
}

/// Shorthand for a C-runtime export: cdecl, so the callee removes nothing.
const fn c(name: &'static str, api: Api) -> ApiSpec {
    ApiSpec {
        module: "msvcrt.dll",
        name,
        argc: 0,
        api,
    }
}

/// Modules present from the start, in loader order. `ntdll` before `kernel32`
/// because that is the order the initialisation-order list has them in, and
/// stubs index that list positionally.
const PRELOADED: &[(&str, u32)] = &[
    ("ntdll.dll", 0x7c90_0000),
    ("kernel32.dll", 0x7c80_0000),
    ("user32.dll", 0x7e41_0000),
    ("advapi32.dll", 0x77dd_0000),
    ("msvcrt.dll", 0x7c34_0000),
];

/// A resolved export: the trap address, and what to do when it is reached.
#[derive(Debug)]
struct Trap {
    api: Option<Api>,
    argc: u8,
    module: String,
    name: String,
}

/// What servicing an API call asked the driver to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApiEffect {
    /// Execution continues at the return address.
    Continue,
    /// The stub called `ExitProcess`: it is done, and whatever it produced is
    /// all there will be.
    Exit,
    /// An export with no implementation was called. Execution continues from
    /// the return address with `eax = 0` and the arguments left in place: the
    /// stack is now wrong by whatever a `stdcall` callee would have removed.
    /// The driver ends a run that makes too many of these calls.
    Unimplemented,
}

#[derive(Debug)]
pub struct Env<'a> {
    pub modules: Vec<Module>,
    /// The bytes of the file being emulated.
    ///
    /// A stub is entitled to read the program it is part of, and many do:
    /// installers and self-extractors keep their payload as an overlay past the
    /// last section and reach it with `CreateFile`/`ReadFile` on their own path
    /// rather than through the loaded image. Refusing that (an invalid handle)
    /// makes those stubs report an error and exit, which is exactly what
    /// happened. Serving it from the buffer already in memory costs nothing and
    /// touches no host file: the only path that resolves is the program's own.
    file: &'a [u8],
    /// Open handles onto that file, with their read positions.
    open_files: FxHashMap<u32, u32>,
    next_handle: u32,
    /// Scratch cell handed back by the CRT's `__p__*` accessors.
    crt_cell: u32,
    traps: FxHashMap<u32, Trap>,
    /// The lowest trap of each name, by module name and export name. The names
    /// come from the file, hence the keyed hasher of the standard map.
    by_name: HashMap<String, HashMap<String, u32>>,
    /// Instruction budget of the run, which binding the imports stops at.
    pub max_ticks: u64,
    /// Base address of the emulated program image (what `GetModuleHandle(NULL)`
    /// returns).
    pub image_base: u32,
    image_size: u32,
    heap_next: u32,
    /// Live allocations, base to size. Regions handed out by `VirtualAlloc` are
    /// where a packer that does not unpack in place puts the payload, so the
    /// unpacker inspects them when looking for a dump.
    pub allocations: Vec<(u32, u32)>,
    last_error: u32,
    tick: u32,
    perf: u64,
    /// Per-index TLS values and which indices `TlsAlloc` handed out, both
    /// `TLS_SLOTS` long so a guest cannot grow them.
    tls: Vec<u32>,
    tls_used: Vec<bool>,
    /// Exports that were called but not implemented, for diagnostics.
    pub missing_apis: Vec<String>,
    /// Record every serviced call. Off on the scan path; the triage tool turns
    /// it on, because a stub that gives up usually did so because of an answer
    /// this environment gave it, and the call log is the only place that shows.
    pub trace: bool,
    pub api_log: Vec<String>,
    /// Bytes moved by block-copy APIs since the driver last collected them.
    ///
    /// The tick budget bounds how many instructions run, which is a fair proxy
    /// for work right up until one instruction moves 64 MiB. `memcpy` and its
    /// relatives do exactly that, so a stub can loop over them and spend the
    /// whole budget's worth of ticks while doing a budget's worth of copying per
    /// tick. Reporting the volume lets the driver charge for it, the same way
    /// `rep movsb` is charged per iteration rather than per instruction.
    bulk_bytes: u64,
}

impl<'a> Env<'a> {
    /// Build the environment: TEB, PEB, loader lists and the synthetic modules.
    pub fn new(
        mem: &mut Mem,
        image_base: u32,
        image_size: u32,
        file: &'a [u8],
    ) -> Result<Self, Stop> {
        let mut env = Env {
            modules: Vec::new(),
            file,
            open_files: FxHashMap::default(),
            next_handle: FILE_HANDLE_BASE,
            crt_cell: ENV_BASE + 0x100,
            traps: FxHashMap::default(),
            by_name: HashMap::new(),
            max_ticks: u64::MAX,
            image_base,
            image_size,
            heap_next: HEAP_BASE,
            allocations: Vec::new(),
            last_error: 0,
            tick: 0x0001_0000,
            perf: 0x0010_0000,
            tls: vec![0; TLS_SLOTS],
            tls_used: vec![false; TLS_SLOTS],
            missing_apis: Vec::new(),
            trace: false,
            api_log: Vec::new(),
            bulk_bytes: 0,
        };
        // Slot 0 starts taken: the first `TlsAlloc` returns 1.
        env.tls_used[0] = true;
        map(mem, STACK_BASE, STACK_SIZE)?;
        map(mem, ENV_BASE, PAGE_SIZE as u32)?;
        map(mem, LDR_BASE, 0x4000)?;
        env.build_shared_user_data(mem)?;

        for &(name, base) in PRELOADED {
            // The image is mapped before the environment is built, and it is
            // free to claim any base, including the address a real system DLL
            // lives at. Laying a synthetic module over it would corrupt the
            // program being unpacked and hide the emulator's own traps inside
            // it, so a colliding module is placed elsewhere instead.
            let mut at = base;
            for _ in 0..64 {
                if !mem.any_mapped(at, MODULE_SIZE) {
                    break;
                }
                at = at.saturating_sub(MODULE_SIZE);
            }
            env.create_module(mem, name, at)?;
        }
        env.build_teb_peb(mem, image_base, image_size)?;

        // Strings the string-returning APIs hand back.
        write_c_str(mem, ENV_BASE, "C:\\sample.exe")?;
        write_c_str(mem, ENV_BASE + 0x40, "\"C:\\sample.exe\"")?;
        Ok(env)
    }

    /// Address range the export traps live in, so the driver can recognise a
    /// call into one before it tries to decode an instruction there.
    pub fn is_trap(&self, addr: u32) -> bool {
        self.traps.contains_key(&addr)
    }

    /// The return address a thread starts with: inside `kernel32`, as on
    /// Windows, where a thread's first frame returns into
    /// `BaseProcessStart`.
    ///
    /// This is not cosmetic. A stub that wants `kernel32`'s base without
    /// touching the PEB reads the return address off the stack and walks
    /// *backwards* looking for the `MZ` header of the module it points into.
    /// Point the return address at a made-up sentinel and that walk runs off
    /// into unmapped memory; point it into the synthetic `kernel32` and the
    /// walk finds exactly what it is looking for.
    pub fn process_return(&self) -> u32 {
        self.kernel32_base() + RETURN_OFFSET
    }

    /// Return address handed to an SEH handler, in the same module for the same
    /// reason.
    pub fn seh_return(&self) -> u32 {
        self.kernel32_base() + RETURN_OFFSET + 0x10
    }

    /// Handler of the registration record `ntdll` links in front of the chain
    /// while a handler runs. An exception raised inside a handler reaches it
    /// first; the driver answers `ExceptionContinueSearch` for it.
    pub fn seh_nested(&self) -> u32 {
        self.kernel32_base() + RETURN_OFFSET + 0x30
    }

    /// Return address a TLS callback returns to, so the driver runs the next
    /// one. A distinct sentinel from `process_return` because a callback
    /// returning is not the stub returning to the loader.
    pub fn tls_return(&self) -> u32 {
        self.kernel32_base() + RETURN_OFFSET + 0x20
    }

    /// Set up the static TLS block the way the loader does before a TLS
    /// callback runs: a copy of the module's TLS template (raw data plus zero
    /// fill), the TEB's `ThreadLocalStoragePointer` pointing at a one-slot array
    /// that holds it, and the assigned index written to `*index_va`.
    ///
    /// Returns the block's base, or `None` when the allocation does not fit.
    pub fn install_static_tls(
        &mut self,
        mem: &mut Mem,
        template: &[u8],
        index: u32,
        index_va: u32,
    ) -> Result<Option<u32>, Stop> {
        let block = self.alloc(mem, 0, (template.len() as u32).max(1));
        if block == 0 {
            return Ok(None);
        }
        mem.write_bytes(block, template).map_err(Stop::Fault)?;
        let array = self.alloc(mem, 0, (index + 1) * 4);
        if array == 0 {
            return Ok(None);
        }
        mem.write_u32(array + index * 4, block)
            .map_err(Stop::Fault)?;
        // TEB.ThreadLocalStoragePointer is at offset 0x2C on x86 [pe][dbg].
        mem.write_u32(TEB_BASE + 0x2c, array).map_err(Stop::Fault)?;
        if index_va != 0 {
            mem.write_u32(index_va, index).map_err(Stop::Fault)?;
        }
        Ok(Some(block))
    }

    fn kernel32_base(&self) -> u32 {
        self.find_module_by_name("kernel32.dll")
            .map(|m| m.base)
            .unwrap_or(0x7c80_0000)
    }

    fn find_module(&self, base: u32) -> Option<&Module> {
        self.modules.iter().find(|m| m.base == base)
    }

    /// `GetModuleHandle`: the program for a null name, otherwise the module
    /// of that name, which is loaded on the spot when it is a system DLL.
    fn module_handle(&mut self, mem: &mut Mem, name_ptr: u32, wide: bool) -> Result<u32, Stop> {
        if name_ptr == 0 {
            return Ok(self.image_base);
        }
        let name = self.name(mem, name_ptr, wide)?;
        Ok(match self.find_module_by_name(&name).map(|m| m.base) {
            Some(b) => b,
            // A system DLL a real process has loaded (or would have
            // loaded by now) reports as present, because a stub that
            // asks for one and is told "not loaded" concludes it is
            // running somewhere broken and gives up; `mscoree.dll`
            // is how every packed .NET binary stopped. Anything
            // *not* on this list still reports absent: naming an
            // unknown DLL is how a stub probes for a sandbox, and
            // the honest answer there is that it is not there.
            None if is_system_dll(&name) => self.load_module(mem, &name),
            None => 0,
        })
    }

    /// Load a library that is not loaded yet and return its base, 0 when there
    /// is no room for it.
    fn load_module(&mut self, mem: &mut Mem, name: &str) -> u32 {
        match self.next_module_base(mem) {
            Some(base) if self.create_module(mem, name, base).is_ok() => base,
            _ => 0,
        }
    }

    /// A name an export was given: a library, a function or a path. Charged by
    /// length.
    fn name(&mut self, mem: &mut Mem, addr: u32, wide: bool) -> Result<String, Stop> {
        let name = read_str(mem, addr, wide)?;
        self.bulk_bytes += LOOKUP_CHARGE + name.len() as u64 * LOOKUP_CHARGE / 4;
        Ok(name)
    }

    /// The bytes of a NUL-terminated string, however long, without the
    /// terminator. Charged by length, when it ends in a fault too.
    fn string(&mut self, mem: &mut Mem, addr: u32, wide: bool) -> Result<Vec<u8>, Stop> {
        let mut out = Vec::new();
        let read = loop {
            let at = addr.wrapping_add(out.len() as u32);
            let c = if wide {
                mem.read_u16(at)
            } else {
                mem.read_u8(at).map(u16::from)
            };
            match c {
                Ok(0) => break Ok(()),
                Ok(c) if wide => out.extend_from_slice(&c.to_le_bytes()),
                Ok(c) => out.push(c as u8),
                Err(f) => break Err(Stop::Fault(f)),
            }
        };
        self.bulk_bytes += LOOKUP_CHARGE + out.len() as u64 * LOOKUP_CHARGE / 4;
        read.map(|()| out)
    }

    fn add_trap(&mut self, addr: u32, trap: Trap) {
        self.by_name
            .entry(trap.module.clone())
            .or_default()
            .entry(trap.name.clone())
            .and_modify(|lowest| *lowest = addr.min(*lowest))
            .or_insert(addr);
        self.traps.insert(addr, trap);
    }

    /// The library and the export that the address `addr` stands for, if it is
    /// one the emulator gave out. An export by ordinal is `#` and its number.
    pub fn export_at(&self, addr: u32) -> Option<(String, String)> {
        self.traps
            .get(&addr)
            .map(|t| (t.module.clone(), t.name.clone()))
    }

    /// The span the synthetic modules take: no address of an export is outside.
    pub fn exports_between(&self) -> (u32, u32) {
        let low = self.modules.iter().map(|m| m.base).min().unwrap_or(0);
        let high = self
            .modules
            .iter()
            .map(|m| m.base.saturating_add(m.size))
            .max()
            .unwrap_or(0);
        (low, high)
    }

    fn find_module_by_name(&self, name: &str) -> Option<&Module> {
        let want = normalize_module(name);
        self.modules.iter().find(|m| m.name == want)
    }

    /// The sorted export set a synthetic module advertises: every API the
    /// emulator implements for it, plus the real DLL's other documented export
    /// names, bounded so the directory stays below the trap range.
    ///
    /// The list is sorted by name, because Windows keeps the export name table
    /// sorted and hand-written resolvers binary-search it. Implemented exports
    /// are never dropped by the size bound; only extra names are.
    fn module_exports(&self, name: &str) -> Vec<(&'static str, Option<Api>, u8)> {
        let mut implemented: Vec<(&'static str, Option<Api>, u8)> = APIS
            .iter()
            .filter(|s| s.module == name)
            .map(|s| (s.name, Some(s.api), s.argc))
            .collect();

        // Running size of the export directory below RVA 0x1000: the three
        // parallel arrays (10 bytes an entry) plus the name strings, plus the
        // module's own name string. Kept under `MAX_EXPORT_DIR`.
        let mut used = 40u32 + export_dir_name(name).len() as u32 + 1;
        let entry_cost = |s: &str| 10 + s.len() as u32 + 1;
        for (ename, ..) in &implemented {
            used += entry_cost(ename);
        }

        let preloaded = EXTRA_EXPORTS.iter().find(|(m, _)| *m == name);
        let list = preloaded
            .map(|(_, list)| *list)
            .or_else(|| loaded_export_list(name));
        if let Some(list) = list {
            let known: std::collections::HashSet<&str> =
                implemented.iter().map(|(n, ..)| *n).collect();
            for ename in list.lines().map(str::trim).filter(|l| !l.is_empty()) {
                if known.contains(ename) {
                    continue;
                }
                let cost = entry_cost(ename);
                if used + cost > MAX_EXPORT_DIR {
                    break;
                }
                used += cost;
                // A name this module exports but the emulator implements under
                // another module (a forwarder) resolves to that implementation,
                // as `export_addr` does by name across modules. Only a name no
                // module implements becomes an unimplemented trap.
                let spec = APIS.iter().find(|s| s.name == ename);
                implemented.push((
                    ename,
                    spec.map(|s| s.api),
                    spec.map(|s| s.argc).unwrap_or(0),
                ));
            }
        }
        implemented.sort_by(|a, b| a.0.cmp(b.0));
        implemented
    }

    /// Create a synthetic DLL: PE headers and an export directory. The directory
    /// names every API the emulator implements for the module *and* the real
    /// DLL's other documented exports (names only), so a stub that resolves imports by
    /// hashing export names finds what it looks for. Each export points at a
    /// trap; an unimplemented one's trap reports itself and returns failure when
    /// called, never undefined behaviour.
    fn create_module(&mut self, mem: &mut Mem, name: &str, base: u32) -> Result<(), Stop> {
        map(mem, base, MODULE_SIZE)?;
        let name = normalize_module(name);
        let exports = self.module_exports(&name);

        let mut trap = base + TRAP_OFFSET;
        // Export directory at RVA 0x1000, arrays and strings after it.
        let ed_rva = 0x1000u32;
        let n = exports.len() as u32;
        // A DLL whose name list the emulator does not carry still has to
        // answer an import by ordinal, which a stub resolves by indexing the
        // export table itself: past `NumberOfFunctions` it takes a fallback
        // that does not exist on Windows. Such a module gets nameless slots
        // after its named exports, up to `ANON_ORDINALS` functions. With a
        // list of names for a module made on load, the nameless ordinals come
        // first instead (see `LOADED_EXPORTS`).
        let (before, after) = if EXTRA_EXPORTS.iter().any(|(m, _)| *m == name) {
            (0, 0)
        } else if loaded_export_list(&name).is_some() {
            (ANON_ORDINALS, 0)
        } else {
            (0, ANON_ORDINALS.saturating_sub(n))
        };
        let total = before + n + after;
        let funcs_rva = ed_rva + 40;
        let names_rva = funcs_rva + total * 4;
        let ords_rva = names_rva + n * 4;
        let strings_rva = ords_rva + n * 2;

        let mut ed = Vec::with_capacity(40);
        ed.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
        ed.extend_from_slice(&0u32.to_le_bytes()); // TimeDateStamp
        ed.extend_from_slice(&0u32.to_le_bytes()); // Major/Minor version
        ed.extend_from_slice(&0u32.to_le_bytes()); // Name, patched below
        ed.extend_from_slice(&1u32.to_le_bytes()); // Base ordinal
        ed.extend_from_slice(&total.to_le_bytes()); // NumberOfFunctions
        ed.extend_from_slice(&n.to_le_bytes()); // NumberOfNames
        ed.extend_from_slice(&funcs_rva.to_le_bytes());
        ed.extend_from_slice(&names_rva.to_le_bytes());
        ed.extend_from_slice(&ords_rva.to_le_bytes());
        mem.write_bytes(base + ed_rva, &ed).map_err(Stop::Fault)?;

        let mut str_rva = strings_rva;
        for (i, (ename, api, argc)) in exports.iter().enumerate() {
            let i = i as u32;
            mem.write_u32(base + funcs_rva + (before + i) * 4, trap - base)
                .map_err(Stop::Fault)?;
            mem.write_u32(base + names_rva + i * 4, str_rva)
                .map_err(Stop::Fault)?;
            mem.write_u16(base + ords_rva + i * 2, (before + i) as u16)
                .map_err(Stop::Fault)?;
            write_c_str(mem, base + str_rva, ename)?;
            str_rva += ename.len() as u32 + 1;
            self.add_trap(
                trap,
                Trap {
                    api: *api,
                    argc: *argc,
                    module: name.clone(),
                    name: ename.to_string(),
                },
            );
            trap += TRAP_STRIDE;
        }
        // The slots with no name: each a trap called `#ordinal`.
        for i in (0..before).chain(before + n..total) {
            mem.write_u32(base + funcs_rva + i * 4, trap - base)
                .map_err(Stop::Fault)?;
            self.add_trap(
                trap,
                Trap {
                    api: None,
                    argc: 0,
                    module: name.clone(),
                    name: format!("#{}", i + 1),
                },
            );
            trap += TRAP_STRIDE;
        }
        // The DLL's own name, spelled as the real export directory spells it.
        // tElock reads it to check that the module it found is `KERNEL32` and
        // spins forever when it is not.
        let export_name = export_dir_name(&name);
        write_c_str(mem, base + str_rva, &export_name)?;
        mem.write_u32(base + ed_rva + 12, str_rva)
            .map_err(Stop::Fault)?;
        str_rva += export_name.len() as u32 + 1;

        write_module_headers(mem, base, MODULE_SIZE, ed_rva, str_rva - ed_rva)?;
        self.modules.push(Module {
            name,
            base,
            size: MODULE_SIZE,
            trap_next: trap,
        });
        Ok(())
    }

    // Where each layout fact below comes from (pinned sources in the NOTICE):
    //   [pe]  Microsoft PE Format specification, "The .tls Section".
    //   [dbg] Microsoft debugger documentation: `dt` output on 32-bit Windows.
    //   [wtl] Microsoft winternl.h reference; x86 offsets follow from the
    //         documented member types.
    //   [kus] Microsoft WDK reference for KUSER_SHARED_DATA, which gives the
    //         field order but not every type, so not the offsets.
    //   [obs] Not given by those sources. Each is observable on 32-bit Windows
    //         by comparing the field with the API that reports the same value
    //         (listed in the NOTICE); kept on that basis.

    /// Fill `KUSER_SHARED_DATA` with the handful of fields a stub reads: the
    /// interrupt/tick counters (used for timing checks) and the OS version.
    fn build_shared_user_data(&self, mem: &mut Mem) -> Result<(), Stop> {
        map(mem, SHARED_USER_DATA, PAGE_SIZE as u32)?;
        mem.write_u32(SHARED_USER_DATA, 0x0010_0000)
            .map_err(Stop::Fault)?; // TickCountLowDeprecated [kus][obs]
        mem.write_u32(SHARED_USER_DATA + 0x04, 0x000f_a000)
            .map_err(Stop::Fault)?; // TickCountMultiplier [kus][obs]
        mem.write_u32(SHARED_USER_DATA + 0x08, 0x0010_0000)
            .map_err(Stop::Fault)?; // InterruptTime, low part [kus][obs]
        mem.write_u32(SHARED_USER_DATA + 0x14, 0x1000_0000)
            .map_err(Stop::Fault)?; // SystemTime, low part [kus][obs]
        write_utf16(mem, SHARED_USER_DATA + 0x30, "C:\\WINDOWS")?; // NtSystemRoot [kus][obs]
        mem.write_u32(SHARED_USER_DATA + 0x26c, 5)
            .map_err(Stop::Fault)?; // NtMajorVersion [kus][obs]
        mem.write_u32(SHARED_USER_DATA + 0x270, 1)
            .map_err(Stop::Fault)?; // NtMinorVersion [kus][obs]
        Ok(())
    }

    /// Build the TEB, PEB and the three loader module lists.
    fn build_teb_peb(
        &mut self,
        mem: &mut Mem,
        image_base: u32,
        image_size: u32,
    ) -> Result<(), Stop> {
        map(mem, TEB_BASE, PAGE_SIZE as u32)?;
        map(mem, PEB_BASE, PAGE_SIZE as u32)?;

        // TEB. NtTib (an NT_TIB) is at 0x00 [dbg]; its members' order is
        // consistent with the [dbg] `dd` example, and is [obs].
        mem.write_u32(TEB_BASE, 0xffff_ffff).map_err(Stop::Fault)?; // NtTib.ExceptionList: chain end [obs]
        mem.write_u32(TEB_BASE + 0x04, STACK_TOP)
            .map_err(Stop::Fault)?; // NtTib.StackBase [obs]
        mem.write_u32(TEB_BASE + 0x08, STACK_BASE)
            .map_err(Stop::Fault)?; // NtTib.StackLimit [obs]
        mem.write_u32(TEB_BASE + 0x18, TEB_BASE)
            .map_err(Stop::Fault)?; // NtTib.Self [obs]
        mem.write_u32(TEB_BASE + 0x20, PROCESS_ID)
            .map_err(Stop::Fault)?; // ClientId.UniqueProcess: ClientId at 0x20 [dbg], member order [obs]
        mem.write_u32(TEB_BASE + 0x24, THREAD_ID)
            .map_err(Stop::Fault)?; // ClientId.UniqueThread [obs]
        mem.write_u32(TEB_BASE + 0x30, PEB_BASE)
            .map_err(Stop::Fault)?; // ProcessEnvironmentBlock [dbg]

        // PEB. `BeingDebugged` and `NtGlobalFlag` are the two fields anti-debug
        // stubs read directly, and both say "no debugger".
        mem.write_u32(PEB_BASE + 0x08, image_base)
            .map_err(Stop::Fault)?; // ImageBaseAddress [obs]
        mem.write_u32(PEB_BASE + 0x0c, LDR_BASE)
            .map_err(Stop::Fault)?; // Ldr [dbg]
        mem.write_u32(PEB_BASE + 0x18, PROCESS_HEAP)
            .map_err(Stop::Fault)?; // ProcessHeap [obs]
        mem.write_u32(PEB_BASE + 0x64, 1).map_err(Stop::Fault)?; // NumberOfProcessors [obs]
        mem.write_u32(PEB_BASE + 0x68, 0).map_err(Stop::Fault)?; // NtGlobalFlag [obs]
        mem.write_u32(PEB_BASE + 0xa4, 5).map_err(Stop::Fault)?; // OSMajorVersion [obs]
        mem.write_u32(PEB_BASE + 0xa8, 1).map_err(Stop::Fault)?; // OSMinorVersion [obs]
        mem.write_u32(PEB_BASE + 0xac, 2600).map_err(Stop::Fault)?; // OSBuildNumber [obs]
        mem.write_u32(PEB_BASE + 0xb0, 2).map_err(Stop::Fault)?; // OSPlatformId [obs]

        // PEB_LDR_DATA followed by one LDR_DATA_TABLE_ENTRY per module. The
        // executable itself comes first in load and memory order, but not in
        // initialisation order, which is what a stub indexing
        // `Ldr->InInitializationOrderModuleList` to reach `kernel32` relies on.
        let ldr = LDR_BASE;
        let entry0 = LDR_BASE + 0x100;
        const ENTRY_SIZE: u32 = 0x60;

        struct L {
            base: u32,
            size: u32,
            name: String,
            in_init: bool,
        }
        let mut list = vec![L {
            base: image_base,
            size: image_size,
            name: "sample.exe".to_string(),
            in_init: false,
        }];
        for m in &self.modules {
            list.push(L {
                base: m.base,
                size: m.size,
                name: m.name.clone(),
                in_init: true,
            });
        }

        let addr_of = |i: usize| entry0 + i as u32 * ENTRY_SIZE;
        let load_head = ldr + 0x0c;
        let mem_head = ldr + 0x14;
        let init_head = ldr + 0x1c;

        // PEB_LDR_DATA: Length (0x28), Initialized, and the three list heads at
        // 0x0c / 0x14 / 0x1c [dbg].
        mem.write_u32(ldr, 0x28).map_err(Stop::Fault)?; // Length [dbg]
        mem.write_u32(ldr + 4, 1).map_err(Stop::Fault)?; // Initialized [dbg]

        let init_idx: Vec<usize> = (0..list.len()).filter(|&i| list[i].in_init).collect();
        let all_idx: Vec<usize> = (0..list.len()).collect();

        // Cross-link one doubly-linked list. `off` is where in the entry the
        // links for this list live; the head is a LIST_ENTRY in PEB_LDR_DATA.
        let link = |mem: &mut Mem, head: u32, off: u32, order: &[usize]| -> Result<(), Stop> {
            let node = |i: usize| addr_of(i) + off;
            for (pos, &i) in order.iter().enumerate() {
                let next = if pos + 1 < order.len() {
                    node(order[pos + 1])
                } else {
                    head
                };
                let prev = if pos > 0 { node(order[pos - 1]) } else { head };
                mem.write_u32(node(i), next).map_err(Stop::Fault)?;
                mem.write_u32(node(i) + 4, prev).map_err(Stop::Fault)?;
            }
            let first = order.first().map(|&i| node(i)).unwrap_or(head);
            let last = order.last().map(|&i| node(i)).unwrap_or(head);
            mem.write_u32(head, first).map_err(Stop::Fault)?;
            mem.write_u32(head + 4, last).map_err(Stop::Fault)?;
            Ok(())
        };
        // LDR_DATA_TABLE_ENTRY links. InMemoryOrderLinks at 0x08 [wtl]. The
        // load-order links at 0x00 follow from the [dbg] example, where the two
        // lists' heads point 8 bytes apart into the same entry. The
        // initialisation-order links fill the documented reserved slot at 0x10
        // [wtl], their meaning [obs].
        link(mem, load_head, 0x00, &all_idx)?;
        link(mem, mem_head, 0x08, &all_idx)?;
        link(mem, init_head, 0x10, &init_idx)?;

        for (i, l) in list.iter().enumerate() {
            let e = addr_of(i);
            mem.write_u32(e + 0x18, l.base).map_err(Stop::Fault)?; // DllBase [wtl]
            mem.write_u32(e + 0x1c, l.base).map_err(Stop::Fault)?; // EntryPoint: reserved slot [wtl], meaning [obs]
            mem.write_u32(e + 0x20, l.size).map_err(Stop::Fault)?; // SizeOfImage: reserved slot [wtl], meaning [obs]
            // FullDllName at 0x24 [wtl] and BaseDllName at 0x2c (reserved slot
            // [wtl], meaning [obs]), as UNICODE_STRINGs into the string area
            // after the entries.
            let str_addr = entry0 + list.len() as u32 * ENTRY_SIZE + i as u32 * 0x80;
            let wide: Vec<u8> = l
                .name
                .encode_utf16()
                .flat_map(|u| u.to_le_bytes())
                .chain([0, 0])
                .collect();
            mem.write_bytes(str_addr, &wide).map_err(Stop::Fault)?;
            let len = (l.name.len() * 2) as u16;
            for off in [0x24u32, 0x2c] {
                mem.write_u16(e + off, len).map_err(Stop::Fault)?;
                mem.write_u16(e + off + 2, len + 2).map_err(Stop::Fault)?;
                mem.write_u32(e + off + 4, str_addr).map_err(Stop::Fault)?;
            }
        }
        Ok(())
    }

    /// Allocate `size` bytes of emulated memory at `addr` (or wherever there is
    /// room when `addr` is 0). Returns 0 when the request cannot be served,
    /// which is what a stub sees as a failed `VirtualAlloc`.
    fn alloc(&mut self, mem: &mut Mem, addr: u32, size: u32) -> u32 {
        if size == 0 || size > 512 << 20 {
            return 0;
        }
        // From the page `addr` is in to the one its last byte is in.
        let into = addr & (PAGE_SIZE as u32 - 1);
        let rounded = (into + size).next_multiple_of(PAGE_SIZE as u32);
        let base = if addr != 0 {
            self.bulk_bytes += pages_charge(rounded);
            addr - into
        } else {
            // An image may be based inside the allocator's range (0x01000000
            // is a common base); Windows never hands out memory that is
            // already mapped, so step over it. Each page looked at is charged:
            // a stub that maps pages in the way would otherwise make every
            // call search the whole range for free.
            let mut b = self.heap_next;
            loop {
                if b.saturating_add(rounded) >= HEAP_LIMIT {
                    return 0;
                }
                let Some(hit) = mem.first_mapped(b, rounded) else {
                    self.bulk_bytes += pages_charge(rounded);
                    break;
                };
                self.bulk_bytes += pages_charge(hit.saturating_sub(b)) + LOOKUP_CHARGE;
                b = (hit + PAGE_SIZE as u32).next_multiple_of(ALLOC_GRANULARITY);
            }
            self.heap_next = b + rounded + PAGE_SIZE as u32; // guard page
            b
        };
        if mem.map(base, rounded).is_err() {
            return 0;
        }
        // A stub reserves a region and commits it in the same place, any
        // number of times: one entry for each address.
        self.bulk_bytes += self.allocations.len() as u64 * SCAN_CHARGE;
        match self.allocations.iter_mut().find(|(b, _)| *b == base) {
            Some((_, size)) => *size = rounded.max(*size),
            None => self.allocations.push((base, rounded)),
        }
        base
    }

    /// What `page` is in: the base of the image, module or allocation, the size
    /// of the run of alike pages from `page` to its end, and whether it is an
    /// image. A page in none of them is a region of its own.
    fn region_at(&mut self, mem: &Mem, page: u32) -> (u32, u32, bool) {
        self.bulk_bytes += (self.modules.len() + self.allocations.len()) as u64 * SCAN_CHARGE;
        let holds = |&(base, size): &(u32, u32)| page >= base && page - base < size;
        let image = std::iter::once((self.image_base, self.image_size))
            .chain(self.modules.iter().map(|m| (m.base, m.size)))
            .find(holds);
        let Some((base, size)) = image.or_else(|| self.allocations.iter().copied().find(holds))
        else {
            return (page, PAGE_SIZE as u32, false);
        };
        let left = size - (page - base);
        let read_only = mem.is_read_only(page);
        let mut region = PAGE_SIZE as u32;
        while region < left {
            let Some(next) = page.checked_add(region) else {
                break;
            };
            if !mem.is_mapped(next, 1) || mem.is_read_only(next) != read_only {
                break;
            }
            region += PAGE_SIZE as u32;
        }
        self.bulk_bytes += pages_charge(region);
        (base, region, image.is_some())
    }

    /// Set the write protection of the pages of a range, and return what
    /// Windows calls the protection the first of them had.
    fn protect(&mut self, mem: &mut Mem, addr: u32, size: u32, new: u32) -> u32 {
        self.bulk_bytes += pages_charge(size);
        // Only write protection is modelled. The previous protection is
        // "everything", except on a read-only page, so that a stub that saves
        // and restores it puts back what it found.
        let was = if mem.is_read_only(addr) { 0x02 } else { 0x40 };
        // PAGE_READWRITE, WRITECOPY, EXECUTE_READWRITE, EXECUTE_WRITECOPY.
        let writable = new & 0xcc != 0;
        mem.set_read_only(addr, size, !writable);
        was
    }

    /// Whether `addr` is the entry point of an EXE laid out at the start of an
    /// allocation, entered from `from` outside it. A copy of the running file's
    /// own headers is the stub moving itself, not another program.
    pub fn is_placed_program_entry(&mut self, mem: &mut Mem, from: u32, addr: u32) -> bool {
        const IMAGE_FILE_DLL: u16 = 0x2000;
        self.bulk_bytes += self.allocations.len() as u64 * SCAN_CHARGE;
        let holds = |&&(base, size): &&(u32, u32)| addr >= base && addr - base < size;
        let Some(&(base, size)) = self.allocations.iter().find(holds) else {
            return false;
        };
        if size < 0x200 || (from >= base && from - base < size) || mem.snapshot(base, 2) != *b"MZ" {
            return false;
        }
        let pe = mem.read_u32(base.wrapping_add(0x3c)).unwrap_or(u32::MAX);
        // Signature, COFF header and the optional header up to the entry point.
        if pe > size.min(0x1000) - 44 {
            return false;
        }
        let at = base.wrapping_add(pe);
        let entry = mem.read_u32(at.wrapping_add(40)).unwrap_or(0);
        if mem.snapshot(at, 4) != *b"PE\0\0"
            || mem.read_u16(at.wrapping_add(22)).unwrap_or(IMAGE_FILE_DLL) & IMAGE_FILE_DLL != 0
            || mem.read_u16(at.wrapping_add(24)).ok() != Some(0x10b)
            || entry == 0
            || base.wrapping_add(entry) != addr
        {
            return false;
        }
        let headers = (pe as usize + 0x78).min(self.file.len());
        mem.snapshot(base, headers) != self.file[..headers]
    }

    /// Bytes moved by block-copy APIs since the last call, and reset.
    ///
    /// The driver turns this into ticks ([`BULK_BYTES_PER_TICK`]) so the budget
    /// bounds work rather than call count.
    pub fn take_bulk_bytes(&mut self) -> u64 {
        std::mem::take(&mut self.bulk_bytes)
    }

    /// The bytes of arguments the export at trap `addr` removes from the stack.
    pub fn argument_bytes(&self, addr: u32) -> u32 {
        self.traps.get(&addr).map_or(0, |t| u32::from(t.argc) * 4)
    }

    /// Service the call at a trap address. The instruction pointer is at the
    /// trap; on return it is at the caller's return address with the stack
    /// unwound per the export's calling convention.
    pub fn call(&mut self, cpu: &mut Cpu, mem: &mut Mem) -> Result<ApiEffect, Stop> {
        let addr = cpu.eip;
        let (api, argc, module, name) = match self.traps.get(&addr) {
            Some(t) => (t.api, t.argc, t.module.clone(), t.name.clone()),
            None => return Ok(ApiEffect::Unimplemented),
        };
        // Arguments as the callee sees them: [esp] is the return address.
        let ret = cpu.pop32(mem)?;

        let Some(api) = api else {
            // No implementation, but stopping here would throw away everything
            // the stub already rebuilt. Return to the caller with a failure
            // value and the arguments untouched: correct for a cdecl export,
            // and for a stdcall one it leaves the stack skewed, which is why
            // the call is recorded rather than passed over in silence.
            if self.missing_apis.len() < 64 {
                self.missing_apis.push(format!("{module}!{name}"));
            }
            cpu.regs[EAX] = 0;
            cpu.eip = ret;
            return Ok(ApiEffect::Unimplemented);
        };
        let arg = |cpu: &Cpu, mem: &mut Mem, i: u32| -> Result<u32, Stop> {
            mem.read_u32(cpu.regs[ESP].wrapping_add(i * 4))
                .map_err(Stop::Fault)
        };

        let mut effect = ApiEffect::Continue;
        let result: u32 = match api {
            Api::Const(v) => v,
            Api::LoadLibrary { wide } => {
                let p = arg(cpu, mem, 0)?;
                let name = self.name(mem, p, wide)?;
                match self.find_module_by_name(&name).map(|m| m.base) {
                    Some(b) => b,
                    None => self.load_module(mem, &name),
                }
            }
            Api::GetProcAddress => {
                let hmod = arg(cpu, mem, 0)?;
                let p = arg(cpu, mem, 1)?;
                self.resolve_export(mem, hmod, p)?
            }
            Api::GetModuleHandle { wide } => {
                let p = arg(cpu, mem, 0)?;
                self.module_handle(mem, p, wide)?
            }
            Api::GetModuleHandleEx { wide } => {
                let flags = arg(cpu, mem, 0)?;
                let p = arg(cpu, mem, 1)?;
                let out = arg(cpu, mem, 2)?;
                let h = if flags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS != 0 {
                    // `p` is an address inside the module.
                    self.modules
                        .iter()
                        .find(|m| p >= m.base && p - m.base < m.size)
                        .map(|m| m.base)
                        .or_else(|| {
                            (p >= self.image_base && p - self.image_base < self.image_size)
                                .then_some(self.image_base)
                        })
                        .unwrap_or(0)
                } else {
                    self.module_handle(mem, p, wide)?
                };
                mem.write_u32(out, h).map_err(Stop::Fault)?;
                u32::from(h != 0)
            }
            Api::GetModuleFileName { wide } => {
                let buf = arg(cpu, mem, 1)?;
                let cap = arg(cpu, mem, 2)?;
                let path = "C:\\sample.exe";
                write_str(mem, buf, path, wide, cap)?
            }
            Api::GetFullPathName { wide } => {
                let name = arg(cpu, mem, 0)?;
                let cap = arg(cpu, mem, 1)?;
                let buf = arg(cpu, mem, 2)?;
                let part = arg(cpu, mem, 3)?;
                let name = self.name(mem, name, wide)?;
                let unc = name.starts_with("\\\\");
                let full = match name {
                    n if n.is_empty() || unc || n.get(1..2) == Some(":") => n,
                    n if n.starts_with(['\\', '/']) => format!("C:{n}"),
                    n => format!("C:\\{n}"),
                };
                let len = full.chars().count() as u32;
                if len == 0 {
                    0
                } else if len >= cap {
                    // The size needed, with the terminator.
                    len + 1
                } else {
                    write_str(mem, buf, &full, wide, cap)?;
                    if part != 0 {
                        let step = if wide { 2 } else { 1 };
                        let file = full
                            .chars()
                            .rev()
                            .take_while(|&c| c != '\\' && c != '/')
                            .count() as u32;
                        let at = if file == 0 {
                            0
                        } else {
                            buf.wrapping_add((len - file) * step)
                        };
                        mem.write_u32(part, at).map_err(Stop::Fault)?;
                    }
                    len
                }
            }
            Api::VirtualAlloc { ex } => {
                let first = u32::from(ex);
                let addr = arg(cpu, mem, first)?;
                let size = arg(cpu, mem, first + 1)?;
                self.alloc(mem, addr, size)
            }
            Api::VirtualFree => 1,
            Api::VirtualProtect { ex } => {
                let first = u32::from(ex);
                let addr = arg(cpu, mem, first)?;
                let size = arg(cpu, mem, first + 1)?;
                let new = arg(cpu, mem, first + 2)?;
                let old = arg(cpu, mem, first + 3)?;
                // Without a place for the old protection the call fails.
                if old == 0 {
                    self.last_error = ERROR_NOACCESS;
                    0
                } else {
                    let was = self.protect(mem, addr, size, new);
                    mem.write_u32(old, was).map_err(Stop::Fault)?;
                    1
                }
            }
            Api::VirtualQuery => {
                let addr = arg(cpu, mem, 0)?;
                let mbi = arg(cpu, mem, 1)?;
                let page = addr & !(PAGE_SIZE as u32 - 1);
                let committed = mem.is_mapped(page, 1);
                let (base, region, image) = self.region_at(mem, page);
                // The guest's pointer: its fields can lie past 4 GiB, where
                // the wrapped address faults.
                let f = |off: u32| mbi.wrapping_add(off);
                mem.write_u32(mbi, page).map_err(Stop::Fault)?; // BaseAddress
                mem.write_u32(f(4), base).map_err(Stop::Fault)?; // AllocationBase
                mem.write_u32(f(8), 0x40).map_err(Stop::Fault)?; // AllocationProtect
                mem.write_u32(f(12), region).map_err(Stop::Fault)?; // RegionSize
                mem.write_u32(f(16), if committed { 0x1000 } else { 0x10000 })
                    .map_err(Stop::Fault)?; // State
                mem.write_u32(f(20), 0x40).map_err(Stop::Fault)?; // Protect
                // MEM_IMAGE or MEM_PRIVATE.
                mem.write_u32(f(24), if image { 0x100_0000 } else { 0x2_0000 })
                    .map_err(Stop::Fault)?; // Type
                28
            }
            Api::HeapCreate => PROCESS_HEAP,
            Api::GetProcessHeap => PROCESS_HEAP,
            // The heap functions give a block for a size of 0 too.
            Api::HeapAlloc => {
                let size = arg(cpu, mem, 2)?.max(1);
                self.alloc(mem, 0, size)
            }
            Api::HeapReAlloc => {
                let old = arg(cpu, mem, 2)?;
                let size = arg(cpu, mem, 3)?.max(1);
                let new = self.alloc(mem, 0, size);
                if new != 0 && old != 0 {
                    self.bulk_bytes += (self.allocations.len() as u64).saturating_mul(SCAN_CHARGE);
                    let keep = self
                        .allocations
                        .iter()
                        .find(|&&(b, _)| b == old)
                        .map(|&(_, s)| s.min(size))
                        .unwrap_or(0);
                    if keep > 0 {
                        self.bulk_bytes += u64::from(keep);
                        let bytes = mem.snapshot(old, keep as usize);
                        mem.write_bytes(new, &bytes).map_err(Stop::Fault)?;
                    }
                }
                new
            }
            Api::HeapFree => 1,
            Api::LocalAlloc | Api::GlobalAlloc => {
                let size = arg(cpu, mem, 1)?.max(1);
                self.alloc(mem, 0, size)
            }
            Api::CrtMalloc => {
                let size = arg(cpu, mem, 0)?.max(1);
                self.alloc(mem, 0, size)
            }
            Api::CrtCalloc => {
                let (count, size) = (arg(cpu, mem, 0)?, arg(cpu, mem, 1)?);
                match count.checked_mul(size) {
                    Some(bytes) => self.alloc(mem, 0, bytes.max(1)),
                    None => 0,
                }
            }
            Api::GetLocaleInfo { wide } => {
                let buf = arg(cpu, mem, 2)?;
                let cch = arg(cpu, mem, 3)?;
                if cch == 0 || buf == 0 {
                    2 // characters the caller would need to allocate
                } else {
                    write_str(mem, buf, "1", wide, cch)?;
                    2
                }
            }
            Api::CrtDataPointer => {
                // One cell per call site is unnecessary: the caller reads or
                // writes it and moves on, and nothing here depends on two
                // accessors returning different cells.
                let cell = self.crt_cell;
                if cell != 0 {
                    // Point it at the command line, the only one of these whose
                    // value a start-up path actually walks.
                    mem.write_u32(cell, ENV_BASE + 0x40).map_err(Stop::Fault)?;
                }
                cell
            }
            Api::CharNext { wide } => {
                let p = arg(cpu, mem, 0)?;
                // Past the terminator is still the terminator, which is what
                // the real one does at the end of a string.
                let at_end = if wide {
                    mem.read_u16(p).map_err(Stop::Fault)? == 0
                } else {
                    mem.read_u8(p).map_err(Stop::Fault)? == 0
                };
                match (at_end, wide) {
                    (true, _) => p,
                    (false, true) => p.wrapping_add(2),
                    (false, false) => p.wrapping_add(1),
                }
            }
            Api::CrtStrncpy => {
                let dst = arg(cpu, mem, 0)?;
                let src = arg(cpu, mem, 1)?;
                let n = arg(cpu, mem, 2)?.min(64 << 20);
                self.bulk_bytes += u64::from(n);
                let mut bytes = mem.snapshot(src, n as usize);
                // Zeros up to `n`, and no terminator when there is no room.
                let cut = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
                bytes[cut..].fill(0);
                mem.write_bytes(dst, &bytes).map_err(Stop::Fault)?;
                dst
            }
            Api::LstrCpyN { wide } => {
                let dst = arg(cpu, mem, 0)?;
                let src = arg(cpu, mem, 1)?;
                let n = arg(cpu, mem, 2)? as usize;
                if n > 0 {
                    let width = if wide { 2 } else { 1 };
                    let mut s = self.string(mem, src, wide)?;
                    s.truncate((n - 1).saturating_mul(width));
                    s.resize(s.len() + width, 0);
                    mem.write_bytes(dst, &s).map_err(Stop::Fault)?;
                }
                dst
            }
            Api::MemFree => 0,
            Api::ExitProcess => {
                effect = ApiEffect::Exit;
                0
            }
            Api::GetVersion => 0x0a28_0105, // Windows XP, as a stub expects
            Api::GetVersionEx => {
                let p = arg(cpu, mem, 0)?;
                let f = |off: u32| p.wrapping_add(off);
                mem.write_u32(f(4), 5).map_err(Stop::Fault)?; // major
                mem.write_u32(f(8), 1).map_err(Stop::Fault)?; // minor
                mem.write_u32(f(12), 2600).map_err(Stop::Fault)?; // build
                mem.write_u32(f(16), 2).map_err(Stop::Fault)?; // platform
                1
            }
            Api::GetTickCount => {
                self.tick = self.tick.wrapping_add(0x10);
                self.tick
            }
            Api::QueryPerformanceCounter => {
                let p = arg(cpu, mem, 0)?;
                self.perf = self.perf.wrapping_add(0x1000);
                mem.write_u32(p, self.perf as u32).map_err(Stop::Fault)?;
                mem.write_u32(p.wrapping_add(4), (self.perf >> 32) as u32)
                    .map_err(Stop::Fault)?;
                1
            }
            Api::QueryPerformanceFrequency => {
                let p = arg(cpu, mem, 0)?;
                let hz = 3_579_545u64; // the ACPI timer's
                mem.write_whole(p, &hz.to_le_bytes()).map_err(Stop::Fault)?;
                1
            }
            Api::CheckRemoteDebuggerPresent => {
                let present = arg(cpu, mem, 1)?;
                mem.write_u32(present, 0).map_err(Stop::Fault)?;
                1
            }
            Api::IsDebuggerPresent => 0,
            Api::GetLastError => self.last_error,
            Api::SetLastError => {
                self.last_error = arg(cpu, mem, 0)?;
                0
            }
            Api::GetCurrentProcess => INVALID_HANDLE,
            Api::GetCurrentThread => 0xffff_fffe,
            Api::GetCurrentProcessId => PROCESS_ID,
            Api::GetCommandLine { wide } => {
                if wide {
                    let n = write_str(mem, ENV_BASE + 0x80, "\"C:\\sample.exe\"", true, 0x40)?;
                    let _ = n;
                    ENV_BASE + 0x80
                } else {
                    ENV_BASE + 0x40
                }
            }
            Api::GetStartupInfo => {
                let p = arg(cpu, mem, 0)?;
                let zero = [0u8; 68];
                mem.write_bytes(p, &zero).map_err(Stop::Fault)?;
                mem.write_u32(p, 68).map_err(Stop::Fault)?; // cb
                0
            }
            Api::GetSystemInfo => {
                let p = arg(cpu, mem, 0)?;
                let zero = [0u8; 36];
                mem.write_bytes(p, &zero).map_err(Stop::Fault)?;
                let f = |off: u32| p.wrapping_add(off);
                mem.write_u32(f(4), PAGE_SIZE as u32).map_err(Stop::Fault)?; // dwPageSize
                mem.write_u32(f(8), 0x0001_0000).map_err(Stop::Fault)?; // lpMinimumApplicationAddress
                mem.write_u32(f(12), 0x7ffe_0000).map_err(Stop::Fault)?; // lpMaximumApplicationAddress
                mem.write_u32(f(16), 1).map_err(Stop::Fault)?; // dwActiveProcessorMask
                mem.write_u32(f(20), 1).map_err(Stop::Fault)?; // dwNumberOfProcessors
                mem.write_u32(f(24), 586).map_err(Stop::Fault)?; // dwProcessorType
                mem.write_u32(f(28), ALLOC_GRANULARITY)
                    .map_err(Stop::Fault)?; // dwAllocationGranularity
                mem.write_u32(f(32), 6).map_err(Stop::Fault)?; // wProcessorLevel, wProcessorRevision
                0
            }
            Api::GetSystemTimeAsFileTime => {
                let p = arg(cpu, mem, 0)?;
                self.perf = self.perf.wrapping_add(0x1000);
                mem.write_u32(p, self.perf as u32).map_err(Stop::Fault)?;
                mem.write_u32(p.wrapping_add(4), 0x01c9_0000)
                    .map_err(Stop::Fault)?;
                0
            }
            Api::TlsAlloc => match self.tls_used.iter().position(|&u| !u) {
                Some(i) => {
                    self.tls_used[i] = true;
                    self.tls[i] = 0;
                    i as u32
                }
                None => TLS_OUT_OF_INDEXES,
            },
            // Like Windows, Set/Get only range-check the index; whether it was
            // allocated is checked by `TlsFree` alone.
            Api::TlsSetValue => {
                let i = arg(cpu, mem, 0)?;
                let v = arg(cpu, mem, 1)?;
                match self.tls.get_mut(i as usize) {
                    Some(slot) => {
                        *slot = v;
                        1
                    }
                    None => {
                        self.last_error = ERROR_INVALID_PARAMETER;
                        0
                    }
                }
            }
            Api::TlsGetValue => {
                let i = arg(cpu, mem, 0)?;
                match self.tls.get(i as usize) {
                    Some(&v) => v,
                    None => {
                        self.last_error = ERROR_INVALID_PARAMETER;
                        0
                    }
                }
            }
            Api::TlsFree => {
                let i = arg(cpu, mem, 0)? as usize;
                if self.tls_used.get(i).copied().unwrap_or(false) {
                    self.tls_used[i] = false;
                    self.tls[i] = 0;
                    1
                } else {
                    self.last_error = ERROR_INVALID_PARAMETER;
                    0
                }
            }
            Api::Sleep => {
                self.tick = self.tick.wrapping_add(arg(cpu, mem, 0)?);
                0
            }
            Api::CloseHandle => {
                let h = arg(cpu, mem, 0)?;
                self.open_files.remove(&h);
                1
            }
            Api::CreateFile { wide } => {
                let p = arg(cpu, mem, 0)?;
                let path = self.name(mem, p, wide)?;
                if self.is_own_path(&path) {
                    if self.open_files.len() >= MAX_OPEN_FILES {
                        self.last_error = ERROR_TOO_MANY_OPEN_FILES;
                        INVALID_HANDLE
                    } else {
                        let h = self.next_handle;
                        self.next_handle = self.next_handle.wrapping_add(4);
                        self.open_files.insert(h, 0);
                        h
                    }
                } else {
                    // Every other path does not exist here at all: there is
                    // no host filesystem behind this environment.
                    self.last_error = 2; // ERROR_FILE_NOT_FOUND
                    INVALID_HANDLE
                }
            }
            Api::ReadFile => {
                let h = arg(cpu, mem, 0)?;
                let buf = arg(cpu, mem, 1)?;
                let want = arg(cpu, mem, 2)?;
                let read_ptr = arg(cpu, mem, 3)?;
                let pos = match self.open_files.get(&h) {
                    Some(&p) => p,
                    // Not a handle this environment handed out.
                    None => 0xffff_ffff,
                };
                if pos == 0xffff_ffff {
                    0
                } else {
                    let start = (pos as usize).min(self.file.len());
                    let end = start
                        .saturating_add(want.min(64 << 20) as usize)
                        .min(self.file.len());
                    let n = end - start;
                    if n > 0 {
                        self.bulk_bytes += n as u64;
                        let bytes = self.file[start..end].to_vec();
                        mem.write_bytes(buf, &bytes).map_err(Stop::Fault)?;
                    }
                    self.open_files.insert(h, pos.wrapping_add(n as u32));
                    if read_ptr != 0 {
                        mem.write_u32(read_ptr, n as u32).map_err(Stop::Fault)?;
                    }
                    1
                }
            }
            Api::WriteFile => {
                // Writes are accepted and discarded: nothing here is persistent,
                // and a stub that checks the return value should see success so
                // it keeps unpacking rather than erroring out.
                let want = arg(cpu, mem, 2)?;
                let written = arg(cpu, mem, 3)?;
                if written != 0 {
                    mem.write_u32(written, want).map_err(Stop::Fault)?;
                }
                1
            }
            Api::SetFilePointer => {
                let h = arg(cpu, mem, 0)?;
                let dist = arg(cpu, mem, 1)? as i32;
                let method = arg(cpu, mem, 3)?;
                let len = self.file.len() as i64;
                match self.open_files.get_mut(&h) {
                    Some(at) => {
                        let base = match method {
                            1 => i64::from(*at), // FILE_CURRENT
                            2 => len,            // FILE_END
                            _ => 0,              // FILE_BEGIN
                        };
                        *at = (base + dist as i64).clamp(0, len) as u32;
                        *at
                    }
                    None => {
                        self.last_error = ERROR_INVALID_HANDLE;
                        INVALID_HANDLE // INVALID_SET_FILE_POINTER
                    }
                }
            }
            Api::GetFileSize | Api::GetFileSizeEx => {
                let ex = api == Api::GetFileSizeEx;
                let h = arg(cpu, mem, 0)?;
                let out = arg(cpu, mem, 1)?;
                if !self.open_files.contains_key(&h) {
                    self.last_error = ERROR_INVALID_HANDLE;
                    // FALSE, or INVALID_FILE_SIZE.
                    if ex { 0 } else { INVALID_HANDLE }
                } else if ex {
                    // The whole size goes to the second argument.
                    mem.write_whole(out, &(self.file.len() as u64).to_le_bytes())
                        .map_err(Stop::Fault)?;
                    1
                } else {
                    if out != 0 {
                        mem.write_u32(out, 0).map_err(Stop::Fault)?;
                    }
                    self.file.len() as u32
                }
            }
            Api::IsBadPtr => {
                let (p, size) = (arg(cpu, mem, 0)?, arg(cpu, mem, 1)?);
                self.bulk_bytes += pages_charge(size);
                u32::from(size != 0 && !mem.is_mapped(p, size))
            }
            Api::GetFileAttributesEx { wide } => {
                // The program's own file exists and reports a size; every other
                // path is absent, as with `CreateFile`. A stub that stats itself
                // before unpacking (Alienyze does) needs the success answer, not
                // the "file not found" that stops it.
                let p = arg(cpu, mem, 0)?;
                let path = self.name(mem, p, wide)?;
                let out = arg(cpu, mem, 2)?;
                if self.is_own_path(&path) && out != 0 {
                    // WIN32_FILE_ATTRIBUTE_DATA: attributes, three FILETIMEs,
                    // then the 64-bit size. Only the attributes and size carry
                    // information a stub acts on.
                    let mut data = [0u8; 0x24];
                    data[0..4].copy_from_slice(&0x80u32.to_le_bytes()); // FILE_ATTRIBUTE_NORMAL
                    data[0x20..0x24].copy_from_slice(&(self.file.len() as u32).to_le_bytes());
                    mem.write_bytes(out, &data).map_err(Stop::Fault)?;
                    1
                } else {
                    self.last_error = 2; // ERROR_FILE_NOT_FOUND
                    0
                }
            }
            Api::CreateFileMapping => {
                let h = arg(cpu, mem, 0)?;
                if self.open_files.contains_key(&h) {
                    MAPPING_HANDLE_BASE
                } else {
                    0
                }
            }
            Api::MapViewOfFile => {
                let h = arg(cpu, mem, 0)?;
                let (high, low) = (arg(cpu, mem, 2)?, arg(cpu, mem, 3)?);
                let file = self.file;
                match file.get(low as usize..) {
                    Some(from) if h == MAPPING_HANDLE_BASE && high == 0 => {
                        // The size is a maximum, and 0 is the rest of the file.
                        let want = arg(cpu, mem, 4)?;
                        let part = match want {
                            0 => from,
                            _ => &from[..from.len().min(want as usize)],
                        };
                        let base = self.alloc(mem, 0, (part.len() as u32).max(1));
                        if base != 0 {
                            self.bulk_bytes += part.len() as u64;
                            mem.write_bytes(base, part).map_err(Stop::Fault)?;
                        }
                        base
                    }
                    _ => 0,
                }
            }
            Api::GetStdHandle => 0x0000_0007,
            Api::SetUnhandledExceptionFilter => 0,
            Api::InterlockedExchange => {
                let p = arg(cpu, mem, 0)?;
                let v = arg(cpu, mem, 1)?;
                let old = mem.read_u32(p).map_err(Stop::Fault)?;
                mem.write_u32(p, v).map_err(Stop::Fault)?;
                old
            }
            Api::InterlockedCompareExchange => {
                let p = arg(cpu, mem, 0)?;
                let exchange = arg(cpu, mem, 1)?;
                let comparand = arg(cpu, mem, 2)?;
                let old = mem.read_u32(p).map_err(Stop::Fault)?;
                if old == comparand {
                    mem.write_u32(p, exchange).map_err(Stop::Fault)?;
                }
                old
            }
            Api::EncodePointer => arg(cpu, mem, 0)? ^ POINTER_COOKIE,
            Api::LstrLen { wide } => {
                let p = arg(cpu, mem, 0)?;
                let bytes = self.string(mem, p, wide)?.len() as u32;
                if wide { bytes / 2 } else { bytes }
            }
            Api::LstrCpy { wide } | Api::LstrCat { wide } => {
                let dst = arg(cpu, mem, 0)?;
                let src = arg(cpu, mem, 1)?;
                let mut at = dst;
                if matches!(api, Api::LstrCat { .. }) {
                    at = at.wrapping_add(self.string(mem, dst, wide)?.len() as u32);
                }
                let mut s = self.string(mem, src, wide)?;
                s.extend_from_slice(if wide { &[0, 0] } else { &[0] });
                mem.write_bytes(at, &s).map_err(Stop::Fault)?;
                dst
            }
            Api::LstrCmpi { wide } => {
                let (pa, pb) = (arg(cpu, mem, 0)?, arg(cpu, mem, 1)?);
                let mut a = self.name(mem, pa, wide)?;
                let mut b = self.name(mem, pb, wide)?;
                a.make_ascii_lowercase();
                b.make_ascii_lowercase();
                a.cmp(&b) as i32 as u32
            }
            Api::CrtStrcmp => {
                let (pa, pb) = (arg(cpu, mem, 0)?, arg(cpu, mem, 1)?);
                let a = self.string(mem, pa, false)?;
                a.cmp(&self.string(mem, pb, false)?) as i32 as u32
            }
            Api::CrtMemcmp => {
                let (pa, pb) = (arg(cpu, mem, 0)?, arg(cpu, mem, 1)?);
                let n = arg(cpu, mem, 2)?.min(64 << 20);
                self.bulk_bytes += 2 * u64::from(n);
                let a = mem.snapshot(pa, n as usize);
                a.cmp(&mem.snapshot(pb, n as usize)) as i32 as u32
            }
            Api::Memcpy | Api::RtlMoveMemory => {
                let dst = arg(cpu, mem, 0)?;
                let src = arg(cpu, mem, 1)?;
                let n = arg(cpu, mem, 2)?.min(64 << 20);
                self.bulk_bytes += u64::from(n);
                let bytes = mem.snapshot(src, n as usize);
                mem.write_bytes(dst, &bytes).map_err(Stop::Fault)?;
                dst
            }
            Api::Memset => {
                let dst = arg(cpu, mem, 0)?;
                let v = arg(cpu, mem, 1)? as u8;
                let n = arg(cpu, mem, 2)?.min(64 << 20);
                self.bulk_bytes += u64::from(n);
                let bytes = vec![v; n as usize];
                mem.write_bytes(dst, &bytes).map_err(Stop::Fault)?;
                dst
            }
            Api::RtlZeroMemory => {
                let dst = arg(cpu, mem, 0)?;
                let n = arg(cpu, mem, 1)?.min(64 << 20);
                self.bulk_bytes += u64::from(n);
                let bytes = vec![0u8; n as usize];
                mem.write_bytes(dst, &bytes).map_err(Stop::Fault)?;
                0
            }
            Api::NtProtect => {
                // NtProtectVirtualMemory(ProcessHandle, *BaseAddress,
                // *RegionSize, NewProtect, *OldProtect)
                let base_ptr = arg(cpu, mem, 1)?;
                let size_ptr = arg(cpu, mem, 2)?;
                let new = arg(cpu, mem, 3)?;
                let old = arg(cpu, mem, 4)?;
                let addr = mem.read_u32(base_ptr).map_err(Stop::Fault)?;
                let size = mem.read_u32(size_ptr).map_err(Stop::Fault)?;
                let was = self.protect(mem, addr, size, new);
                mem.write_u32(old, was).map_err(Stop::Fault)?;
                0 // STATUS_SUCCESS
            }
            Api::NtAllocate => {
                // NtAllocateVirtualMemory(ProcessHandle, *BaseAddress, ZeroBits,
                // *RegionSize, AllocationType, Protect)
                let base_ptr = arg(cpu, mem, 1)?;
                let size_ptr = arg(cpu, mem, 3)?;
                let want = mem.read_u32(base_ptr).map_err(Stop::Fault)?;
                let size = mem.read_u32(size_ptr).map_err(Stop::Fault)?;
                let got = self.alloc(mem, want, size);
                if got == 0 {
                    0xc000_0017u32 // STATUS_NO_MEMORY
                } else {
                    mem.write_u32(base_ptr, got).map_err(Stop::Fault)?;
                    // The size comes back in whole pages.
                    let pages = (want % PAGE_SIZE as u32 + size).next_multiple_of(PAGE_SIZE as u32);
                    mem.write_u32(size_ptr, pages).map_err(Stop::Fault)?;
                    0
                }
            }
            Api::NtQueryInformationProcess => {
                let class = arg(cpu, mem, 1)?;
                let buf = arg(cpu, mem, 2)?;
                let len = arg(cpu, mem, 3)?.min(64) as usize;
                let mut info = [0u8; 64];
                match class {
                    // ProcessBasicInformation: PebBaseAddress, UniqueProcessId.
                    0 => {
                        info[4..8].copy_from_slice(&PEB_BASE.to_le_bytes());
                        info[16..20].copy_from_slice(&PROCESS_ID.to_le_bytes());
                    }
                    // ProcessDebugFlags, which is 1 without a debugger.
                    0x1f => info[0] = 1,
                    // The debug port and the others: 0 is "none".
                    _ => {}
                }
                mem.write_bytes(buf, &info[..len]).map_err(Stop::Fault)?;
                0
            }
        };

        if self.trace && self.api_log.len() < 4096 {
            // Log the *string* a name-taking export was given, not the pointer:
            // "GetProcAddress(kernel32, 0x1fbdb4)" says nothing, and which name
            // a stub asked for is usually the whole answer.
            let a: Vec<String> = (0..argc.min(6) as u32)
                .map(|i| match arg(cpu, mem, i) {
                    Ok(v) => match read_str(mem, v, false) {
                        Ok(s) if s.len() >= 3 && s.chars().all(|c| c.is_ascii_graphic()) => {
                            format!("\"{s}\"")
                        }
                        _ => format!("{v:#x}"),
                    },
                    Err(_) => "?".into(),
                })
                .collect();
            self.api_log
                .push(format!("{module}!{name}({}) -> {result:#x}", a.join(", ")));
        }
        cpu.regs[EAX] = result;
        cpu.regs[ESP] = cpu.regs[ESP].wrapping_add(argc as u32 * 4);
        cpu.eip = ret;
        Ok(effect)
    }

    /// Do what the Windows loader does before the entry point runs: walk the
    /// image's import directory and fill every IAT slot with the address of the
    /// imported function.
    ///
    /// This is not an optimisation. A packed image imports the handful of
    /// functions its stub needs (typically `LoadLibraryA` and
    /// `GetProcAddress`), and the stub *calls them through the IAT*, trusting
    /// the loader to have filled it in. Skip this and the very first thing the
    /// stub does is an indirect call through a slot still holding an on-disk
    /// RVA, which is a fault on an address that looks meaningless.
    ///
    /// Returns how many slots were bound. A malformed import directory binds
    /// what it can and stops: the file still runs on Windows up to the point
    /// where its imports are wrong, and so does the emulation. The work counts
    /// as bulk bytes, and stops where the budget of the run does.
    pub fn bind_imports(
        &mut self,
        mem: &mut Mem,
        base: u32,
        dir_rva: u32,
        dir_size: u32,
    ) -> Result<usize, Stop> {
        const DESCRIPTOR: u32 = 20;
        const MAX_DESCRIPTORS: u32 = 512;
        const MAX_THUNKS: u32 = 8192;
        if dir_rva == 0 || dir_size == 0 || !mem.is_mapped(base.wrapping_add(dir_rva), DESCRIPTOR) {
            return Ok(0);
        }
        let mut bound = 0usize;
        for i in 0..MAX_DESCRIPTORS.min(dir_size / DESCRIPTOR + 1) {
            let d = base.wrapping_add(dir_rva).wrapping_add(i * DESCRIPTOR);
            if !mem.is_mapped(d, DESCRIPTOR) {
                break;
            }
            let orig_thunk = mem.read_u32(d).map_err(Stop::Fault)?;
            let name_rva = mem.read_u32(d + 12).map_err(Stop::Fault)?;
            let first_thunk = mem.read_u32(d + 16).map_err(Stop::Fault)?;
            if name_rva == 0 && first_thunk == 0 {
                break; // the terminating all-zero descriptor
            }
            let dll = match self.name(mem, base.wrapping_add(name_rva), false) {
                Ok(n) if !n.is_empty() => n,
                _ => continue,
            };
            let module_base = match self.find_module_by_name(&dll).map(|m| m.base) {
                Some(b) => b,
                None => self.load_module(mem, &dll),
            };
            if module_base == 0 {
                continue;
            }
            // The name table is preferred, but a file whose `OriginalFirstThunk`
            // is zero (or which was bound) keeps the names in the IAT itself.
            let names_at = if orig_thunk != 0 {
                orig_thunk
            } else {
                first_thunk
            };
            if names_at == 0 || first_thunk == 0 {
                continue;
            }
            for t in 0..MAX_THUNKS {
                if self.bulk_bytes / BULK_BYTES_PER_TICK >= self.max_ticks || mem.at_capacity() {
                    return Ok(bound);
                }
                let name_slot = base.wrapping_add(names_at).wrapping_add(t * 4);
                let iat_slot = base.wrapping_add(first_thunk).wrapping_add(t * 4);
                if !mem.is_mapped(name_slot, 4) || !mem.is_mapped(iat_slot, 4) {
                    break;
                }
                let v = mem.read_u32(name_slot).map_err(Stop::Fault)?;
                if v == 0 {
                    break;
                }
                let name = if v & 0x8000_0000 != 0 {
                    format!("#{}", v & 0xffff)
                } else {
                    // IMAGE_IMPORT_BY_NAME: a hint word, then the name.
                    match self.name(mem, base.wrapping_add(v).wrapping_add(2), false) {
                        Ok(n) if !n.is_empty() => n,
                        _ => break,
                    }
                };
                let addr = self.export_addr(mem, module_base, &name);
                mem.write_u32(iat_slot, addr).map_err(Stop::Fault)?;
                bound += 1;
            }
        }
        Ok(bound)
    }

    /// `GetProcAddress`: by name or by ordinal. A name the emulator does not
    /// implement still resolves (to a trap that reports itself when called),
    /// because a stub that cannot resolve an import usually aborts, and then we
    /// learn nothing at all.
    fn resolve_export(&mut self, mem: &mut Mem, hmod: u32, p: u32) -> Result<u32, Stop> {
        let name = if p < 0x1_0000 {
            format!("#{p}") // by ordinal
        } else {
            self.name(mem, p, false)?
        };
        Ok(self.export_addr(mem, hmod, &name))
    }

    /// Address of `name` in the module loaded at `module_base`, allocating a
    /// fresh trap for an export the module does not advertise. 0 when there is
    /// no room for one.
    fn export_addr(&mut self, mem: &mut Mem, hmod: u32, name: &str) -> u32 {
        self.bulk_bytes += LOOKUP_CHARGE + self.modules.len() as u64 * SCAN_CHARGE;
        let Some(module_name) = self.find_module(hmod).map(|m| m.name.clone()) else {
            return 0;
        };
        // The lowest trap of the name when there is more than one: the address
        // lands in the import table the stub rebuilds, so it has to be the same
        // on every run, and the module's own export table comes before a trap
        // made later.
        if let Some(&addr) = self.by_name.get(&module_name).and_then(|m| m.get(name)) {
            return addr;
        }
        let Some(m) = self.modules.iter_mut().find(|m| m.base == hmod) else {
            return 0;
        };
        // The return sentinels follow the traps.
        if m.trap_next >= m.base + RETURN_OFFSET || !mem.hold(TRAP_BYTES + 2 * name.len()) {
            return 0;
        }
        self.bulk_bytes += APIS.len() as u64 * SCAN_CHARGE;
        let addr = m.trap_next;
        m.trap_next += TRAP_STRIDE;
        // The export was not one this module advertises, but the *name* may
        // still be one the emulator implements: a forwarded export, a DLL
        // resolved under an alias, or an import whose module name did not
        // survive the packer's rewriting. Matching on the name keeps those
        // calls working instead of stopping the run on an export whose
        // behaviour is known.
        let spec = APIS.iter().find(|s| s.name == name);
        self.add_trap(
            addr,
            Trap {
                api: spec.map(|s| s.api),
                argc: spec.map(|s| s.argc).unwrap_or(0),
                module: module_name,
                name: name.to_string(),
            },
        );
        addr
    }

    /// Map another page of stack, if `addr` is in the region the stack may grow
    /// into. Mirrors the guard page: on Windows the access succeeds and the
    /// stack commits, so an emulator that faults here diverges from the machine
    /// over something the program is entitled to do.
    pub fn grow_stack(&self, mem: &mut Mem, addr: u32) -> bool {
        if !(STACK_GUARD_FLOOR..STACK_BASE).contains(&addr) {
            return false;
        }
        let page = addr & !(PAGE_SIZE as u32 - 1);
        mem.map(page, PAGE_SIZE as u32).is_ok()
    }

    /// Whether a path names the program being emulated. Case-insensitive, and
    /// a bare file name counts: a stub that builds its own path from
    /// `GetModuleFileName` and one that hard-codes the base name both arrive
    /// here.
    fn is_own_path(&self, path: &str) -> bool {
        let p = path.to_ascii_lowercase();
        let base = p.rsplit(['\\', '/']).next().unwrap_or(&p);
        p == SAMPLE_PATH.to_ascii_lowercase() || base == "sample.exe"
    }

    fn next_module_base(&mut self, mem: &Mem) -> Option<u32> {
        // Below the preloaded system DLLs, growing down, so a newly "loaded"
        // module never lands on one that is already mapped. Memory the stub
        // mapped there itself is stepped over: laying a module on it fails,
        // and would fail again at the same address for every later load.
        let mut at = self
            .modules
            .iter()
            .map(|m| m.base)
            .min()
            .unwrap_or(0x7000_0000);
        loop {
            // Nothing is loaded at address 0.
            at = at.checked_sub(MODULE_SIZE).filter(|&at| at != 0)?;
            self.bulk_bytes += pages_charge(MODULE_SIZE);
            if !mem.any_mapped(at, MODULE_SIZE) {
                return Some(at);
            }
        }
    }
}

/// What looking at every page of `len` bytes is charged.
fn pages_charge(len: u32) -> u64 {
    u64::from(len.div_ceil(PAGE_SIZE as u32)) * LOOKUP_CHARGE
}

fn map(mem: &mut Mem, addr: u32, len: u32) -> Result<(), Stop> {
    mem.map(addr, len)
        .map_err(|_| Stop::Fault(crate::mem::Fault { addr, write: true }))
}

/// Whether a DLL name is one a Windows process plausibly has loaded. Used to
/// answer `GetModuleHandle` for modules the emulator did not preload, without
/// answering yes to the sandbox-detection probes that use the same call.
fn is_system_dll(name: &str) -> bool {
    const KNOWN: &[&str] = &[
        "kernel32.dll",
        "kernelbase.dll",
        "ntdll.dll",
        "user32.dll",
        "gdi32.dll",
        "advapi32.dll",
        "shell32.dll",
        "shlwapi.dll",
        "ole32.dll",
        "oleaut32.dll",
        "comctl32.dll",
        "comdlg32.dll",
        "msvcrt.dll",
        "mscoree.dll",
        "version.dll",
        "wininet.dll",
        "ws2_32.dll",
        "wsock32.dll",
        "crypt32.dll",
        "psapi.dll",
        "imm32.dll",
        "winmm.dll",
        "urlmon.dll",
        "netapi32.dll",
        "userenv.dll",
        "secur32.dll",
        "mpr.dll",
        "rpcrt4.dll",
        "setupapi.dll",
        "iphlpapi.dll",
        "dnsapi.dll",
        "wtsapi32.dll",
        "powrprof.dll",
        "cabinet.dll",
        "msi.dll",
        "gdiplus.dll",
        "uxtheme.dll",
        "dbghelp.dll",
        "winspool.drv",
    ];
    let n = normalize_module(name);
    KNOWN.contains(&n.as_str())
}

/// Lowercase base name with a `.dll` suffix, which is how module names are
/// compared here (Windows compares them case-insensitively too).
fn normalize_module(name: &str) -> String {
    let base = name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(name)
        .to_ascii_lowercase();
    if base.contains('.') {
        base
    } else {
        format!("{base}.dll")
    }
}

/// The name a DLL's export directory gives itself: `KERNEL32.dll`, `ntdll.dll`.
/// Most system DLLs spell the stem in capitals; `ntdll` and `msvcrt` do not.
fn export_dir_name(normalized: &str) -> String {
    if matches!(normalized, "ntdll.dll" | "msvcrt.dll") {
        return normalized.to_string();
    }
    match normalized.rsplit_once('.') {
        Some((stem, ext)) => format!("{}.{ext}", stem.to_ascii_uppercase()),
        None => normalized.to_ascii_uppercase(),
    }
}

fn write_utf16(mem: &mut Mem, addr: u32, s: &str) -> Result<(), Stop> {
    let b: Vec<u8> = s
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .chain([0, 0])
        .collect();
    mem.write_bytes(addr, &b).map_err(Stop::Fault)
}

fn write_c_str(mem: &mut Mem, addr: u32, s: &str) -> Result<(), Stop> {
    let mut b = s.as_bytes().to_vec();
    b.push(0);
    mem.write_bytes(addr, &b).map_err(Stop::Fault)
}

/// Read a NUL-terminated name, ANSI or UTF-16, cut at 1024 characters.
fn read_str(mem: &mut Mem, addr: u32, wide: bool) -> Result<String, Stop> {
    const MAX: u32 = 1024;
    let mut out = String::new();
    let step = if wide { 2 } else { 1 };
    let mut a = addr;
    for _ in 0..MAX {
        let c = if wide {
            mem.read_u16(a).map_err(Stop::Fault)? as u32
        } else {
            mem.read_u8(a).map_err(Stop::Fault)? as u32
        };
        if c == 0 {
            break;
        }
        out.push(char::from_u32(c).unwrap_or('?'));
        a = a.wrapping_add(step);
    }
    Ok(out)
}

/// Write a string as ANSI or UTF-16, truncated to `cap` characters. Returns the
/// number of characters written, which is what the Windows APIs report.
fn write_str(mem: &mut Mem, addr: u32, s: &str, wide: bool, cap: u32) -> Result<u32, Stop> {
    let n = (s.len() as u32).min(cap.saturating_sub(1));
    let mut bytes = Vec::new();
    for ch in s.chars().take(n as usize) {
        if wide {
            bytes.extend_from_slice(&(ch as u16).to_le_bytes());
        } else {
            bytes.push(ch as u8);
        }
    }
    bytes.extend_from_slice(if wide { &[0, 0][..] } else { &[0][..] });
    mem.write_bytes(addr, &bytes).map_err(Stop::Fault)?;
    Ok(n)
}

/// Lay down PE headers for a synthetic DLL, with the export directory wired
/// into data directory 0, the only part of the image a stub reads.
fn write_module_headers(
    mem: &mut Mem,
    base: u32,
    size: u32,
    export_rva: u32,
    export_size: u32,
) -> Result<(), Stop> {
    let mut h = vec![0u8; 0x200];
    h[0..2].copy_from_slice(b"MZ");
    h[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    let pe = 0x80usize;
    h[pe..pe + 4].copy_from_slice(b"PE\0\0");
    h[pe + 4..pe + 6].copy_from_slice(&0x14cu16.to_le_bytes()); // i386
    h[pe + 6..pe + 8].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections
    h[pe + 20..pe + 22].copy_from_slice(&0xe0u16.to_le_bytes()); // SizeOfOptionalHeader
    h[pe + 22..pe + 24].copy_from_slice(&0x210eu16.to_le_bytes()); // Characteristics: DLL
    let opt = pe + 24;
    h[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes()); // PE32
    h[opt + 28..opt + 32].copy_from_slice(&base.to_le_bytes()); // ImageBase
    h[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    h[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
    h[opt + 56..opt + 60].copy_from_slice(&size.to_le_bytes()); // SizeOfImage
    h[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes()); // SizeOfHeaders
    h[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
    let dd = opt + 96;
    h[dd..dd + 4].copy_from_slice(&export_rva.to_le_bytes());
    h[dd + 4..dd + 8].copy_from_slice(&export_size.to_le_bytes());
    // One section covering the whole image, so an RVA-to-offset walk over the
    // section table lands somewhere sensible.
    let sec = opt + 0xe0;
    h[sec..sec + 8].copy_from_slice(b".text\0\0\0");
    h[sec + 8..sec + 12].copy_from_slice(&size.to_le_bytes()); // VirtualSize
    h[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
    h[sec + 16..sec + 20].copy_from_slice(&size.to_le_bytes()); // SizeOfRawData
    h[sec + 20..sec + 24].copy_from_slice(&0x1000u32.to_le_bytes()); // PointerToRawData
    mem.write_bytes(base, &h).map_err(Stop::Fault)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> (Mem, Env<'static>) {
        let mut mem = Mem::new(4096);
        mem.map(0x0040_0000, 0x1000).unwrap();
        // No file behind this environment: the tests here exercise the loader
        // structures and the export traps, not the self-read path.
        let env = Env::new(&mut mem, 0x0040_0000, 0x1_0000, b"").unwrap();
        (mem, env)
    }

    #[test]
    fn the_peb_chain_leads_to_kernel32() {
        // The walk a stub does: fs:[0x30] -> PEB -> Ldr ->
        // InInitializationOrderModuleList -> second entry -> DllBase.
        let (mut mem, env) = env();
        let peb = mem.read_u32(TEB_BASE + 0x30).unwrap();
        assert_eq!(peb, PEB_BASE);
        let ldr = mem.read_u32(peb + 0x0c).unwrap();
        let first = mem.read_u32(ldr + 0x1c).unwrap();
        let second = mem.read_u32(first).unwrap();
        // The list links point at InInitializationOrderLinks, which sits 0x10
        // into the entry, so DllBase (+0x18) is 8 bytes further on.
        let ntdll = mem.read_u32(first + 8).unwrap();
        let kernel32 = mem.read_u32(second + 8).unwrap();
        assert_eq!(ntdll, 0x7c90_0000, "ntdll initialises first");
        assert_eq!(kernel32, 0x7c80_0000, "kernel32 second");
        assert!(env.find_module(kernel32).is_some());
    }

    #[test]
    fn the_load_order_list_starts_with_the_program_itself() {
        let (mut mem, _env) = env();
        let ldr = mem.read_u32(PEB_BASE + 0x0c).unwrap();
        let first = mem.read_u32(ldr + 0x0c).unwrap();
        assert_eq!(mem.read_u32(first + 0x18).unwrap(), 0x0040_0000);
    }

    #[test]
    fn synthetic_kernel32_has_a_walkable_export_directory() {
        // Resolving GetProcAddress by hand: parse the export directory of the
        // synthetic kernel32 and find a name.
        let (mut mem, _env) = env();
        let base = 0x7c80_0000u32;
        let e_lfanew = mem.read_u32(base + 0x3c).unwrap();
        assert_eq!(mem.read_u32(base + e_lfanew).unwrap(), 0x0000_4550);
        let dd = base + e_lfanew + 24 + 96;
        let ed = base + mem.read_u32(dd).unwrap();
        let n_names = mem.read_u32(ed + 24).unwrap();
        let names = base + mem.read_u32(ed + 32).unwrap();
        let funcs = base + mem.read_u32(ed + 28).unwrap();
        let mut found = None;
        for i in 0..n_names {
            let p = base + mem.read_u32(names + i * 4).unwrap();
            let name = read_str(&mut mem, p, false).unwrap();
            if name == "VirtualAlloc" {
                found = Some(base + mem.read_u32(funcs + i * 4).unwrap());
            }
        }
        let addr = found.expect("VirtualAlloc is exported");
        assert!(
            _env.is_trap(addr),
            "the exported address is a trap the driver will service"
        );
    }

    #[test]
    fn a_synthetic_dll_names_itself_as_the_real_one_does() {
        // The export directory's Name field is `KERNEL32.dll`, not the lower-
        // case internal name. A stub that walks the loader list and checks the
        // export name (tElock does, and spins when it does not match) has to see
        // what a real module shows.
        let (mut mem, _env) = env();
        for (base, want) in [(0x7c80_0000u32, "KERNEL32.dll"), (0x7c90_0000, "ntdll.dll")] {
            let e_lfanew = mem.read_u32(base + 0x3c).unwrap();
            let dd = base + e_lfanew + 24 + 96;
            let ed = base + mem.read_u32(dd).unwrap();
            let name_va = base + mem.read_u32(ed + 12).unwrap();
            let name = read_str(&mut mem, name_va, false).unwrap();
            assert_eq!(name, want);
        }
    }

    /// A block copy reports the volume it moved, so the driver can charge for it.
    ///
    /// The tick budget bounds instructions executed, which stands in for work
    /// only while one instruction does a bounded amount of it. `memcpy` moves up
    /// to 64 MiB per call. Charged a flat tick, a stub looping over it spends
    /// the entire budget's worth of copying on every tick and the run never
    /// ends within any useful time: the budget counts calls while the machine
    /// does the work.
    #[test]
    fn a_block_copy_reports_the_bytes_it_moved() {
        let (mut mem, mut env) = env();
        let mut cpu = Cpu::new();
        cpu.regs[ESP] = INITIAL_ESP;

        assert_eq!(env.take_bulk_bytes(), 0, "nothing copied yet");

        // Somewhere to copy between.
        let src = 0x0050_0000u32;
        let dst = 0x0060_0000u32;
        mem.map(src, 0x2000).unwrap();
        mem.map(dst, 0x2000).unwrap();

        let n = 0x1800u32;
        let trap = trap_for(&env, "msvcrt.dll", "memcpy");
        cpu.push32(&mut mem, n).unwrap();
        cpu.push32(&mut mem, src).unwrap();
        cpu.push32(&mut mem, dst).unwrap();
        cpu.push32(&mut mem, 0xdead_0000).unwrap(); // return address
        cpu.eip = trap;
        assert_eq!(env.call(&mut cpu, &mut mem).unwrap(), ApiEffect::Continue);

        assert_eq!(
            env.take_bulk_bytes(),
            u64::from(n),
            "the copy must report every byte it moved, or the driver charges \
             one tick for work that took millions"
        );
        assert_eq!(
            env.take_bulk_bytes(),
            0,
            "and reset, so the next call is not charged for this one"
        );
    }

    /// Found by fuzzing (`pe_emulator`): an import directory whose first
    /// descriptor starts 16 bytes below 4 GiB, in a mapped top page. Its
    /// `FirstThunk` field lies past the top, and reading it overflowed.
    #[test]
    fn an_import_descriptor_past_the_top_of_memory_is_not_read() {
        let (mut mem, mut env) = env();
        mem.map(0xffff_f000, 0x1000).unwrap();
        let dir_rva = 0xffff_fff0u32.wrapping_sub(0x0040_0000);
        assert_eq!(env.bind_imports(&mut mem, 0x0040_0000, dir_rva, 20), Ok(0));
    }

    /// An API's output pointer is the guest's, so its fields can lie past
    /// 4 GiB: writing them faults, it does not overflow.
    #[test]
    fn an_output_struct_past_the_top_of_memory_faults() {
        let (mut mem, mut env) = env();
        mem.map(0xffff_f000, 0x1000).unwrap();
        let mut cpu = Cpu::new();
        cpu.regs[ESP] = INITIAL_ESP;
        cpu.push32(&mut mem, 0xffff_fff8).unwrap(); // lpVersionInformation
        cpu.push32(&mut mem, 0xdead_0000).unwrap();
        cpu.eip = trap_for(&env, "kernel32.dll", "GetVersionExA");
        assert!(matches!(env.call(&mut cpu, &mut mem), Err(Stop::Fault(_))));
    }

    #[test]
    fn virtualalloc_hands_out_usable_pages() {
        let (mut mem, mut env) = env();
        let mut cpu = Cpu::new();
        cpu.regs[ESP] = INITIAL_ESP;
        // Call VirtualAlloc(NULL, 0x2000, MEM_COMMIT, PAGE_EXECUTE_READWRITE).
        let trap = trap_for(&env, "kernel32.dll", "VirtualAlloc");
        cpu.push32(&mut mem, 0x40).unwrap();
        cpu.push32(&mut mem, 0x1000).unwrap();
        cpu.push32(&mut mem, 0x2000).unwrap();
        cpu.push32(&mut mem, 0).unwrap();
        cpu.push32(&mut mem, 0xdead_0000).unwrap(); // return address
        cpu.eip = trap;
        assert_eq!(env.call(&mut cpu, &mut mem).unwrap(), ApiEffect::Continue);
        let p = cpu.regs[EAX];
        assert!(p != 0, "the allocation succeeded");
        assert!(mem.is_mapped(p, 0x2000), "and its pages are mapped");
        assert_eq!(cpu.eip, 0xdead_0000, "execution resumes at the caller");
        assert_eq!(
            cpu.regs[ESP], INITIAL_ESP,
            "a stdcall export cleans its own arguments"
        );
    }

    /// Resolving an export must not depend on hash-map iteration order.
    ///
    /// WHY THIS IS NOT A STYLE POINT: the address `GetProcAddress` returns is
    /// written into the import table the stub rebuilds, so it ends up *inside
    /// the unpacked image*. When the choice varied, the same input produced a
    /// different dump on different runs (45 of 276 corpus samples), which
    /// makes the emulator impossible to differentially test and makes any
    /// hash-based signature over its output useless.
    ///
    /// Two traps are given the same module and name at different addresses, in
    /// both insertion orders. Whichever way the map happens to iterate, the
    /// answer must be the same, and it must be the lower address, the one the
    /// module's own export table allocated first.
    #[test]
    fn an_export_resolves_to_the_same_address_whatever_the_map_order() {
        let resolve = |ascending: bool| -> u32 {
            let (mut mem, mut env) = env();
            let hmod = env
                .modules
                .iter()
                .find(|m| m.name == "kernel32.dll")
                .map(|m| m.base)
                .expect("kernel32 is preloaded");
            let dup = |env: &mut Env, addr: u32| {
                env.add_trap(
                    addr,
                    Trap {
                        api: None,
                        argc: 0,
                        module: "kernel32.dll".to_string(),
                        name: "AmbiguousExport".to_string(),
                    },
                );
            };
            let (lo, hi) = (hmod + 0x9000, hmod + 0x9010);
            if ascending {
                dup(&mut env, lo);
                dup(&mut env, hi);
            } else {
                dup(&mut env, hi);
                dup(&mut env, lo);
            }
            let got = env.export_addr(&mut mem, hmod, "AmbiguousExport");
            assert_eq!(got, lo, "resolved to the higher of two equal candidates");
            got
        };
        assert_eq!(resolve(true), resolve(false));
    }

    #[test]
    fn getprocaddress_resolves_by_name_and_by_ordinal() {
        let (mut mem, mut env) = env();
        let mut cpu = Cpu::new();
        cpu.regs[ESP] = INITIAL_ESP;
        write_c_str(&mut mem, 0x0040_0100, "VirtualProtect").unwrap();
        let trap = trap_for(&env, "kernel32.dll", "GetProcAddress");
        cpu.push32(&mut mem, 0x0040_0100).unwrap();
        cpu.push32(&mut mem, 0x7c80_0000).unwrap();
        cpu.push32(&mut mem, 0xdead_0000).unwrap();
        cpu.eip = trap;
        env.call(&mut cpu, &mut mem).unwrap();
        assert_eq!(
            cpu.regs[EAX],
            trap_for(&env, "kernel32.dll", "VirtualProtect")
        );

        // An export the emulator does not implement still resolves, so a stub
        // that checks the return value keeps going.
        write_c_str(&mut mem, 0x0040_0200, "SomeUnknownExport").unwrap();
        cpu.regs[ESP] = INITIAL_ESP;
        cpu.push32(&mut mem, 0x0040_0200).unwrap();
        cpu.push32(&mut mem, 0x7c80_0000).unwrap();
        cpu.push32(&mut mem, 0xdead_0000).unwrap();
        cpu.eip = trap;
        env.call(&mut cpu, &mut mem).unwrap();
        assert!(cpu.regs[EAX] != 0);
        assert!(env.is_trap(cpu.regs[EAX]));
    }

    #[test]
    fn the_export_directory_advertises_the_real_dll_names_not_just_implemented() {
        // A stub that resolves imports by hashing export names walks the name
        // table itself. The synthetic kernel32 therefore advertises the real
        // DLL's exports, not only the handful the emulator implements, so such a
        // walk finds its function. Alienyze fails exactly this way otherwise.
        let (mut mem, mut env) = env();
        let base = 0x7c80_0000u32;
        let e_lfanew = mem.read_u32(base + 0x3c).unwrap();
        let ed = base + mem.read_u32(base + e_lfanew + 24 + 96).unwrap();
        let n_names = mem.read_u32(ed + 24).unwrap();
        let names = base + mem.read_u32(ed + 32).unwrap();
        let funcs = base + mem.read_u32(ed + 28).unwrap();
        // `GetVolumeInformationA` is a real kernel32 export the emulator does not
        // implement. It must still be in the directory, and resolve to a trap.
        let mut found = None;
        for i in 0..n_names {
            let p = base + mem.read_u32(names + i * 4).unwrap();
            if read_str(&mut mem, p, false).unwrap() == "GetVolumeInformationA" {
                found = Some(base + mem.read_u32(funcs + i * 4).unwrap());
            }
        }
        let addr = found.expect("an unimplemented real export is still advertised");
        assert!(
            env.is_trap(addr),
            "it resolves to a trap the driver services"
        );

        // Calling it is safe and observable: it returns failure and is recorded,
        // never undefined behaviour.
        let mut cpu = Cpu::new();
        cpu.regs[ESP] = INITIAL_ESP;
        cpu.push32(&mut mem, 0xdead_0000).unwrap(); // return address
        cpu.eip = addr;
        let effect = env.call(&mut cpu, &mut mem).unwrap();
        assert_eq!(effect, ApiEffect::Unimplemented);
        assert_eq!(cpu.regs[EAX], 0);
        assert!(
            env.missing_apis
                .iter()
                .any(|m| m.ends_with("GetVolumeInformationA"))
        );
    }

    #[test]
    fn get_file_attributes_ex_reports_the_program_exists_with_its_size() {
        // The program's own file exists and reports its size; a stub that stats
        // itself before unpacking (Alienyze does) needs the success answer, not
        // the "not found" that stops it. Every other path is absent.
        let mut mem = Mem::new(4096);
        mem.map(0x0040_0000, 0x1000).unwrap();
        let file: &[u8] = &vec![0u8; 0x1234];
        let mut env = Env::new(&mut mem, 0x0040_0000, 0x1_0000, file).unwrap();

        let name = 0x0050_0000u32;
        let out = 0x0051_0000u32;
        mem.map(name, 0x1000).unwrap();
        mem.map(out, 0x1000).unwrap();
        mem.write_bytes(name, b"C:\\sample.exe\0").unwrap();
        // GetFileAttributesExA(lpFileName, GetFileExInfoStandard, out).
        assert_eq!(
            call_k32(&mut env, &mut mem, "GetFileAttributesExA", &[name, 0, out]),
            1
        );
        assert_eq!(mem.read_u32(out).unwrap(), 0x80, "FILE_ATTRIBUTE_NORMAL");
        assert_eq!(
            mem.read_u32(out + 0x20).unwrap(),
            0x1234,
            "nFileSizeLow is the file length"
        );

        mem.write_bytes(name, b"C:\\other.exe\0").unwrap();
        assert_eq!(
            call_k32(&mut env, &mut mem, "GetFileAttributesExA", &[name, 0, out]),
            0,
            "a path that is not the program does not exist"
        );
    }

    #[test]
    fn loadlibrary_of_an_unknown_dll_creates_a_module() {
        let (mut mem, mut env) = env();
        let mut cpu = Cpu::new();
        cpu.regs[ESP] = INITIAL_ESP;
        write_c_str(&mut mem, 0x0040_0100, "wininet.dll").unwrap();
        let trap = trap_for(&env, "kernel32.dll", "LoadLibraryA");
        cpu.push32(&mut mem, 0x0040_0100).unwrap();
        cpu.push32(&mut mem, 0xdead_0000).unwrap();
        cpu.eip = trap;
        env.call(&mut cpu, &mut mem).unwrap();
        let h = cpu.regs[EAX];
        assert!(h != 0);
        assert_eq!(
            env.find_module(h).map(|m| m.name.as_str()),
            Some("wininet.dll")
        );
    }

    /// A stub that resolves imports by hashing names walks the export table of
    /// a DLL made on load. The names it finds there must not move the DLL's
    /// ordinals, which the documentation says nothing about.
    #[test]
    fn a_loaded_dll_names_its_exports_after_the_nameless_ordinals() {
        let (mut mem, mut env) = env();
        let base = env.load_module(&mut mem, "GDI32.dll");
        let dir = base + 0x1000;
        let field = |mem: &mut Mem, at: u32| mem.read_u32(at).unwrap();
        let names = field(&mut mem, dir + 24);
        let funcs = base + field(&mut mem, dir + 28);
        let strings = base + field(&mut mem, dir + 32);
        let ords = base + field(&mut mem, dir + 36);
        let found = (0..names).find(|i| {
            let name = base + mem.read_u32(strings + i * 4).unwrap();
            read_str(&mut mem, name, false).unwrap() == "CreateFontIndirectA"
        });
        let i = found.expect("a documented export of gdi32");
        let ordinal = u32::from(mem.read_u16(ords + i * 2).unwrap());
        assert!(ordinal >= ANON_ORDINALS);
        let target = base + field(&mut mem, funcs + ordinal * 4);
        assert_eq!(env.export_at(target).unwrap().1, "CreateFontIndirectA");
        let first = base + field(&mut mem, funcs);
        assert_eq!(env.export_at(first).unwrap().1, "#1");
    }

    /// Call a stdcall kernel32 export with `args` and return EAX.
    fn call_k32(env: &mut Env, mem: &mut Mem, name: &str, args: &[u32]) -> u32 {
        let mut cpu = Cpu::new();
        cpu.regs[ESP] = INITIAL_ESP;
        for &a in args.iter().rev() {
            cpu.push32(mem, a).unwrap();
        }
        cpu.push32(mem, 0xdead_0000).unwrap(); // return address
        cpu.eip = trap_for(env, "kernel32.dll", name);
        assert_eq!(env.call(&mut cpu, mem).unwrap(), ApiEffect::Continue);
        cpu.regs[EAX]
    }

    #[test]
    fn get_full_path_name_qualifies_the_name_and_points_at_the_file() {
        let (mut mem, mut env) = env();
        let (name, buf, part) = (0x0040_0100, 0x0040_0200, 0x0040_0300);
        mem.map(0x0040_0000, 0x1000).unwrap();
        write_c_str(&mut mem, name, "sample.exe").unwrap();
        let full = "C:\\sample.exe";
        let n = call_k32(
            &mut env,
            &mut mem,
            "GetFullPathNameA",
            &[name, 260, buf, part],
        );
        assert_eq!(n as usize, full.len());
        assert_eq!(read_str(&mut mem, buf, false).unwrap(), full);
        assert_eq!(mem.read_u32(part).unwrap(), buf + 3);
        // Too small a buffer: the size needed.
        let n = call_k32(&mut env, &mut mem, "GetFullPathNameA", &[name, 4, buf, 0]);
        assert_eq!(n as usize, full.len() + 1);
    }

    /// `VirtualQuery` answers for the allocation an address is in, and for the
    /// pages from there on that have the same protection.
    #[test]
    fn virtual_query_describes_the_whole_allocation() {
        let (mut mem, mut env) = env();
        let out = 0x0040_0100;
        let at = call_k32(
            &mut env,
            &mut mem,
            "VirtualAlloc",
            &[0, 0x5000, 0x1000, 0x40],
        );
        // The last page is read-only.
        mem.set_read_only(at + 0x4000, 0x1000, true);
        let mut query = |addr: u32| {
            let n = call_k32(&mut env, &mut mem, "VirtualQuery", &[addr, out, 28]);
            assert_eq!(n, 28);
            [0, 4, 12, 24].map(|f| mem.read_u32(out + f).unwrap())
        };
        assert_eq!(query(at + 0x1234), [at + 0x1000, at, 0x3000, 0x2_0000]);
        assert_eq!(query(at + 0x4000), [at + 0x4000, at, 0x1000, 0x2_0000]);
        // The program itself, of which one page is mapped here.
        let image = 0x0040_0000;
        assert_eq!(query(image + 4), [image, image, 0x1000, 0x100_0000]);
    }

    /// A module is placed below the others; memory the stub mapped on that
    /// spot is stepped over. Laid on it, the load failed, and failed again at
    /// the same address for every library the stub asked for after.
    #[test]
    fn a_library_is_loaded_past_memory_the_stub_mapped_where_it_would_go() {
        let (mut mem, mut env) = env();
        let blocked = env.next_module_base(&mem).unwrap();
        mem.map(blocked, 0x1000).unwrap();
        let name = 0x0050_0000u32;
        mem.map(name, 0x1000).unwrap();
        mem.write_bytes(name, b"some-library.dll\0").unwrap();
        let base = call_k32(&mut env, &mut mem, "LoadLibraryA", &[name]);
        assert_ne!(base, 0, "the load failed on the stub's memory");
        assert!(base < blocked);
    }

    /// A stub that opens the sample again and again, closing none, gets
    /// handles up to a limit and then an error; a handle closed is room for one
    /// more. The table was one entry a call.
    #[test]
    fn handles_to_the_sample_are_limited_and_closing_one_makes_room() {
        let (mut mem, mut env) = env();
        let path = 0x0050_0000u32;
        mem.map(path, 0x1000).unwrap();
        mem.write_bytes(path, b"C:\\sample.exe\0").unwrap();
        let open = |env: &mut Env, mem: &mut Mem| {
            call_k32(env, mem, "CreateFileA", &[path, 0x8000_0000, 1, 0, 3, 0, 0])
        };
        let first = open(&mut env, &mut mem);
        assert_ne!(first, INVALID_HANDLE);
        for _ in 1..MAX_OPEN_FILES {
            assert_ne!(open(&mut env, &mut mem), INVALID_HANDLE);
        }
        assert_eq!(open(&mut env, &mut mem), INVALID_HANDLE);
        assert_eq!(env.last_error, ERROR_TOO_MANY_OPEN_FILES);
        assert_eq!(env.open_files.len(), MAX_OPEN_FILES);
        assert_eq!(call_k32(&mut env, &mut mem, "CloseHandle", &[first]), 1);
        assert_ne!(open(&mut env, &mut mem), INVALID_HANDLE);
    }

    /// A `GetProcAddress` call is charged for the length of the name it reads.
    #[test]
    fn resolving_an_export_is_charged_for_its_name() {
        let (mut mem, mut env) = env();
        let name = 0x0050_0000u32;
        mem.map(name, 0x1000).unwrap();
        mem.write_bytes(name, &[b'A'; 1000]).unwrap();
        let k32 = env.find_module_by_name("kernel32.dll").unwrap().base;
        assert_eq!(env.take_bulk_bytes(), 0);
        let addr = call_k32(&mut env, &mut mem, "GetProcAddress", &[k32, name]);
        assert_ne!(addr, 0);
        let charged = env.take_bulk_bytes() / BULK_BYTES_PER_TICK;
        assert!(charged >= 250, "charged {charged}");
    }

    /// Exports made up by the file take from the page cap, and the return
    /// sentinels after the traps stay what they are.
    #[test]
    fn exports_the_file_makes_up_are_counted_and_stop_before_the_sentinels() {
        let (_, env) = env();
        let mut mem = Mem::new(4096);
        let k32 = env.kernel32_base();
        let mut env = env;
        let last = (0..0x3000).fold(0, |last, i| {
            last.max(env.export_addr(&mut mem, k32, &format!("Made up {i}")))
        });
        assert_eq!(last, env.process_return() - TRAP_STRIDE);
        assert!(!env.is_trap(env.seh_return()));

        let mut mem = Mem::new(1);
        let user32 = env.find_module_by_name("user32.dll").unwrap().base;
        let made = (0..1000)
            .filter(|i| env.export_addr(&mut mem, user32, &format!("Made up {i}")) != 0)
            .count();
        assert!((10..100).contains(&made), "{made}");
        assert!(mem.out_of_pages());
    }

    /// An import directory whose descriptors share a table of thunks is work
    /// done before the first instruction: it stops at the budget.
    #[test]
    fn binding_imports_stops_at_the_budget() {
        let (mut mem, mut env) = env();
        let base = 0x0050_0000u32;
        mem.map(base, 0x3000).unwrap();
        mem.write_bytes(base + 0x800, b"kernel32.dll\0").unwrap();
        let dir = 0x10;
        for i in 0..50 {
            mem.write_u32(base + dir + i * 20, 0x1000).unwrap();
            mem.write_u32(base + dir + i * 20 + 12, 0x800).unwrap();
            mem.write_u32(base + dir + i * 20 + 16, 0x2000).unwrap();
        }
        for t in 0..0x3ff {
            mem.write_u32(base + 0x1000 + t * 4, 0x8000_0001).unwrap();
        }
        let bound = env.bind_imports(&mut mem, base, dir, 50 * 20).unwrap();
        assert_eq!(bound, 50 * 0x3ff);
        env.take_bulk_bytes();
        env.max_ticks = 500;
        let bound = env.bind_imports(&mut mem, base, dir, 50 * 20).unwrap();
        assert!((1..=500).contains(&bound), "{bound}");
    }

    /// Call a cdecl msvcrt export with `args` and return EAX.
    fn call_crt(env: &mut Env, mem: &mut Mem, name: &str, args: &[u32]) -> u32 {
        let mut cpu = Cpu::new();
        cpu.regs[ESP] = INITIAL_ESP;
        for &a in args.iter().rev() {
            cpu.push32(mem, a).unwrap();
        }
        cpu.push32(mem, 0xdead_0000).unwrap();
        cpu.eip = trap_for(env, "msvcrt.dll", name);
        assert_eq!(env.call(&mut cpu, mem).unwrap(), ApiEffect::Continue);
        cpu.regs[EAX]
    }

    #[test]
    fn the_string_calls_copy_whole_strings() {
        let (mut mem, mut env) = env();
        let (a, b) = (0x0050_0000u32, 0x0060_0000u32);
        mem.map(a, 0x4000).unwrap();
        mem.map(b, 0x4000).unwrap();
        // Longer than a name is read, with bytes above 0x7f.
        mem.write_bytes(a, &[0xe9; 5000]).unwrap();
        assert_eq!(call_k32(&mut env, &mut mem, "lstrlenA", &[a]), 5000);
        assert_eq!(call_k32(&mut env, &mut mem, "lstrcpyA", &[b, a]), b);
        assert_eq!(call_k32(&mut env, &mut mem, "lstrcatA", &[b, a]), b);
        assert_eq!(
            mem.snapshot(b, 10_001),
            [&[0xe9; 10_000][..], &[0]].concat()
        );

        // `strncpy` fills up to n and does not terminate at n; `lstrcpyn`
        // always terminates.
        mem.write_bytes(a, b"abcdef\0").unwrap();
        mem.write_bytes(b, &[0xff; 16]).unwrap();
        call_crt(&mut env, &mut mem, "strncpy", &[b, a, 10]);
        assert_eq!(mem.snapshot(b, 11), b"abcdef\0\0\0\0\xff");
        mem.write_bytes(b, &[0xff; 16]).unwrap();
        call_k32(&mut env, &mut mem, "lstrcpynA", &[b, a, 4]);
        assert_eq!(mem.snapshot(b, 5), b"abc\0\xff");

        mem.write_bytes(b, b"ABCDEF\0").unwrap();
        assert_ne!(call_crt(&mut env, &mut mem, "strcmp", &[a, b]), 0);
        assert_eq!(call_crt(&mut env, &mut mem, "_stricmp", &[a, b]), 0);
        assert_ne!(call_crt(&mut env, &mut mem, "memcmp", &[a, b, 6]), 0);
        assert_eq!(call_crt(&mut env, &mut mem, "memcmp", &[a, a, 6]), 0);
    }

    #[test]
    fn char_next_steps_over_two_bytes_of_a_wide_string() {
        let (mut mem, mut env) = env();
        let p = 0x0040_0100;
        mem.write_bytes(p, b"a\0\0\0").unwrap();
        let mut next = |name: &str, p: u32| {
            let mut cpu = Cpu::new();
            cpu.regs[ESP] = INITIAL_ESP;
            cpu.push32(&mut mem, p).unwrap();
            cpu.push32(&mut mem, 0xdead_0000).unwrap();
            cpu.eip = trap_for(&env, "user32.dll", name);
            env.call(&mut cpu, &mut mem).unwrap();
            cpu.regs[EAX]
        };
        assert_eq!(next("CharNextW", p), p + 2);
        assert_eq!(next("CharNextW", p + 2), p + 2);
        assert_eq!(next("CharNextA", p), p + 1);
    }

    #[test]
    fn calloc_multiplies_its_arguments_and_a_block_of_nothing_is_one() {
        let (mut mem, mut env) = env();
        let p = call_crt(&mut env, &mut mem, "calloc", &[0x10, 0x1000]);
        assert!(mem.is_mapped(p, 0x1_0000));
        assert_eq!(call_crt(&mut env, &mut mem, "calloc", &[1 << 31, 2]), 0);
        assert_ne!(call_crt(&mut env, &mut mem, "malloc", &[0]), 0);
        assert_ne!(
            call_k32(&mut env, &mut mem, "HeapAlloc", &[PROCESS_HEAP, 0, 0]),
            0
        );
    }

    /// `VerifyVersionInfo` removes four words: its last parameter is 64 bits.
    #[test]
    fn verify_version_info_leaves_the_stack_balanced() {
        let (mut mem, mut env) = env();
        let mut cpu = Cpu::new();
        cpu.regs[ESP] = INITIAL_ESP - 20;
        cpu.eip = trap_for(&env, "kernel32.dll", "VerifyVersionInfoW");
        env.call(&mut cpu, &mut mem).unwrap();
        assert_eq!(cpu.regs[ESP], INITIAL_ESP);
    }

    #[test]
    fn the_file_calls_answer_for_the_handle_and_the_offset_they_are_given() {
        let mut mem = Mem::new(4096);
        let file: Vec<u8> = (0..0x3000u32).map(|i| (i >> 8) as u8).collect();
        let mut env = Env::new(&mut mem, 0x0040_0000, 0x1_0000, &file).unwrap();
        let out = 0x0050_0000u32;
        mem.map(out, 0x1000).unwrap();
        mem.write_bytes(out, b"C:\\sample.exe\0").unwrap();
        let h = call_k32(&mut env, &mut mem, "CreateFileA", &[out, 0, 0, 0, 3, 0, 0]);

        mem.write_bytes(out, &[0xff; 9]).unwrap();
        assert_eq!(call_k32(&mut env, &mut mem, "GetFileSizeEx", &[h, out]), 1);
        assert_eq!(mem.snapshot(out, 9), b"\0\x30\0\0\0\0\0\0\xff");
        assert_eq!(call_k32(&mut env, &mut mem, "GetFileSize", &[h, 0]), 0x3000);
        for (name, args) in [
            ("GetFileSize", &[INVALID_HANDLE, 0][..]),
            ("SetFilePointer", &[INVALID_HANDLE, 0, 0, 0]),
        ] {
            assert_eq!(call_k32(&mut env, &mut mem, name, args), u32::MAX);
        }

        let map = call_k32(
            &mut env,
            &mut mem,
            "CreateFileMappingA",
            &[h, 0, 2, 0, 0, 0],
        );
        let view = call_k32(&mut env, &mut mem, "MapViewOfFile", &[map, 4, 0, 0x1000, 0]);
        assert_eq!(mem.snapshot(view, 0x2000), file[0x1000..]);
        let past = [map, 4, 0, 0x4000, 0];
        assert_eq!(call_k32(&mut env, &mut mem, "MapViewOfFile", &past), 0);
    }

    #[test]
    fn the_system_calls_fill_the_fields_windows_does() {
        let (mut mem, mut env) = env();
        let p = 0x0040_0100;
        call_k32(&mut env, &mut mem, "GetSystemInfo", &[p]);
        assert_eq!(mem.read_u32(p + 16), Ok(1), "dwActiveProcessorMask");
        assert_eq!(
            mem.read_u32(p + 28),
            Ok(0x1_0000),
            "dwAllocationGranularity"
        );

        let teb = |mem: &mut Mem, at| mem.read_u32(TEB_BASE + at).unwrap();
        let (process, thread) = (teb(&mut mem, 0x20), teb(&mut mem, 0x24));
        let tid = call_k32(&mut env, &mut mem, "GetCurrentThreadId", &[]);
        assert_eq!(tid, thread);

        // ProcessBasicInformation.
        let mut cpu = Cpu::new();
        cpu.regs[ESP] = INITIAL_ESP;
        for a in [0, 24, p, 0, u32::MAX, 0xdead_0000] {
            cpu.push32(&mut mem, a).unwrap();
        }
        cpu.eip = trap_for(&env, "ntdll.dll", "NtQueryInformationProcess");
        env.call(&mut cpu, &mut mem).unwrap();
        assert_eq!(mem.read_u32(p + 4), Ok(PEB_BASE));
        assert_eq!(mem.read_u32(p + 16), Ok(process));

        mem.write_u32(p, 7).unwrap();
        let args = [u32::MAX, p];
        let ok = call_k32(&mut env, &mut mem, "CheckRemoteDebuggerPresent", &args);
        assert_eq!((ok, mem.read_u32(p)), (1, Ok(0)));

        let mut hz = || {
            call_k32(&mut env, &mut mem, "QueryPerformanceFrequency", &[p]);
            mem.read_u32(p).unwrap()
        };
        assert_eq!(hz(), hz());

        let before = call_k32(&mut env, &mut mem, "GetTickCount", &[]);
        call_k32(&mut env, &mut mem, "Sleep", &[5000]);
        let after = call_k32(&mut env, &mut mem, "GetTickCount", &[]);
        assert!(after - before >= 5000);

        let bad = |env: &mut Env, mem: &mut Mem, p| call_k32(env, mem, "IsBadReadPtr", &[p, 4]);
        assert_eq!(bad(&mut env, &mut mem, p), 0);
        assert_eq!(bad(&mut env, &mut mem, 0x0900_0000), 1);
    }

    /// The native call unlocks pages as `VirtualProtect` does, which without a
    /// place for the old protection fails.
    #[test]
    fn nt_protect_virtual_memory_sets_the_protection() {
        let (mut mem, mut env) = env();
        let (page, vars) = (0x0040_0000, 0x0050_0000u32);
        mem.map(vars, 0x1000).unwrap();
        mem.set_read_only(page, 0x1000, true);
        let args = [page, 0x1000, 0x40, 0];
        assert_eq!(call_k32(&mut env, &mut mem, "VirtualProtect", &args), 0);
        assert!(mem.is_read_only(page));

        mem.write_u32(vars, page).unwrap();
        mem.write_u32(vars + 4, 0x1000).unwrap();
        let mut cpu = Cpu::new();
        cpu.regs[ESP] = INITIAL_ESP;
        for a in [vars + 8, 0x40, vars + 4, vars, u32::MAX, 0xdead_0000] {
            cpu.push32(&mut mem, a).unwrap();
        }
        cpu.eip = trap_for(&env, "ntdll.dll", "NtProtectVirtualMemory");
        env.call(&mut cpu, &mut mem).unwrap();
        assert_eq!(cpu.regs[EAX], 0);
        assert!(!mem.is_read_only(page));
        assert_eq!(mem.read_u32(vars + 8), Ok(0x02));
    }

    /// Committing the same region again and again adds nothing to the list of
    /// allocations, and is charged for the pages it looks at.
    #[test]
    fn an_allocation_at_the_same_address_is_listed_once() {
        let (mut mem, mut env) = env();
        // The last byte is in the next page.
        let args = [0x0200_0ff0, 0x20, 0x1000, 4];
        for _ in 0..3 {
            let got = call_k32(&mut env, &mut mem, "VirtualAlloc", &args);
            assert_eq!(got, 0x0200_0000);
        }
        assert_eq!(env.allocations, [(0x0200_0000, 0x2000)]);
        assert!(env.take_bulk_bytes() >= 3 * pages_charge(0x2000));
    }

    /// With no room below the modules, a library does not load; it was laid at
    /// address 0.
    #[test]
    fn a_library_with_no_room_does_not_load_at_address_zero() {
        let (mut mem, mut env) = env();
        for m in &mut env.modules {
            m.base = MODULE_SIZE;
        }
        let name = 0x0040_0100;
        mem.write_bytes(name, b"some-library.dll\0").unwrap();
        let base = call_k32(&mut env, &mut mem, "LoadLibraryA", &[name]);
        assert_eq!(base, 0);
        assert!(!mem.is_mapped(0, 1));
    }

    /// TLS state is bounded by the index range, whatever indices a guest
    /// passes, and `TlsFree` only releases what `TlsAlloc` handed out.
    #[test]
    fn tls_indices_are_bounded_and_freed() {
        let (mut mem, mut env) = env();

        let i = call_k32(&mut env, &mut mem, "TlsAlloc", &[]);
        assert_eq!(i, 1);
        assert_eq!(call_k32(&mut env, &mut mem, "TlsSetValue", &[i, 0x1234]), 1);
        assert_eq!(call_k32(&mut env, &mut mem, "TlsGetValue", &[i]), 0x1234);

        for bad in [TLS_SLOTS as u32, 0x7fff_ffff, u32::MAX] {
            assert_eq!(call_k32(&mut env, &mut mem, "TlsSetValue", &[bad, 1]), 0);
            assert_eq!(env.last_error, ERROR_INVALID_PARAMETER);
            assert_eq!(call_k32(&mut env, &mut mem, "TlsGetValue", &[bad]), 0);
        }
        assert_eq!(env.tls.len(), TLS_SLOTS);

        assert_eq!(call_k32(&mut env, &mut mem, "TlsFree", &[i]), 1);
        assert_eq!(call_k32(&mut env, &mut mem, "TlsGetValue", &[i]), 0);
        assert_eq!(
            call_k32(&mut env, &mut mem, "TlsFree", &[i]),
            0,
            "double free"
        );
        assert_eq!(
            call_k32(&mut env, &mut mem, "TlsFree", &[5]),
            0,
            "never allocated"
        );
        assert_eq!(call_k32(&mut env, &mut mem, "TlsFree", &[u32::MAX]), 0);

        // The freed index is reused, then the pool runs out.
        assert_eq!(call_k32(&mut env, &mut mem, "TlsAlloc", &[]), 1);
        for _ in 2..TLS_SLOTS {
            assert_ne!(
                call_k32(&mut env, &mut mem, "TlsAlloc", &[]),
                TLS_OUT_OF_INDEXES
            );
        }
        assert_eq!(
            call_k32(&mut env, &mut mem, "TlsAlloc", &[]),
            TLS_OUT_OF_INDEXES
        );
    }

    /// The C runtime's start-up asks for these before `main`; any of them
    /// unimplemented returns zero and sends it down its failure path.
    #[test]
    fn the_c_runtime_start_up_calls_answer_as_kernel32_does() {
        let (mut mem, mut env) = env();
        let p = 0x1234_5678;
        let enc = call_k32(&mut env, &mut mem, "EncodePointer", &[p]);
        assert_ne!(enc, p, "an encoded pointer is not the pointer");
        assert_eq!(call_k32(&mut env, &mut mem, "DecodePointer", &[enc]), p);

        let cell = 0x0040_0100;
        mem.write_u32(cell, 7).unwrap();
        // Swaps only when the comparand matches, and returns the old value.
        assert_eq!(
            call_k32(
                &mut env,
                &mut mem,
                "InterlockedCompareExchange",
                &[cell, 9, 8]
            ),
            7
        );
        assert_eq!(mem.read_u32(cell).unwrap(), 7);
        assert_eq!(
            call_k32(
                &mut env,
                &mut mem,
                "InterlockedCompareExchange",
                &[cell, 9, 7]
            ),
            7
        );
        assert_eq!(mem.read_u32(cell).unwrap(), 9);

        assert_eq!(
            call_k32(
                &mut env,
                &mut mem,
                "InitializeCriticalSectionEx",
                &[cell, 4000, 0]
            ),
            1
        );
    }

    #[test]
    fn fiber_local_storage_keeps_a_value_per_index() {
        let (mut mem, mut env) = env();
        let a = call_k32(&mut env, &mut mem, "FlsAlloc", &[0]);
        let b = call_k32(&mut env, &mut mem, "FlsAlloc", &[0]);
        assert_ne!(a, b);
        assert_ne!(a, TLS_OUT_OF_INDEXES);
        assert_eq!(call_k32(&mut env, &mut mem, "FlsSetValue", &[a, 11]), 1);
        assert_eq!(call_k32(&mut env, &mut mem, "FlsSetValue", &[b, 22]), 1);
        assert_eq!(call_k32(&mut env, &mut mem, "FlsGetValue", &[a]), 11);
        assert_eq!(call_k32(&mut env, &mut mem, "FlsGetValue", &[b]), 22);
        assert_eq!(call_k32(&mut env, &mut mem, "FlsFree", &[a]), 1);
    }

    #[test]
    fn the_module_handle_ex_calls_find_the_program_by_name_or_by_address() {
        let (mut mem, mut env) = env();
        let out = 0x0040_0200;
        // A null name is the program itself.
        assert_eq!(
            call_k32(&mut env, &mut mem, "GetModuleHandleExW", &[0, 0, out]),
            1
        );
        assert_eq!(mem.read_u32(out).unwrap(), 0x0040_0000);
        // An address inside the program, or inside a loaded module.
        let call = |env: &mut Env, mem: &mut Mem, addr| {
            call_k32(
                env,
                mem,
                "GetModuleHandleExW",
                &[GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, addr, out],
            )
        };
        assert_eq!(call(&mut env, &mut mem, 0x0040_0800), 1);
        assert_eq!(mem.read_u32(out).unwrap(), 0x0040_0000);
        let k32 = env.find_module_by_name("kernel32.dll").unwrap().base;
        assert_eq!(call(&mut env, &mut mem, k32 + 0x2000), 1);
        assert_eq!(mem.read_u32(out).unwrap(), k32);
        // An address in no module fails and says so.
        assert_eq!(call(&mut env, &mut mem, 0x0900_0000), 0);
        assert_eq!(mem.read_u32(out).unwrap(), 0);
    }

    /// An image based where the allocator starts (0x01000000 is a common
    /// base) must not be handed out as free memory: a stub that "allocates" it
    /// writes over its own headers.
    #[test]
    fn the_search_for_free_space_steps_past_what_is_mapped_and_is_charged() {
        // Pages mapped at the top of each window a 512 MiB request tries: the
        // search jumps past each one instead of sliding over it a granule at
        // a time, and pays for every page it looks at.
        let (mut mem, mut env) = env();
        let size = 512 << 20;
        for top in [HEAP_BASE + size, HEAP_BASE + 2 * size] {
            mem.map(top - 0x1000, 0x1000).unwrap();
        }
        env.take_bulk_bytes();
        // Past the second one, no window of that size is left below the
        // allocator's limit.
        assert_eq!(
            call_k32(&mut env, &mut mem, "VirtualAlloc", &[0, size, 0x1000, 4]),
            0
        );
        let charged = env.take_bulk_bytes();
        assert!(charged >= pages_charge(2 * size), "charged {charged:#x}");
        assert!(charged <= pages_charge(4 * size), "charged {charged:#x}");
        // A failed search does not move where the next allocation goes.
        assert_eq!(
            call_k32(&mut env, &mut mem, "VirtualAlloc", &[0, 0x1000, 0x1000, 4]),
            HEAP_BASE
        );
    }

    #[test]
    fn virtual_alloc_ex_takes_the_process_handle_first() {
        let (mut mem, mut env) = env();
        let got = call_k32(
            &mut env,
            &mut mem,
            "VirtualAllocEx",
            &[0xffff_ffff, 0, 0x1000, 0x1000, 4],
        );
        assert_ne!(got, 0);
        assert!(mem.is_mapped(got, 0x1000));
    }

    #[test]
    fn an_allocation_is_not_placed_on_the_mapped_image() {
        let (mut mem, mut env) = env();
        mem.map(HEAP_BASE, 0x2000).unwrap();
        let got = call_k32(&mut env, &mut mem, "VirtualAlloc", &[0, 0x1000, 0x1000, 4]);
        assert_ne!(got, 0);
        assert!(
            got >= HEAP_BASE + 0x2000 || got + 0x1000 <= HEAP_BASE,
            "allocated {got:#x} over the image"
        );
    }

    /// A page `VirtualProtect` made read-only faults on a write and reports
    /// itself as read-only to the next call; making it writable lifts that.
    #[test]
    fn virtual_protect_makes_pages_read_only_and_writable_again() {
        let (mut mem, mut env) = env();
        let (page, old) = (0x0040_0000, 0x0050_0000);
        mem.map(old, 0x1000).unwrap();
        assert_eq!(
            call_k32(
                &mut env,
                &mut mem,
                "VirtualProtect",
                &[page, 0x1000, 0x02, old]
            ),
            1
        );
        assert_eq!(mem.read_u32(old).unwrap(), 0x40, "the default was writable");
        assert!(mem.write_u8(page, 1).is_err());
        assert_eq!(
            call_k32(
                &mut env,
                &mut mem,
                "VirtualProtect",
                &[page, 0x1000, 0x04, old]
            ),
            1
        );
        assert_eq!(
            mem.read_u32(old).unwrap(),
            0x02,
            "the previous protection comes back"
        );
        assert!(mem.write_u8(page, 1).is_ok());
    }

    fn trap_for(env: &Env, module: &str, name: &str) -> u32 {
        env.traps
            .iter()
            .filter(|(_, t)| t.module == module && t.name == name)
            .map(|(&a, _)| a)
            .min()
            .expect("export present")
    }
}

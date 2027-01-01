//! What exav gives up for good on Linux: starting a program and loading new
//! machine code. Nothing in exav does either, so a process that was made to
//! try (by a flaw in a parser) is refused by the kernel.

use std::collections::BTreeMap;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule,
};

/// `shmat`'s flag for a segment mapped executable, and `personality`'s for
/// every readable mapping being executable.
const SHM_EXEC: u64 = 0o100000;
const READ_IMPLIES_EXEC: u64 = 0x0040_0000;

/// Install the filter on every thread of this process. What it forks and the
/// threads it starts later inherit it. A refused call answers `EPERM`.
pub(crate) fn install() -> Result<(), String> {
    let program = program().map_err(|e| e.to_string())?;
    seccompiler::apply_filter_all_threads(&program).map_err(|e| e.to_string())
}

fn program() -> Result<BpfProgram, seccompiler::BackendError> {
    // A rule with no condition matches every call of its number.
    let always = Vec::new;
    let has_bit = |arg: u8, bit: u64| -> Result<Vec<SeccompRule>, seccompiler::BackendError> {
        Ok(vec![SeccompRule::new(vec![SeccompCondition::new(
            arg,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::MaskedEq(bit),
            bit,
        )?])?])
    };
    let exec = libc::PROT_EXEC as u64;
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    rules.insert(libc::SYS_execve, always());
    rules.insert(libc::SYS_execveat, always());
    // Another process made to start one.
    rules.insert(libc::SYS_ptrace, always());
    rules.insert(libc::SYS_process_vm_writev, always());
    rules.insert(libc::SYS_mmap, has_bit(2, exec)?);
    rules.insert(libc::SYS_mprotect, has_bit(2, exec)?);
    rules.insert(libc::SYS_pkey_mprotect, has_bit(2, exec)?);
    rules.insert(libc::SYS_shmat, has_bit(2, SHM_EXEC)?);
    // `personality(0xffffffff)` only asks.
    rules.insert(
        libc::SYS_personality,
        vec![SeccompRule::new(vec![
            SeccompCondition::new(
                0,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::Ne,
                u64::from(u32::MAX),
            )?,
            SeccompCondition::new(
                0,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::MaskedEq(READ_IMPLIES_EXEC),
                READ_IMPLIES_EXEC,
            )?,
        ])?],
    );
    // The x32 calls of an x86-64 kernel carry the same architecture under
    // other numbers.
    #[cfg(target_arch = "x86_64")]
    for (x32, native) in [
        (520, libc::SYS_execve),
        (545, libc::SYS_execveat),
        (521, libc::SYS_ptrace),
        (540, libc::SYS_process_vm_writev),
        (9, libc::SYS_mmap),
        (10, libc::SYS_mprotect),
        (329, libc::SYS_pkey_mprotect),
        (30, libc::SYS_shmat),
        (135, libc::SYS_personality),
    ] {
        const X32: i64 = 0x4000_0000;
        let same = rules.get(&native).cloned().unwrap_or_default();
        rules.insert(X32 + x32, same);
    }
    SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        std::env::consts::ARCH.try_into()?,
    )?
    .try_into()
}

#[cfg(test)]
mod tests {
    /// The filter cannot be taken back, so it is installed in a process of its
    /// own: this test binary again, running this test alone.
    #[test]
    fn no_program_starts_and_no_code_loads_after_it() {
        const ENV: &str = "EXAV_TEST_SANDBOXED";
        const NAME: &str = "sandbox::tests::no_program_starts_and_no_code_loads_after_it";
        if std::env::var_os(ENV).is_none() {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture"])
                .env(ENV, "1")
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && said.contains("1 passed"),
                "{said}{}",
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
        let start = || std::process::Command::new("/bin/true").status();
        assert!(start().is_ok(), "no /bin/true to try with");
        // A thread started before the filter is covered too.
        let (ask, asked) = std::sync::mpsc::channel::<()>();
        let (tell, told) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            asked.recv().unwrap();
            tell.send(start().map_err(|e| e.raw_os_error())).unwrap();
        });
        super::install().unwrap();
        ask.send(()).unwrap();
        assert_eq!(told.recv().unwrap(), Err(Some(libc::EPERM)));
        assert_eq!(
            start().map_err(|e| e.raw_os_error()),
            Err(Some(libc::EPERM))
        );
        // SAFETY: an anonymous mapping at an address the kernel picks.
        let code = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_EXEC,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_eq!(code, libc::MAP_FAILED, "executable memory was mapped");
    }
}

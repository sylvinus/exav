//! `exav-pe-emu`: unpack a packed Windows executable by running its own stub.
//!
//! Point it at a packed PE and it prints what the stub did and writes the image
//! the stub rebuilt. When the stub wins, it says so and why, and writes nothing:
//! there is no mode in which this invents an answer.
//!
//! ```text
//! exav-pe-emu packed.exe                 # report, and write packed.exe.unpacked
//! exav-pe-emu -o out.exe packed.exe      # choose the output path
//! exav-pe-emu --report-only packed.exe   # just say what happened
//! exav-pe-emu --trace packed.exe         # every Windows call, then the last
//!                                        # instructions before it stopped
//! exav-pe-emu --max-pe-stub-steps 2000000000 big.exe
//!                                        # a larger instruction budget
//! ```
//!
//! Nothing about the emulated program reaches the host: no syscalls, no
//! filesystem, no network. The only file it can read is the one you named, and
//! it is read into memory before emulation starts.

#![forbid(unsafe_code)]

use exav_pe_emu::{DEFAULT_MAX_IDLE_STEPS, DEFAULT_MAX_STUB_STEPS, EmuLimits, unpack};
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

/// The variables of the scanner's `--max-pe-stub-steps` and
/// `--max-pe-idle-steps`.
const STUB_VAR: &str = "EXAV_MAX_PE_STUB_STEPS";
const IDLE_VAR: &str = "EXAV_MAX_PE_IDLE_STEPS";

fn usage() -> String {
    format!(
        "\
usage: exav-pe-emu [options] FILE...

  -o, --output PATH         write the recovered image here (single input only)
  -d, --dir DIR             write recovered images into DIR, named after each input
      --report-only         do not write anything
      --trace               print the Windows calls and the last instructions
      --max-pe-stub-steps N|off
                            instruction budget per file (default {DEFAULT_MAX_STUB_STEPS})
      --max-pe-idle-steps N|off
                            instructions a stub may run without writing a new
                            page before the run stops (default {DEFAULT_MAX_IDLE_STEPS})
  -h, --help                this
  -V, --version             print the version

`off` or 0 sets no limit. The two budgets are also read from {STUB_VAR} and
{IDLE_VAR}; a flag wins over its variable.

Exit status: 0 if every input gave back an image, 1 if any did not, 2 on a
usage or I/O error."
    )
}

struct Opts {
    files: Vec<PathBuf>,
    output: Option<PathBuf>,
    dir: Option<PathBuf>,
    report_only: bool,
    trace: bool,
    stub_steps: u64,
    idle_steps: u64,
}

/// A step count read as the scanner's flags and variables are: a number or
/// `off` in any case, and `0` is no limit as well. `shown` names the flag or
/// variable in an error. The scanner's parsers are private to crates that
/// depend on this one, so this one is written again.
fn parse_steps(shown: &str, value: &str) -> Result<u64, String> {
    if value.eq_ignore_ascii_case("off") {
        return Ok(u64::MAX);
    }
    match value.parse::<u64>() {
        Ok(0) => Ok(u64::MAX),
        Ok(n) => Ok(n),
        Err(_) => Err(format!(
            "{shown}: expected a number or `off`, got `{value}`"
        )),
    }
}

/// The value that follows a step-count flag.
fn step_flag(args: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<u64, String> {
    let value = args
        .next()
        .ok_or_else(|| format!("{flag} needs a number or `off`"))?;
    parse_steps(flag, &value.to_string_lossy())
}

/// A budget, as the scanner resolves its own: the flag if it was given, else the
/// variable if it is set (an empty one is read, and refused), else `default`.
/// A variable is not read at all when its flag is there.
fn step_budget(flag: Option<u64>, var: &str, default: u64) -> Result<u64, String> {
    match (flag, std::env::var_os(var)) {
        (Some(n), _) => Ok(n),
        (None, Some(value)) => parse_steps(var, &value.to_string_lossy()),
        (None, None) => Ok(default),
    }
}

fn parse_args() -> Result<Opts, String> {
    let mut o = Opts {
        files: Vec::new(),
        output: None,
        dir: None,
        report_only: false,
        trace: false,
        stub_steps: DEFAULT_MAX_STUB_STEPS,
        idle_steps: DEFAULT_MAX_IDLE_STEPS,
    };
    let (mut stub_flag, mut idle_flag) = (None, None);
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        // Flags are read as text; a path keeps its bytes.
        let a = arg.to_string_lossy();
        match a.as_ref() {
            "-h" | "--help" => return Err(String::new()),
            "-V" | "--version" => {
                println!("exav-pe-emu {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "-o" | "--output" => o.output = Some(args.next().ok_or("-o needs a path")?.into()),
            "-d" | "--dir" => o.dir = Some(args.next().ok_or("-d needs a path")?.into()),
            "--report-only" => o.report_only = true,
            "--trace" => o.trace = true,
            "--max-pe-stub-steps" => {
                stub_flag = Some(step_flag(&mut args, "--max-pe-stub-steps")?);
            }
            "--max-pe-idle-steps" => {
                idle_flag = Some(step_flag(&mut args, "--max-pe-idle-steps")?);
            }
            other if other.starts_with('-') && other.len() > 1 => {
                return Err(format!("unknown option {other}"));
            }
            _ => o.files.push(arg.clone().into()),
        }
    }
    if o.files.is_empty() {
        return Err("no input files".to_string());
    }
    if o.output.is_some() && o.files.len() > 1 {
        return Err("-o takes a single input; use -d for several".to_string());
    }
    o.stub_steps = step_budget(stub_flag, STUB_VAR, DEFAULT_MAX_STUB_STEPS)?;
    o.idle_steps = step_budget(idle_flag, IDLE_VAR, DEFAULT_MAX_IDLE_STEPS)?;
    Ok(o)
}

fn main() -> ExitCode {
    let opts = match parse_args() {
        Ok(o) => o,
        Err(msg) => {
            if !msg.is_empty() {
                eprintln!("exav-pe-emu: {msg}\n");
            }
            eprintln!("{}", usage());
            return if msg.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            };
        }
    };
    if let Some(dir) = &opts.dir
        && let Err(e) = std::fs::create_dir_all(dir)
    {
        eprintln!("exav-pe-emu: {}: {e}", dir.display());
        return ExitCode::from(2);
    }

    let limits = EmuLimits {
        max_ticks: opts.stub_steps,
        max_idle_ticks: opts.idle_steps,
        trace: opts.trace,
        ..Default::default()
    };
    let mut all_recovered = true;
    for path in &opts.files {
        let data = match std::fs::read(path) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("exav-pe-emu: {}: {e}", path.display());
                return ExitCode::from(2);
            }
        };
        let started = std::time::Instant::now();
        let report = unpack(&data, &limits);
        let ms = started.elapsed().as_millis();

        let name = path.display();
        match &report.unpacked {
            Some(u) => println!(
                "{name}: recovered {} KiB (entry point {:#x}{}) in {} instructions, {ms} ms",
                u.data.len() / 1024,
                u.oep_rva,
                if u.reached_oep {
                    ""
                } else {
                    ", stub stopped before reaching it"
                },
                report.ticks
            ),
            None => println!(
                "{name}: nothing recovered: {} (after {} instructions, {ms} ms)",
                report.stop, report.ticks
            ),
        }
        if !report.extra.is_empty() {
            println!(
                "{name}: {} image(s) also found in memory the stub allocated",
                report.extra.len()
            );
        }
        if !report.missing_apis.is_empty() {
            println!(
                "{name}: unimplemented calls: {}",
                report.missing_apis.join(", ")
            );
        }
        if opts.trace {
            for c in &report.api_calls {
                println!("  api  {c}");
            }
            for t in &report.tail {
                println!("  {t}");
            }
        }

        let mut wrote_any = false;
        if !opts.report_only {
            let mut images: Vec<(String, &Vec<u8>)> = Vec::new();
            if let Some(u) = &report.unpacked {
                images.push(("unpacked".to_string(), &u.data));
            }
            for (i, e) in report.extra.iter().enumerate() {
                images.push((format!("allocation-{i}"), e));
            }
            for (kind, bytes) in images {
                let out = match (&opts.output, &opts.dir) {
                    (Some(p), _) if kind == "unpacked" => p.clone(),
                    (Some(p), _) => p.with_extension(&kind),
                    (None, Some(d)) => d.join(format!(
                        "{}.{kind}",
                        path.file_name().unwrap_or_default().to_string_lossy()
                    )),
                    (None, None) => {
                        let mut p = path.clone().into_os_string();
                        p.push(format!(".{kind}"));
                        PathBuf::from(p)
                    }
                };
                if let Err(e) = std::fs::write(&out, bytes) {
                    eprintln!("exav-pe-emu: {}: {e}", out.display());
                    return ExitCode::from(2);
                }
                println!("{name}: wrote {}", out.display());
                wrote_any = true;
            }
        } else {
            wrote_any = report.unpacked.is_some() || !report.extra.is_empty();
        }
        all_recovered &= wrote_any;
    }
    if all_recovered {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

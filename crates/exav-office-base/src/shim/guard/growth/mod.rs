//! Files made at the sizes `n` and `2n`, one kind of repetition each. Drawing
//! the second must not take much more than twice the work and memory of the
//! first.
//!
//! [`main`] is the whole of a test program (`harness = false`) that gives it an
//! engine. Each file is drawn in a process of its own, so that the memory
//! measured is that of the file. The work is what the engine counts: a loop that
//! charges nothing shows only as time, which is printed and does not fail.
//!
//! Not part of the crate: this module names nothing of it.

mod excel;
mod package;
mod slides;
mod word;

use std::process::{Child, Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Word,
    Excel,
    Slides,
}

pub struct Case {
    pub name: &'static str,
    pub kind: Kind,
    /// The size drawn first.
    pub n: usize,
    pub make: fn(usize) -> Vec<u8>,
}

pub fn cases() -> impl Iterator<Item = &'static Case> {
    word::CASES.iter().chain(excel::CASES).chain(slides::CASES)
}

/// What drawing a file took.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cost {
    /// Units and bytes, as the engine counts them.
    pub work: u64,
    pub memory: u64,
    /// The peak memory of the process, less what it had before. 0: not known.
    pub resident: u64,
    pub milliseconds: u64,
}

/// Reads a file and draws the pages of a document, or the first slide or sheet,
/// without a budget, and tells the work and memory it counted. Not every slide:
/// one of `n` shapes shown `n` times has `n * n` of them to draw.
pub type Engine = fn(Kind, &[u8]) -> Result<Cost, String>;

/// How much more a file twice as large may take.
const RATIO: f64 = 2.5;
/// Below these, a ratio says nothing.
const WORK_FLOOR: u64 = 10_000;
const MEMORY_FLOOR: u64 = 16 << 20;
/// Where a drawing is ended.
const MAX_SECONDS: u64 = 20;
const MAX_RESIDENT: u64 = 1500 << 20;

/// What grew too fast between a file and one twice its size.
pub fn too_fast(small: Cost, large: Cost) -> Vec<String> {
    [
        ("work", small.work, large.work, WORK_FLOOR),
        ("memory counted", small.memory, large.memory, MEMORY_FLOOR),
        ("memory", small.resident, large.resident, MEMORY_FLOOR),
    ]
    .into_iter()
    .filter(|&(_, small, large, floor)| {
        // What the small one took may be under the floor.
        large > floor && large as f64 > RATIO * small.max(floor / 4) as f64
    })
    .map(|(what, small, large, _)| format!("{what} x{:.1}", large as f64 / small.max(1) as f64))
    .collect()
}

/// A value of `/proc/self/status`, in bytes.
fn status(process: &str, field: &str) -> u64 {
    std::fs::read_to_string(format!("/proc/{process}/status"))
        .ok()
        .and_then(|text| {
            let line = text.lines().find(|line| line.starts_with(field))?;
            line.split_whitespace().nth(1)?.parse::<u64>().ok()
        })
        .map_or(0, |kilobytes| kilobytes << 10)
}

/// Draws one file here and prints its cost.
fn child(engine: Engine, name: &str, n: usize) -> ExitCode {
    let Some(case) = cases().find(|case| case.name == name) else {
        eprintln!("no case {name}");
        return ExitCode::FAILURE;
    };
    let file = (case.make)(n);
    // Sets the peak back to what is resident now.
    let _ = std::fs::write("/proc/self/clear_refs", "5");
    let before = status("self", "VmRSS:");
    let start = Instant::now();
    match engine(case.kind, &file) {
        Ok(cost) => {
            let resident = status("self", "VmHWM:").saturating_sub(before);
            let milliseconds = start.elapsed().as_millis();
            println!("{} {} {resident} {milliseconds}", cost.work, cost.memory);
            ExitCode::SUCCESS
        }
        Err(error) => {
            println!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn wait(mut child: Child) -> Result<String, String> {
    let start = Instant::now();
    let why = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let output = child.wait_with_output().map_err(|e| e.to_string())?;
                let text = String::from_utf8_lossy(&output.stdout).into_owned();
                return if status.success() {
                    Ok(text)
                } else {
                    Err(format!("{status}: {}", text.trim()))
                };
            }
            Ok(None) if start.elapsed().as_secs() >= MAX_SECONDS => {
                break format!("not done after {MAX_SECONDS} s");
            }
            Ok(None) if status(&child.id().to_string(), "VmRSS:") > MAX_RESIDENT => {
                break format!("over {} MB", MAX_RESIDENT >> 20);
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(error) => break error.to_string(),
        }
    };
    let _ = child.kill();
    let _ = child.wait();
    Err(why)
}

/// Draws one file in a process of its own.
fn measure(case: &Case, n: usize) -> Result<Cost, String> {
    let program = std::env::current_exe().map_err(|e| e.to_string())?;
    let child = Command::new(program)
        .args(["--one", case.name, &n.to_string()])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    let text = wait(child)?;
    let values: Vec<u64> = text
        .split_whitespace()
        .filter_map(|value| value.parse().ok())
        .collect();
    let [work, memory, resident, milliseconds] = values[..] else {
        return Err(format!("not understood: {text}"));
    };
    Ok(Cost {
        work,
        memory,
        resident,
        milliseconds,
    })
}

/// The files where one repetition multiplies another in what is drawn: a header
/// on each page, a diagram, picture or long text used many times. The work may
/// grow so; memory that does has to be counted, for the limit to stop it.
const MULTIPLIED: &[&str] = &[
    "word-vml-picture-uses",
    "word-sections-with-header",
    "word-header-page-fields",
    "word-smart-art-uses",
    "excel-string-uses",
];

fn compare(case: &Case) -> Result<String, String> {
    let small = measure(case, case.n)?;
    let large = measure(case, 2 * case.n).map_err(|why| format!("at twice the size: {why}"))?;
    let slow = large.milliseconds > 300 && large.milliseconds > 3 * small.milliseconds;
    let row = format!(
        "work {} -> {}, memory {} -> {} KB, {} -> {} ms{}",
        small.work,
        large.work,
        small.resident >> 10,
        large.resident >> 10,
        small.milliseconds,
        large.milliseconds,
        if slow { " (time grows fast)" } else { "" }
    );
    if MULTIPLIED.contains(&case.name) {
        let grows = !too_fast(Cost { work: 0, ..small }, Cost { work: 0, ..large }).is_empty();
        return if !grows || large.resident <= 4 * large.memory + MEMORY_FLOOR {
            Ok(row)
        } else {
            Err(format!("only {} KB counted: {row}", large.memory >> 10))
        };
    }
    match too_fast(small, large)[..] {
        [] => Ok(row),
        ref found => Err(format!("{}: {row}", found.join(", "))),
    }
}

/// Without arguments every case, with some the cases whose names hold one.
/// `--write FOLDER` writes the files instead of drawing them.
pub fn main(engine: Engine) -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["--one", name, n] => return child(engine, name, n.parse().unwrap_or(0)),
        ["--write", folder] => {
            for case in cases() {
                let extension = match case.kind {
                    Kind::Word => "docx",
                    Kind::Excel => "xlsx",
                    Kind::Slides => "pptx",
                };
                let path = format!("{folder}/{}.{extension}", case.name);
                if let Err(error) = std::fs::write(&path, (case.make)(case.n)) {
                    eprintln!("{path}: {error}");
                    return ExitCode::FAILURE;
                }
            }
            return ExitCode::SUCCESS;
        }
        _ => {}
    }
    let mut failed = 0;
    let mut drawn = 0;
    for case in cases() {
        if !args.is_empty() && !args.iter().any(|arg| case.name.contains(arg.as_str())) {
            continue;
        }
        drawn += 1;
        match compare(case) {
            Ok(row) => println!("ok      {}: {row}", case.name),
            Err(why) => {
                failed += 1;
                println!("FAILED  {}: {why}", case.name);
            }
        }
    }
    println!("{drawn} cases, {failed} failed");
    if failed == 0 && drawn > 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

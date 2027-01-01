//! What the suites that start a serving exav share: reading from its stderr
//! where it listens, and saying how a server stands when a wait gives up.
//!
//! Each suite asks for port 0 and reads the port the kernel gave from the line
//! the server writes once it is bound. Picking a port in the test and handing it
//! to the server leaves a window between the two in which anything else on the
//! machine can take it.

use std::io;
use std::process::ExitStatus;

/// The rest of each line of `log` that has `marker` in it, after the marker.
///
/// Only a finished line counts: stderr is unbuffered, so a line reaches the log
/// in several writes and a read can land between two of them.
pub fn announced(log: &str, marker: &str) -> Vec<String> {
    log.split_inclusive('\n')
        .filter(|line| line.ends_with('\n'))
        .filter_map(|line| line.split_once(marker))
        .map(|(_, rest)| rest.trim_end().to_string())
        .collect()
}

/// The port of the address a line from [`announced`] starts with: `host:port`,
/// or a URL with one, followed by a space, `?` or `/`.
pub fn port_of(rest: &str) -> u16 {
    let word = rest.split_whitespace().next().unwrap_or_default();
    let host_port = word.split_once("://").map_or(word, |(_, after)| after);
    let host_port = host_port.split(['/', '?']).next().unwrap_or_default();
    host_port
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse().ok())
        .unwrap_or_else(|| panic!("no port in the announced address {rest:?}"))
}

/// The pool workers among the children of `pid`: the other processes of a
/// daemon do not raise their `oom_score_adj`.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub fn workers_of(pid: u32) -> Vec<libc::pid_t> {
    let of = |name: &str, child: &std::path::Path| std::fs::read_to_string(child.join(name)).ok();
    std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|e| {
            let child = e.ok()?.path();
            // `pid (comm) state ppid ...`; comm may hold spaces, so split after it.
            let stat = of("stat", &child)?;
            let parent = stat.rsplit_once(')')?.1.split_whitespace().nth(1)?;
            (parent == pid.to_string() && of("oom_score_adj", &child)?.trim() == "1000")
                .then(|| child.file_name()?.to_str()?.parse().ok())?
        })
        .collect()
}

/// How a server stands, for the message of a wait that gives up: running or
/// how it ended, then everything it wrote on stderr.
pub fn standing(status: io::Result<Option<ExitStatus>>, stderr: &str) -> String {
    let state = match status {
        Ok(None) => "the server is still running".to_string(),
        Ok(Some(status)) => format!("the server exited with {status}"),
        Err(e) => format!("the state of the server is unknown ({e})"),
    };
    format!("{state}; its stderr:\n{stderr}")
}

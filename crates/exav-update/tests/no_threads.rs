//! A fetch starts no thread: the daemon forks after fetching, and a thread
//! still running then would not be in the child. A test binary of its own, so
//! that no other test's threads come and go.
#![cfg(target_os = "linux")]

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};

use exav_update::fetch_db_if_changed;

fn threads() -> HashSet<std::ffi::OsString> {
    std::fs::read_dir("/proc/self/task")
        .unwrap()
        .filter_map(|task| Some(task.ok()?.file_name()))
        .collect()
}

/// Answer every request on a local port with `body`, one at a time.
fn serve(body: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/db.exavdb", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut reader = BufReader::new(s.try_clone().unwrap());
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 && !line.ends_with("\r\n\r\n") {}
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(&[head.as_bytes(), &body].concat());
        }
    });
    url
}

/// The threads of the process are watched while files are fetched: a lookup on
/// a thread of its own lasts too short a time to be found afterwards.
#[test]
fn a_fetch_starts_no_thread() {
    let payload = b"exav test database payload";
    let mut body = b"EXAVDB\x00\x01".to_vec();
    body.extend_from_slice(&6u32.to_le_bytes());
    body.extend_from_slice(payload);
    body.extend_from_slice(&crc32fast::hash(payload).to_le_bytes());
    let url = serve(body);
    let dir = std::env::temp_dir().join(format!("exav-no-threads-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let done = Arc::new(AtomicBool::new(false));
    let stop = Arc::clone(&done);
    let (watching, ready) = mpsc::channel();
    let watcher = std::thread::spawn(move || {
        let before = threads();
        watching.send(()).unwrap();
        let mut new = HashSet::new();
        while !stop.load(Ordering::Relaxed) {
            new.extend(threads().difference(&before).cloned());
        }
        new
    });
    ready.recv().unwrap();
    for n in 0..200 {
        let dest = dir.join(format!("{n}.exavdb"));
        fetch_db_if_changed(&url, &dest, None).unwrap();
    }
    done.store(true, Ordering::Relaxed);
    let new = watcher.join().unwrap();
    std::fs::remove_dir_all(&dir).ok();
    assert!(new.is_empty(), "{} threads were started", new.len());
}

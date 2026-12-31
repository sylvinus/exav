// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::HashSet;
use std::ops::Range;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use exav_render_ooxml::shim::yrs::types::text::YChange;
use exav_render_ooxml::shim::yrs::{Any, Array, ClientID, Map, Out, ReadTxn, Text};

/// Draws a replica's `{client_id}:{counter}` ids.
pub(crate) struct SessionIds {
    client_id: u64,
    counter: AtomicU64,
    floored: AtomicBool,
    unused: AtomicU64,
    drawn: Mutex<Vec<Range<u64>>>,
    seen: Mutex<HashSet<u64>>,
}

impl SessionIds {
    pub(crate) fn new(client_id: u64) -> Self {
        Self {
            client_id,
            counter: AtomicU64::new(0),
            floored: AtomicBool::new(false),
            unused: AtomicU64::new(0),
            drawn: Mutex::new(Vec::new()),
            seen: Mutex::new(HashSet::new()),
        }
    }

    /// The next id. The first draw after construction or [`Self::refloor`] first moves the
    /// counter past every `{client_id}:N` the document read through `txn` holds.
    pub(crate) fn draw<T: ReadTxn>(&self, txn: &T) -> String {
        if !self.floored.swap(true, Ordering::Relaxed) {
            let floor = self.floor(txn);
            if floor >= CAPTURE_FLOOR {
                let before = self.counter.load(Ordering::Relaxed);
                if before < CAPTURE_FLOOR {
                    self.unused.fetch_max(before, Ordering::Relaxed);
                }
                let mut seen = self.seen.lock().unwrap();
                self.scan(txn, &mut |n| {
                    seen.insert(n);
                });
            }
            self.counter.fetch_max(floor, Ordering::Relaxed);
        }
        let mut counter = self.counter.load(Ordering::Relaxed);
        loop {
            if counter >= MAX_FLOOR {
                return self.draw_unused(txn);
            }
            match self.counter.compare_exchange_weak(
                counter,
                counter + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(current) => counter = current,
            }
        }
        let mut drawn = self.drawn.lock().unwrap();
        match drawn.last_mut() {
            Some(run) if run.end == counter => run.end += 1,
            _ => drawn.push(counter..counter + 1),
        }
        drop(drawn);
        format!("{}:{counter}", self.client_id)
    }

    /// The smallest `{client_id}:N` from the last one drawn here that no live id uses and this
    /// session has not drawn, for when the floor has reached the cap.
    fn draw_unused<T: ReadTxn>(&self, txn: &T) -> String {
        let mut seen = self.seen.lock().unwrap();
        self.scan(txn, &mut |n| {
            seen.insert(n);
        });
        let drawn = self.drawn.lock().unwrap();
        let mut next = self.unused.load(Ordering::Relaxed);
        loop {
            if let Some(run) = drawn.iter().find(|run| run.contains(&next)) {
                next = run.end;
            } else if seen.contains(&next) {
                next += 1;
            } else {
                break;
            }
        }
        drop(seen);
        drop(drawn);
        assert!(next < MAX_FLOOR, "session id counter exhausted");
        self.unused.store(next + 1, Ordering::Relaxed);
        format!("{}:{next}", self.client_id)
    }

    /// Makes the next draw floor the counter again.
    pub(crate) fn refloor(&self) {
        self.floored.store(false, Ordering::Relaxed);
    }

    /// One past the highest `N` of a `{client_id}:N` in a live map key, text attribute or value;
    /// 0 without reading when this client has written nothing to the document.
    fn floor<T: ReadTxn>(&self, txn: &T) -> u64 {
        let mut floor = 0;
        self.scan(txn, &mut |n| floor = floor.max(n + 1));
        floor
    }

    /// Each `N` below [`MAX_FLOOR`] of a `{client_id}:N` in a live map key, text attribute or
    /// value; none without reading when this client has written nothing to the document.
    fn scan<T: ReadTxn>(&self, txn: &T, seen: &mut dyn FnMut(u64)) {
        if txn.state_vector().get(&ClientID::new(self.client_id)) == 0 {
            return;
        }
        let prefix = format!("{}:", self.client_id);
        let mut pending: Vec<Out> = txn.root_refs().map(|(_, value)| value).collect();
        while let Some(value) = pending.pop() {
            match value {
                Out::Any(any) => note_any(&any, &prefix, seen),
                Out::YMap(map) => {
                    for (key, value) in map.iter(txn) {
                        note(key, &prefix, seen);
                        pending.push(value);
                    }
                }
                Out::YText(text) => {
                    for chunk in text.diff(txn, YChange::identity) {
                        if let Some(attrs) = &chunk.attributes {
                            for (key, value) in attrs.iter() {
                                note(key, &prefix, seen);
                                note_any(value, &prefix, seen);
                            }
                        }
                        if !matches!(chunk.insert, Out::Any(Any::String(_))) {
                            pending.push(chunk.insert);
                        }
                    }
                }
                Out::YArray(array) => pending.extend(array.iter(txn)),
                _ => {}
            }
        }
    }
}

fn note_any(any: &Any, prefix: &str, seen: &mut dyn FnMut(u64)) {
    let mut pending = vec![any];
    while let Some(any) = pending.pop() {
        match any {
            Any::String(text) => note(text, prefix, seen),
            Any::Array(items) => pending.extend(items.iter()),
            Any::Map(entries) => {
                for (key, value) in entries.iter() {
                    note(key, prefix, seen);
                    pending.push(value);
                }
            }
            _ => {}
        }
    }
}

const MAX_FLOOR: u64 = 1 << 53;

/// A floor at or above this keeps the ids its scan saw for the fallback; real ids stay far below.
const CAPTURE_FLOOR: u64 = 1 << 52;

/// Passes each `N` below [`MAX_FLOOR`] in `text` written as `prefix` then digits to `seen`,
/// where `prefix` does not continue a longer number.
fn note(text: &str, prefix: &str, seen: &mut dyn FnMut(u64)) {
    for (at, _) in text.match_indices(prefix) {
        if text[..at].ends_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        let digits = &text[at + prefix.len()..];
        let end = digits
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(digits.len());
        if let Ok(n) = digits[..end].parse::<u64>()
            && n < MAX_FLOOR
        {
            seen(n);
        }
    }
}


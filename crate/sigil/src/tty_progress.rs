//! One bounded progress line on stderr for a long `--details` check.
//!
//! Enabled only by the CLI when stderr is a terminal and `--json` is off. Callers
//! in the pack walk report `part(i, n)`; the line is overwritten in place at most
//! a few times a second and is cleared when [`finish`] runs. Nothing is written
//! when disabled, so tests and piped runs stay quiet.

use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::Instant;

static ON: AtomicBool = AtomicBool::new(false);
static LAST_LEN: AtomicU32 = AtomicU32::new(0);
static LAST_TICK: Mutex<Option<Instant>> = Mutex::new(None);

/// Enables the progress line until this guard is dropped (the line is then cleared).
pub struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        set_enabled(false);
    }
}

/// Turn the line on for the rest of this scope. Returns `None` when `on` is false.
pub fn enable_if(on: bool) -> Option<Guard> {
    if on {
        set_enabled(true);
        Some(Guard)
    } else {
        None
    }
}

/// Turn the progress line on or off. Turning it off clears any line that was shown.
pub fn set_enabled(on: bool) {
    if !on {
        finish();
    }
    ON.store(on, Ordering::Relaxed);
    if on {
        if let Ok(mut g) = LAST_TICK.lock() {
            *g = None;
        }
    }
}

/// `done` is 1-based; `total` is how many parts the walk will try.
pub fn part(done: u32, total: u32) {
    if !ON.load(Ordering::Relaxed) || total == 0 {
        return;
    }
    let now = Instant::now();
    let due = if let Ok(mut g) = LAST_TICK.lock() {
        let last = *g;
        let go = last.is_none_or(|t| now.duration_since(t).as_millis() >= 100)
            || done >= total
            || done == 1;
        if go {
            *g = Some(now);
        }
        go
    } else {
        true
    };
    if !due {
        return;
    }
    let text = format!("checking part {done} of {total}");
    paint(&text);
}

/// Erase the progress line, if one was drawn.
pub fn finish() {
    let n = LAST_LEN.swap(0, Ordering::Relaxed);
    if n == 0 {
        return;
    }
    let blank = " ".repeat(n as usize);
    let _ = write!(io::stderr(), "\r{blank}\r");
    let _ = io::stderr().flush();
}

fn paint(text: &str) {
    // One line, no newline, never wider than 80 columns.
    let mut t = text.to_string();
    t.truncate(80);
    let _ = write!(io::stderr(), "\r{t}");
    let prev = LAST_LEN.load(Ordering::Relaxed) as usize;
    if prev > t.len() {
        let _ = write!(io::stderr(), "{}", " ".repeat(prev - t.len()));
        let _ = write!(io::stderr(), "\r{t}");
    }
    let _ = io::stderr().flush();
    LAST_LEN.store(t.len() as u32, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_part_does_not_change_the_line_length() {
        set_enabled(false);
        LAST_LEN.store(0, Ordering::Relaxed);
        part(1, 10);
        assert_eq!(LAST_LEN.load(Ordering::Relaxed), 0);
    }
}

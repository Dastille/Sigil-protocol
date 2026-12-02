//! One bounded progress line on stderr for a long `--details` check.
//!
//! Enabled only by the CLI when stderr is a terminal and `--json` is off. The line
//! names the step that is running: reading the part list ([`part`]), checking each
//! part's pieces ([`check`]) and checking whether a repair is needed ([`repair`]).
//! It is overwritten in place at most a few times a second (always when the step
//! changes; a quick part-list pass after a longer step is not drawn) and is cleared
//! when [`finish`] runs. Nothing is written when disabled, so tests and piped runs
//! stay quiet.

use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::Instant;

static ON: AtomicBool = AtomicBool::new(false);
static STEP: AtomicU32 = AtomicU32::new(0);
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
    STEP.store(0, Ordering::Relaxed);
    if on {
        if let Ok(mut g) = LAST_TICK.lock() {
            *g = None;
        }
    }
}

/// Reading the part list (part headers only). `done` is 1-based; `total` is how
/// many parts the walk will try.
pub fn part(done: u32, total: u32) {
    tick(1, done, total);
}

/// Checking the pieces of part `done` of `total` (the long read).
pub fn check(done: u32, total: u32) {
    tick(2, done, total);
}

/// Checking whether part `done` of `total` needs a repair.
pub fn repair(done: u32, total: u32) {
    tick(3, done, total);
}

fn text(step: u32, done: u32, total: u32) -> String {
    match step {
        1 => format!("reading part {done} of {total}"),
        2 => format!("checking part {done} of {total}"),
        _ => format!("checking for repairs, part {done} of {total}"),
    }
}

/// `None` for a quick part-list pass once a longer step has been shown (not drawn);
/// else whether the step changed. The long steps are always drawn, so a second large
/// file checked in the same run still shows its own count.
fn forward(prev: u32, step: u32) -> Option<bool> {
    (step != 1 || prev <= 1).then_some(step != prev)
}

fn tick(step: u32, done: u32, total: u32) {
    if !ON.load(Ordering::Relaxed) || total == 0 {
        return;
    }
    // A quick part-list pass after the piece check (the status needs it) does not
    // bring "reading part" back for a fraction of a second.
    let Some(changed) = forward(STEP.load(Ordering::Relaxed), step) else {
        return;
    };
    STEP.store(step, Ordering::Relaxed);
    let now = Instant::now();
    let due = if let Ok(mut g) = LAST_TICK.lock() {
        let last = *g;
        let go = changed
            || last.is_none_or(|t| now.duration_since(t).as_millis() >= 100)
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
    paint(&text(step, done, total));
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

    #[test]
    fn each_step_names_what_runs() {
        assert_eq!(text(1, 3, 50), "reading part 3 of 50");
        assert_eq!(text(2, 3, 50), "checking part 3 of 50");
        assert_eq!(text(3, 50, 50), "checking for repairs, part 50 of 50");
        assert!(text(3, u32::MAX, u32::MAX).len() <= 80);
    }

    #[test]
    fn a_quick_part_list_pass_does_not_flash_after_the_check() {
        // reading -> checking -> (reading again: hidden) -> repairs
        assert_eq!(forward(0, 1), Some(true));
        assert_eq!(forward(1, 2), Some(true));
        assert_eq!(forward(2, 2), Some(false));
        assert_eq!(forward(2, 1), None);
        assert_eq!(forward(2, 3), Some(true));
        assert_eq!(forward(3, 1), None);
        // A second large file: its piece check is drawn again.
        assert_eq!(forward(3, 2), Some(true));
    }
}

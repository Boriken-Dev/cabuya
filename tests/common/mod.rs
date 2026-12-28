//! What the integration tests share: a deadline for one that waits on threads, and finding Node.
#![allow(dead_code)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::mpsc::{Sender, channel};
use std::thread;
use std::time::Duration;

/// Node 22 or later, from `CABUYA_TEST_NODE` or the path.
pub fn node() -> Option<PathBuf> {
    let found =
        std::env::var_os("CABUYA_TEST_NODE").map_or_else(|| PathBuf::from("node"), PathBuf::from);
    let version = Command::new(&found).arg("--version").output().ok()?;
    let text = String::from_utf8(version.stdout).ok()?;
    let major: u32 = text
        .trim()
        .trim_start_matches('v')
        .split('.')
        .next()?
        .parse()
        .ok()?;
    (major >= 22).then_some(found)
}

/// Ends the deadline when dropped.
pub struct Deadline(Sender<()>);

/// Exits the process with a message when the returned guard outlives `seconds`.
pub fn within(seconds: u64) -> Deadline {
    let (stop, stopped) = channel::<()>();
    let name = thread::current().name().unwrap_or("a test").to_owned();
    thread::spawn(move || {
        if stopped
            .recv_timeout(Duration::from_secs(seconds))
            .is_err_and(|error| matches!(error, std::sync::mpsc::RecvTimeoutError::Timeout))
        {
            eprintln!("DEADLINE: {name} did not finish within {seconds} seconds");
            std::process::exit(101);
        }
    });
    Deadline(stop)
}

//! A line with one other end: nobody arrives on it, so it is opened, answered on, and opened again.

use core::time::Duration;
use std::io;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::thread;
use std::time::Instant;

use coqui_transport::Channel;

/// Between two looks at whether the last channel is dropped.
const POLL: Duration = Duration::from_millis(20);
/// Between two tries at a line that does not open.
const AGAIN: Duration = Duration::from_millis(250);

type Opens = dyn Fn() -> io::Result<Box<dyn Channel>> + Send + Sync;

pub(super) struct Line {
    open: Box<Opens>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// Opened and not handed over yet.
    ready: Option<Box<dyn Channel>>,
    /// The one handed over last, while somebody holds it.
    used: Weak<Box<dyn Channel>>,
    /// Whether its loss was told.
    lost: bool,
}

impl Line {
    /// Opens the line, so that one that is not there is known at once.
    pub(super) fn new(
        open: impl Fn() -> io::Result<Box<dyn Channel>> + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let state = State {
            ready: Some(open()?),
            ..State::default()
        };
        Ok(Self {
            open: Box::new(open),
            state: Mutex::new(state),
        })
    }

    /// The line's channel, once nobody holds the last one, or `None` when that took longer than `wait`.
    ///
    /// # Errors
    ///
    /// Why it does not open, the first time only: until it opened again the answer is `None`.
    pub(super) fn next(&self, wait: Duration) -> io::Result<Option<Arc<Box<dyn Channel>>>> {
        let until = Instant::now() + wait;
        loop {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let failed = if state.used.strong_count() > 0 {
                None
            } else {
                match state.ready.take().map_or_else(|| (self.open)(), Ok) {
                    Ok(channel) => {
                        let channel = Arc::new(channel);
                        state.used = Arc::downgrade(&channel);
                        state.lost = false;
                        return Ok(Some(channel));
                    }
                    Err(error) => Some(error),
                }
            };
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return match failed {
                    Some(error) if !core::mem::replace(&mut state.lost, true) => Err(error),
                    _ => Ok(None),
                };
            }
            drop(state);
            thread::sleep(left.min(if failed.is_some() { AGAIN } else { POLL }));
        }
    }
}
